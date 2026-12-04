/*
Copyright The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package sct

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Validator collects and verifies SCTs against a Registry of trusted CT logs.
// A Validator is safe for concurrent use.
type Validator struct {
	registry    Registry
	parallelism int
	now         func() time.Time
}

// NewValidator creates a Validator backed by the given log Registry.
func NewValidator(registry Registry) *Validator {
	return &Validator{
		registry:    registry,
		parallelism: runtime.GOMAXPROCS(0),
		now:         time.Now,
	}
}

// WithParallelism sets the maximum number of certificates validated
// concurrently by ValidateBatch and returns the validator for chaining.
func (v *Validator) WithParallelism(n int) *Validator {
	if n > 0 {
		v.parallelism = n
	}
	return v
}

func (v *Validator) currentTime() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

// MakeTraceID builds the stable per-SCT trace identifier embedded in both the
// collected list entry and its validation result.
func MakeTraceID(certificateKey, fingerprint string, index int, sctValue *SCT) string {
	logShort := "unknown-log"
	if sctValue != nil {
		logShort = sctValue.LogID.Hex()
		if len(logShort) > 8 {
			logShort = logShort[:8]
		}
	}
	fpShort := fingerprint
	if len(fpShort) > 12 {
		fpShort = fpShort[:12]
	}
	if certificateKey == "" {
		certificateKey = "certificate"
	}
	return fmt.Sprintf("%s/%s#%d#%s", certificateKey, fpShort, index, logShort)
}

// VerifySCT verifies a single parsed SCT against the given certificate and
// returns a fully traceable result. It never panics on malformed input; every
// failure is expressed as a non-Valid Status.
func (v *Validator) VerifySCT(_ context.Context, sctValue *SCT, cert *x509.Certificate, index int, certificateFingerprint string) SCTValidationResult {
	start := v.currentTime()
	result := SCTValidationResult{
		Index:                  index,
		CertificateFingerprint: certificateFingerprint,
		VerifiedAt:             start,
		TraceID:                MakeTraceID("", certificateFingerprint, index, sctValue),
	}
	defer func() { result.Duration = v.currentTime().Sub(start) }()

	if sctValue == nil {
		result.Status = StatusMalformed
		result.Reason = "SCT entry was not parsed"
		return result
	}
	result.LogID = sctValue.LogID.Hex()
	result.SignatureAlgorithm = sctValue.SignatureAlgorithmName()
	result.TraceID = MakeTraceID("", certificateFingerprint, index, sctValue)

	if v.registry == nil {
		result.Status = StatusUnknownLog
		result.Reason = "no CT log registry configured"
		return result
	}
	log, ok := v.registry.LookupLog(sctValue.LogID)
	if !ok || log == nil {
		result.Status = StatusUnknownLog
		result.Reason = fmt.Sprintf("log ID %s is not in the trusted CT log registry", sctValue.LogID.Hex())
		return result
	}
	result.LogName = log.Name
	result.LogState = log.State
	if log.State == LogStateRejected {
		result.Status = StatusUnknownLog
		result.Reason = fmt.Sprintf("CT log %q (%s) is rejected and must not be trusted", log.Name, sctValue.LogID.Hex())
		return result
	}
	if log.PublicKey == nil {
		result.Status = StatusUnsupportedAlgorithm
		result.Reason = fmt.Sprintf("registered log %q has no public key", log.Name)
		return result
	}

	input, err := SignatureInputForX509(sctValue, cert.Raw)
	if err != nil {
		result.Status = StatusMalformed
		result.Reason = err.Error()
		return result
	}

	verified, err := verifySCTSignature(log.PublicKey, sctValue, input)
	if err != nil {
		result.Status = StatusInvalidSignature
		result.Reason = fmt.Sprintf("signature verification failed for log %q: %v", log.Name, err)
		return result
	}
	if !verified {
		result.Status = StatusMismatch
		result.Reason = fmt.Sprintf(
			"SCT from log %q (%s) is well-formed but its signature does not verify over the RFC 6962 timestamp input binding it to certificate %s; "+
				"the SCT was issued for a different certificate or its signature was tampered with",
			log.Name, sctValue.LogID.Hex(), certificateFingerprint)
		return result
	}

	result.Status = StatusValid
	result.Reason = fmt.Sprintf("signature verified with log %q (%s)", log.Name, sctValue.LogID.Hex())
	return result
}

// ecdsaSignature is the DER representation of an ECDSA signature.
type ecdsaSignature struct {
	R, S *big.Int
}

// verifySCTSignature checks the SCT signature over input using the log key
// and the algorithm declared in the SCT. A nil error with verified=false
// means the signature is well-formed but cryptographically does not match.
func verifySCTSignature(publicKey crypto.PublicKey, sctValue *SCT, input []byte) (bool, error) {
	hashAlg, err := sctHashAlgorithm(sctValue.HashAlgorithm)
	if err != nil {
		return false, err
	}
	hasher := hashAlg.New()
	_, _ = hasher.Write(input)
	digest := hasher.Sum(nil)

	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		if sctValue.SignatureAlgorithm != signatureAlgorithmECDSA {
			return false, fmt.Errorf("log key is ECDSA but SCT declares signature algorithm %d", sctValue.SignatureAlgorithm)
		}
		var sig ecdsaSignature
		if _, err := asn1.Unmarshal(sctValue.Signature, &sig); err != nil {
			return false, fmt.Errorf("malformed ECDSA signature DER: %w", err)
		}
		if sig.R == nil || sig.S == nil {
			return false, errors.New("malformed ECDSA signature: missing r or s")
		}
		return ecdsa.Verify(key, digest, sig.R, sig.S), nil
	case *rsa.PublicKey:
		if sctValue.SignatureAlgorithm != signatureAlgorithmRSA {
			return false, fmt.Errorf("log key is RSA but SCT declares signature algorithm %d", sctValue.SignatureAlgorithm)
		}
		if err := rsa.VerifyPKCS1v15(key, hashAlg, digest, sctValue.Signature); err != nil {
			if errors.Is(err, rsa.ErrVerification) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	default:
		return false, fmt.Errorf("unsupported log public key type %T", publicKey)
	}
}

func sctHashAlgorithm(hashID uint8) (crypto.Hash, error) {
	switch hashID {
	case hashAlgorithmSHA256:
		return crypto.SHA256, nil
	case 2:
		return crypto.SHA1, nil
	case 5:
		return crypto.SHA384, nil
	case 6:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported SCT hash algorithm %d", hashID)
	}
}

// CertificateInput is one certificate in a batch validation request.
type CertificateInput struct {
	// Ref identifies the owning Certificate resource.
	Ref CertificateRef
	// Certificate is the issued leaf certificate the SCTs bind to.
	Certificate *x509.Certificate
	// SCTs optionally supplies a pre-collected SCT list (for example from a
	// TLS handshake or an external SCT list). When nil, SCTs are collected
	// from the certificate's SCT list extension.
	SCTs []*SCT
	// Policy is the compliance policy; zero values default to DefaultPolicy.
	Policy Policy
}

// ValidateCertificate collects the SCT list from cert's X.509 extension,
// verifies every SCT and evaluates policy, returning the full trace record.
func (v *Validator) ValidateCertificate(ctx context.Context, ref CertificateRef, cert *x509.Certificate, policy Policy) (*CertificateSCTRecord, error) {
	if cert == nil {
		return nil, errors.New("sct: cannot validate a nil certificate")
	}
	policy = policy.WithDefaults()
	if err := policy.Validate(); err != nil {
		return nil, err
	}

	started := v.currentTime()
	fingerprintHex := certificateFingerprintHex(cert)
	collectedAt := v.currentTime()

	listPayload, extensionFound := ExtractSCTListExtension(cert)
	listRecord := SCTListRecord{
		ExtensionOID:  SCTListExtensionOID,
		Found:         extensionFound,
		Source:        "x509-extension:" + SCTListExtensionOID,
		EncodedLength: len(listPayload),
		Entries:       []SCTEntryRecord{},
	}
	var entries []CollectedEntry
	if extensionFound && len(listPayload) > 0 {
		collected, _ := CollectSCTListEntries(listPayload)
		entries = collected
	}
	return v.assembleRecord(ctx, ref, cert, policy, fingerprintHex, collectedAt, started, listRecord, entries), nil
}

// ValidateSCTs verifies a caller-collected SCT list against cert and evaluates
// policy, returning the full trace record. This is the entry point for SCTs
// gathered outside the embedded X.509 extension (TLS handshake, OCSP or an
// explicit collector) and for callers that already parsed the list.
func (v *Validator) ValidateSCTs(ctx context.Context, ref CertificateRef, cert *x509.Certificate, sctValues []*SCT, policy Policy) (*CertificateSCTRecord, error) {
	if cert == nil {
		return nil, errors.New("sct: cannot validate a nil certificate")
	}
	policy = policy.WithDefaults()
	if err := policy.Validate(); err != nil {
		return nil, err
	}

	started := v.currentTime()
	fingerprintHex := certificateFingerprintHex(cert)
	collectedAt := v.currentTime()

	entries := make([]CollectedEntry, 0, len(sctValues))
	encodedLength := 0
	for i, sctValue := range sctValues {
		frame := []byte(nil)
		if sctValue != nil {
			frame = sctValue.Raw
			if len(frame) == 0 {
				if encoded, err := MarshalSCT(sctValue); err == nil {
					frame = encoded
					sctValue.Raw = encoded
				}
			}
		}
		encodedLength += len(frame)
		entries = append(entries, CollectedEntry{Index: i, Frame: frame, SCT: sctValue})
	}
	listRecord := SCTListRecord{
		ExtensionOID:  SCTListExtensionOID,
		Found:         true,
		Source:        "caller-collected-sct-list",
		EncodedLength: encodedLength,
		Entries:       []SCTEntryRecord{},
	}
	return v.assembleRecord(ctx, ref, cert, policy, fingerprintHex, collectedAt, started, listRecord, entries), nil
}

// ValidateCertificateDER parses a DER (or PEM) certificate and validates its
// embedded SCT list.
func (v *Validator) ValidateCertificateDER(ctx context.Context, ref CertificateRef, certBytes []byte, policy Policy) (*CertificateSCTRecord, error) {
	cert, err := ParseCertificateBytes(certBytes)
	if err != nil {
		return nil, fmt.Errorf("sct: parse certificate before SCT validation: %w", err)
	}
	return v.ValidateCertificate(ctx, ref, cert, policy)
}

// assembleRecord builds the three-layer record from framed entries and runs
// per-SCT verification plus policy evaluation.
func (v *Validator) assembleRecord(
	ctx context.Context,
	ref CertificateRef,
	cert *x509.Certificate,
	policy Policy,
	fingerprintHex string,
	collectedAt time.Time,
	started time.Time,
	listRecord SCTListRecord,
	entries []CollectedEntry,
) *CertificateSCTRecord {
	results := []SCTValidationResult{}

	for _, entry := range entries {
		traceID := MakeTraceID(ref.Key(), fingerprintHex, entry.Index, entry.SCT)
		entryRecord := SCTEntryRecord{
			Index:         entry.Index,
			TraceID:       traceID,
			EncodedLength: len(entry.Frame),
			SCT:           entry.SCT,
		}
		if len(entry.Frame) > 0 {
			entryRecord.RawBase64 = base64.StdEncoding.EncodeToString(entry.Frame)
		}
		if entry.ParseError != nil {
			entryRecord.ParseError = entry.ParseError.Error()
		}
		listRecord.Entries = append(listRecord.Entries, entryRecord)

		var result SCTValidationResult
		if entry.ParseError != nil || entry.SCT == nil {
			result = SCTValidationResult{
				TraceID:                traceID,
				Index:                  entry.Index,
				Status:                 StatusMalformed,
				Reason:                 fmt.Sprintf("SCT entry could not be decoded: %v", entry.ParseError),
				CertificateFingerprint: fingerprintHex,
				VerifiedAt:             v.currentTime(),
			}
		} else {
			result = v.VerifySCT(ctx, entry.SCT, cert, entry.Index, fingerprintHex)
			result.TraceID = traceID
		}
		results = append(results, result)
	}

	summary, compliant, rejectionReasons := EvaluatePolicy(policy, results)

	return &CertificateSCTRecord{
		RecordID:         deriveRecordID(ref, fingerprintHex, collectedAt),
		Certificate:      buildCertificateIdentity(ref, cert, fingerprintHex),
		SCTList:          listRecord,
		Results:          results,
		Policy:           policy,
		Summary:          summary,
		Compliant:        compliant,
		RejectionReasons: rejectionReasons,
		CollectedAt:      collectedAt,
		ValidatedAt:      v.currentTime(),
		Duration:         v.currentTime().Sub(started),
	}
}

// ValidateBatch validates many certificates concurrently and returns records
// in the same order as inputs. The worker pool is bounded by
// Validator.WithParallelism (default GOMAXPROCS).
func (v *Validator) ValidateBatch(ctx context.Context, inputs []CertificateInput) ([]*CertificateSCTRecord, error) {
	if v.parallelism <= 0 {
		v.parallelism = runtime.GOMAXPROCS(0)
	}
	records := make([]*CertificateSCTRecord, len(inputs))
	semaphore := make(chan struct{}, v.parallelism)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	setErr := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr == nil {
			firstErr = err
		}
	}

	for i, input := range inputs {
		if err := ctx.Err(); err != nil {
			wg.Wait()
			return records, err
		}
		wg.Add(1)
		go func(index int, item CertificateInput) {
			defer wg.Done()
			select {
			case semaphore <- struct{}{}:
			case <-ctx.Done():
				setErr(ctx.Err())
				return
			}
			defer func() { <-semaphore }()

			var record *CertificateSCTRecord
			var err error
			if len(item.SCTs) > 0 {
				record, err = v.ValidateSCTs(ctx, item.Ref, item.Certificate, item.SCTs, item.Policy)
			} else {
				record, err = v.ValidateCertificate(ctx, item.Ref, item.Certificate, item.Policy)
			}
			if err != nil {
				setErr(err)
				return
			}
			records[index] = record
		}(i, input)
	}
	wg.Wait()
	return records, firstErr
}

// EvaluatePolicy aggregates per-SCT results against policy and returns the
// summary, compliance flag and human-readable rejection reasons.
func EvaluatePolicy(policy Policy, results []SCTValidationResult) (Summary, bool, []string) {
	policy = policy.WithDefaults()
	summary := Summary{
		TotalEntries:         len(results),
		RequiredValidSCTs:    policy.MinValidSCTs,
		RequiredDistinctLogs: policy.MinDistinctLogs,
	}
	distinctValidLogs := make(map[string]struct{})

	for _, result := range results {
		switch result.Status {
		case StatusValid:
			summary.Valid++
			if result.LogState != LogStateRetired || policy.AllowRetiredLogs {
				distinctValidLogs[result.LogID] = struct{}{}
			}
		case StatusMalformed:
			summary.Malformed++
		case StatusUnknownLog:
			summary.UnknownLog++
		case StatusUnsupportedAlgorithm:
			summary.UnsupportedAlgorithm++
		case StatusInvalidSignature:
			summary.InvalidSignature++
		case StatusMismatch:
			summary.Mismatch++
		}
	}
	summary.ParsedSCTs = summary.TotalEntries - summary.Malformed
	summary.DistinctValidLogs = len(distinctValidLogs)

	var reasons []string
	if summary.Valid < policy.MinValidSCTs {
		reasons = append(reasons, fmt.Sprintf(
			"only %d of %d required SCT(s) verified (collected %d SCT entries: %d malformed, %d unknown log, %d invalid signature, %d mismatch, %d unsupported algorithm)",
			summary.Valid, policy.MinValidSCTs, summary.TotalEntries,
			summary.Malformed, summary.UnknownLog, summary.InvalidSignature, summary.Mismatch, summary.UnsupportedAlgorithm))
	}
	if policy.RequireDistinctLogs && summary.DistinctValidLogs < policy.MinDistinctLogs {
		reasons = append(reasons, fmt.Sprintf(
			"valid SCTs come from %d distinct log(s), policy requires at least %d",
			summary.DistinctValidLogs, policy.MinDistinctLogs))
	}
	return summary, len(reasons) == 0, reasons
}

func certificateFingerprintHex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func buildCertificateIdentity(ref CertificateRef, cert *x509.Certificate, fingerprintHex string) CertificateIdentity {
	return CertificateIdentity{
		Ref:               ref,
		FingerprintSHA256: fingerprintHex,
		Subject:           cert.Subject.String(),
		SerialNumber:      cert.SerialNumber.String(),
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
	}
}

func deriveRecordID(ref CertificateRef, fingerprintHex string, at time.Time) string {
	sum := sha256.Sum256([]byte(ref.Key() + "|" + fingerprintHex + "|" + at.UTC().Format(time.RFC3339Nano)))
	// The content hash plus a process-local sequence guarantees uniqueness
	// even when concurrent validations observe the same nanosecond clock.
	sequence := recordIDSequence.Add(1)
	return "sctr-" + hex.EncodeToString(sum[:])[:16] + "-" + strconv.FormatUint(sequence, 16)
}

// recordIDSequence hands out process-unique suffixes for trace records.
var recordIDSequence atomic.Uint64
