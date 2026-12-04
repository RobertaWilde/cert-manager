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

package sct_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/util/sct"
)

// TestBoundary_ExactThreshold covers the inclusive count boundary: exactly
// MinValidSCTs valid SCTs must pass, while one fewer must be explicitly
// rejected.
func TestBoundary_ExactThreshold(t *testing.T) {
	t.Parallel()

	logOne := newTestLog(t, "log-one")
	logTwo := newTestLog(t, "log-two")
	registry := registryWith(logOne, logTwo)
	store := sct.NewMemoryRecordStore()
	enforcer := sct.NewEnforcer(registry, store, sct.Policy{MinValidSCTs: 2, AllowRetiredLogs: true})

	leafKey := newLeafKey(t)
	cert := mustCreateCertificate(t, leafKey, "exact.example.com", nil)
	sctOne := signSCT(t, logOne, cert.Raw, fixedSCTTimestamp)
	sctTwo := signSCT(t, logTwo, cert.Raw, fixedSCTTimestamp+1)

	record, err := enforcer.EvaluateSCTs(t.Context(), testRef("exact-threshold"), cert, []*sct.SCT{sctOne, sctTwo})
	require.NoError(t, err)
	require.NotNil(t, record)

	assert.True(t, record.Compliant, "exactly 2 valid SCTs must satisfy MinValidSCTs=2; reasons: %v", record.RejectionReasons)
	assert.Empty(t, record.RejectionReasons)
	assert.Equal(t, 2, record.Summary.TotalEntries)
	assert.Equal(t, 2, record.Summary.Valid)
	assert.Equal(t, 2, record.Summary.DistinctValidLogs)
	assert.Len(t, record.Results, 2)
	assert.Len(t, record.SCTList.Entries, 2)

	// The three-layer record is linked by index and a unique trace ID.
	for i, result := range record.Results {
		assert.Equal(t, i, result.Index)
		assert.Equal(t, sct.StatusValid, result.Status, "result %d: %s", i, result.Reason)
		assert.Equal(t, record.SCTList.Entries[i].TraceID, result.TraceID)
		assert.Equal(t, fingerprintOf(t, cert), result.CertificateFingerprint)
		assert.NotEmpty(t, result.TraceID)
		assert.GreaterOrEqual(t, result.Duration, time.Duration(0))
	}
	assert.Equal(t, fingerprintOf(t, cert), record.Certificate.FingerprintSHA256)
	assert.Equal(t, "default/exact-threshold", record.Certificate.Ref.Key())

	// The record is persisted and retrievable through the store.
	stored, err := store.Get(t.Context(), record.RecordID)
	require.NoError(t, err)
	assert.Equal(t, record.RecordID, stored.RecordID)
	latest, err := store.LatestByCertificate(t.Context(), "default/exact-threshold")
	require.NoError(t, err)
	assert.Equal(t, record.RecordID, latest.RecordID)

	// One SCT below the threshold is rejected even though it is valid.
	shortRecord, err := enforcer.EvaluateSCTs(t.Context(), testRef("one-sct"), cert, []*sct.SCT{sctOne})
	require.NoError(t, err)
	assert.False(t, shortRecord.Compliant)
	assert.Equal(t, 1, shortRecord.Summary.Valid)
	require.Len(t, shortRecord.RejectionReasons, 1)
	assert.Contains(t, shortRecord.RejectionReasons[0], "only 1 of 2 required")
}

// TestBoundary_UnknownLog covers an SCT whose log ID is not in the registry.
func TestBoundary_UnknownLog(t *testing.T) {
	t.Parallel()

	knownLog := newTestLog(t, "known-log")
	unknownLog := newRogueLog(t, "unknown-log")
	enforcer := sct.NewEnforcer(registryWith(knownLog), sct.NewMemoryRecordStore(), sct.Policy{MinValidSCTs: 1})

	leafKey := newLeafKey(t)
	cert := mustCreateCertificate(t, leafKey, "unknown-log.example.com", nil)
	// Signed by a perfectly valid log key, but that log is not trusted.
	unknownSCT := signSCT(t, unknownLog, cert.Raw, fixedSCTTimestamp)

	record, err := enforcer.EvaluateSCTs(t.Context(), testRef("unknown-log"), cert, []*sct.SCT{unknownSCT})
	require.NoError(t, err)

	assert.False(t, record.Compliant)
	assert.Equal(t, 1, record.Summary.UnknownLog)
	assert.Equal(t, 0, record.Summary.Valid)
	require.Len(t, record.Results, 1)
	result := record.Results[0]
	assert.Equal(t, sct.StatusUnknownLog, result.Status)
	assert.Equal(t, unknownLog.id.Hex(), result.LogID)
	assert.Contains(t, result.Reason, "not in the trusted CT log registry")
	assert.Equal(t, record.SCTList.Entries[0].TraceID, result.TraceID)
	assert.Contains(t, sct.RejectionSummary(record), "SCT compliance check failed")
}

// TestBoundary_InvalidSignature covers SCTs whose signature is invalid.
func TestBoundary_InvalidSignature(t *testing.T) {
	t.Parallel()

	log := newTestLog(t, "sig-log")
	enforcer := sct.NewEnforcer(registryWith(log), sct.NewMemoryRecordStore(), sct.Policy{MinValidSCTs: 1})

	leafKey := newLeafKey(t)
	cert := mustCreateCertificate(t, leafKey, "bad-sig.example.com", nil)
	good := signSCT(t, log, cert.Raw, fixedSCTTimestamp)

	t.Run("malformed signature encoding", func(t *testing.T) {
		t.Parallel()
		bad := *good
		bad.Signature = []byte{0x30, 0x0a, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
		bad.Raw = nil

		record, err := enforcer.EvaluateSCTs(t.Context(), testRef("bad-signature"), cert, []*sct.SCT{&bad})
		require.NoError(t, err)
		assert.False(t, record.Compliant)
		assert.Equal(t, 1, record.Summary.InvalidSignature)
		require.Len(t, record.Results, 1)
		assert.Equal(t, sct.StatusInvalidSignature, record.Results[0].Status)
		assert.Contains(t, record.Results[0].Reason, "signature verification failed")
	})

	t.Run("flipped signature byte fails cryptographic verification", func(t *testing.T) {
		t.Parallel()
		tampered := *good
		tampered.Signature = append([]byte(nil), good.Signature...)
		tampered.Signature[len(tampered.Signature)-1] ^= 0xff
		tampered.Raw = nil

		record, err := enforcer.EvaluateSCTs(t.Context(), testRef("tampered-signature"), cert, []*sct.SCT{&tampered})
		require.NoError(t, err)
		assert.False(t, record.Compliant)
		assert.Equal(t, 0, record.Summary.Valid)
		require.Len(t, record.Results, 1)
		assert.NotEqual(t, sct.StatusValid, record.Results[0].Status)
	})

	t.Run("signature made by a different key is rejected", func(t *testing.T) {
		t.Parallel()
		otherLog := newTestLog(t, "other-key-log")
		foreign := signSCT(t, otherLog, cert.Raw, fixedSCTTimestamp)
		// Re-identify the SCT with the trusted log's ID while keeping the
		// foreign signature.
		foreign.LogID = log.id
		foreign.Raw = nil

		record, err := enforcer.EvaluateSCTs(t.Context(), testRef("foreign-signature"), cert, []*sct.SCT{foreign})
		require.NoError(t, err)
		assert.False(t, record.Compliant)
		assert.Equal(t, 0, record.Summary.Valid)
		require.Len(t, record.Results, 1)
		assert.Contains(t,
			[]sct.Status{sct.StatusInvalidSignature, sct.StatusMismatch},
			record.Results[0].Status)
	})
}

// TestBoundary_SCTMismatchCertificate covers an SCT that is genuinely valid
// for a different certificate but is validated against the certificate being
// issued, both through the direct verifier and the extension collection path.
func TestBoundary_SCTMismatchCertificate(t *testing.T) {
	t.Parallel()

	logOne := newTestLog(t, "mismatch-log-one")
	logTwo := newTestLog(t, "mismatch-log-two")
	registry := registryWith(logOne, logTwo)
	validator := sct.NewValidator(registry)
	enforcer := sct.NewEnforcer(registry, sct.NewMemoryRecordStore(), sct.Policy{MinValidSCTs: 1})

	keyA := newLeafKey(t)
	keyB := newLeafKey(t)
	certA := mustCreateCertificate(t, keyA, "target.example.com", nil)
	certB := mustCreateCertificate(t, keyB, "other.example.com", nil)

	// The SCT is a correct, log-signed timestamp for certificate B.
	sctForB := signSCT(t, logOne, certB.Raw, fixedSCTTimestamp)

	// Direct per-SCT verification proves the binding direction: valid for B,
	// mismatched against A.
	resultForB := validator.VerifySCT(t.Context(), sctForB, certB, 0, fingerprintOf(t, certB))
	assert.Equal(t, sct.StatusValid, resultForB.Status,
		"SCT must verify against the certificate it was issued for: %s", resultForB.Reason)
	resultForA := validator.VerifySCT(t.Context(), sctForB, certA, 0, fingerprintOf(t, certA))
	assert.Equal(t, sct.StatusMismatch, resultForA.Status)
	assert.Contains(t, resultForA.Reason, "does not verify over the RFC 6962 timestamp input")

	// Through the explicit-list record pipeline against A.
	record, err := enforcer.EvaluateSCTs(t.Context(), testRef("mismatch-list"), certA, []*sct.SCT{sctForB})
	require.NoError(t, err)
	assert.False(t, record.Compliant)
	assert.Equal(t, 1, record.Summary.Mismatch)
	assert.Equal(t, 0, record.Summary.Valid)
	require.Len(t, record.Results, 1)
	assert.Equal(t, sct.StatusMismatch, record.Results[0].Status)
	assert.Equal(t, fingerprintOf(t, certA), record.Results[0].CertificateFingerprint)
	assert.NotEqual(t, fingerprintOf(t, certB), record.Results[0].CertificateFingerprint)
	assert.Equal(t, record.SCTList.Entries[0].TraceID, record.Results[0].TraceID)

	// Through the real extension collection path: embed the foreign SCT in
	// certificate A's SCT list extension and evaluate the DER.
	certAWithForeignSCT := mintCertWithSCTs(t, keyA, "target.example.com", sctForB)
	extRecord, err := enforcer.Evaluate(t.Context(), testRef("mismatch-extension"), certAWithForeignSCT.Raw)
	require.NoError(t, err)
	assert.False(t, extRecord.Compliant)
	assert.Equal(t, 1, extRecord.Summary.Mismatch)
	require.Len(t, extRecord.Results, 1)
	assert.Equal(t, sct.StatusMismatch, extRecord.Results[0].Status)
	assert.Equal(t, fingerprintOf(t, certAWithForeignSCT), extRecord.Results[0].CertificateFingerprint)
	assert.True(t, extRecord.SCTList.Found)
	assert.Equal(t, sct.SCTListExtensionOID, extRecord.SCTList.ExtensionOID)
}

// TestPolicy_DistinctLogs exercises the distinct-log requirement and policy
// validation.
func TestPolicy_DistinctLogs(t *testing.T) {
	t.Parallel()

	logOne := newTestLog(t, "distinct-one")
	logTwo := newTestLog(t, "distinct-two")
	registry := registryWith(logOne, logTwo)
	validator := sct.NewValidator(registry)

	leafKey := newLeafKey(t)
	cert := mustCreateCertificate(t, leafKey, "distinct.example.com", nil)
	sctOneA := signSCT(t, logOne, cert.Raw, fixedSCTTimestamp)
	sctOneB := signSCT(t, logOne, cert.Raw, fixedSCTTimestamp+1)
	sctTwo := signSCT(t, logTwo, cert.Raw, fixedSCTTimestamp+2)

	distinctPolicy := sct.Policy{MinValidSCTs: 2, RequireDistinctLogs: true, MinDistinctLogs: 2}

	// Two valid SCTs but both from the same log: count passes, distinct fails.
	sameLogRecord, err := validator.ValidateSCTs(t.Context(), testRef("same-log"), cert, []*sct.SCT{sctOneA, sctOneB}, distinctPolicy)
	require.NoError(t, err)
	assert.False(t, sameLogRecord.Compliant)
	assert.Equal(t, 2, sameLogRecord.Summary.Valid)
	assert.Equal(t, 1, sameLogRecord.Summary.DistinctValidLogs)
	require.Len(t, sameLogRecord.RejectionReasons, 1)
	assert.Contains(t, sameLogRecord.RejectionReasons[0], "distinct log")

	// Two SCTs from distinct logs pass.
	distinctRecord, err := validator.ValidateSCTs(t.Context(), testRef("distinct"), cert, []*sct.SCT{sctOneA, sctTwo}, distinctPolicy)
	require.NoError(t, err)
	assert.True(t, distinctRecord.Compliant, "%v", distinctRecord.RejectionReasons)
	assert.Equal(t, 2, distinctRecord.Summary.DistinctValidLogs)

	// Invalid policy is rejected.
	_, err = validator.ValidateCertificate(t.Context(), testRef("bad-policy"), cert, sct.Policy{MinValidSCTs: -1})
	require.Error(t, err)
}

// TestRecordStore_Concurrent verifies the in-memory record store is safe under
// concurrent Evaluate calls and retains every trace record.
func TestRecordStore_Concurrent(t *testing.T) {
	t.Parallel()

	logOne := newTestLog(t, "store-log-one")
	logTwo := newTestLog(t, "store-log-two")
	store := sct.NewMemoryRecordStore()
	enforcer := sct.NewEnforcer(registryWith(logOne, logTwo), store, sct.Policy{MinValidSCTs: 2})
	leafKey := newLeafKey(t)
	cert := mustCreateCertificate(t, leafKey, "store.example.com", nil)
	sctOne := signSCT(t, logOne, cert.Raw, fixedSCTTimestamp)
	sctTwo := signSCT(t, logTwo, cert.Raw, fixedSCTTimestamp+1)

	const goroutines = 16
	done := make(chan struct{}, goroutines)
	for range goroutines {
		go func() {
			defer func() { done <- struct{}{} }()
			record, err := enforcer.EvaluateSCTs(context.Background(), testRef("store-concurrent"), cert, []*sct.SCT{sctOne, sctTwo})
			if err != nil {
				t.Errorf("concurrent EvaluateSCTs failed: %v", err)
				return
			}
			if record == nil || !record.Compliant {
				t.Errorf("concurrent EvaluateSCTs returned non-compliant record: %+v", record)
			}
		}()
	}
	for range goroutines {
		<-done
	}
	assert.Equal(t, goroutines, store.Len())
	records, err := store.ListByCertificate(context.Background(), "default/store-concurrent")
	require.NoError(t, err)
	assert.Len(t, records, goroutines)
}

// TestEnforcer_EvaluateBatchOrdering verifies batch records keep input order.
func TestEnforcer_EvaluateBatchOrdering(t *testing.T) {
	t.Parallel()

	log := newTestLog(t, "batch-order-log")
	enforcer := sct.NewEnforcer(registryWith(log), sct.NewMemoryRecordStore(), sct.Policy{MinValidSCTs: 1})

	inputs := make([]sct.CertificateInput, 0, 5)
	for i := range 5 {
		key := newLeafKey(t)
		cert := mustCreateCertificate(t, key, "batch-order.example.com", nil)
		sctValue := signSCT(t, log, cert.Raw, fixedSCTTimestamp+uint64(i))
		inputs = append(inputs, sct.CertificateInput{
			Ref:         sct.CertificateRef{Namespace: "default", Name: "batch-" + string(rune('a'+i))},
			Certificate: cert,
			SCTs:        []*sct.SCT{sctValue},
			Policy:      sct.Policy{MinValidSCTs: 1},
		})
	}
	records, err := enforcer.EvaluateBatch(t.Context(), inputs)
	require.NoError(t, err)
	require.Len(t, records, len(inputs))
	for i, record := range records {
		assert.Equal(t, inputs[i].Ref.Name, record.Certificate.Ref.Name)
		assert.True(t, record.Compliant, "record %d: %v", i, record.RejectionReasons)
	}
}
