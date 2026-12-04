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
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// SCTListExtensionOID is the X.509 extension OID that carries the
	// SignedCertificateTimestampList in an issued certificate (RFC 6962
	// section 3.3).
	SCTListExtensionOID = "1.3.6.1.4.1.11129.2.4.2"

	// VersionV1 is the only SCT version defined by RFC 6962.
	VersionV1 uint8 = 0

	// LogIDLength is the fixed size of a CT log identifier: the SHA-256
	// hash of the log's public key in SubjectPublicKeyInfo DER encoding.
	LogIDLength = sha256.Size
)

// TLS SignatureAndHashAlgorithm values used in the SCT wire encoding
// (RFC 5246 section 7.4.1.4.1).
const (
	hashAlgorithmSHA256 uint8 = 4

	signatureAlgorithmRSA   uint8 = 1
	signatureAlgorithmECDSA uint8 = 3
)

// EntryType identifies the kind of certificate entry an SCT commits to
// (RFC 6962 section 3.1).
type EntryType uint16

const (
	// EntryTypeX509 is an SCT over a full X.509 certificate.
	EntryTypeX509 EntryType = 0
	// EntryTypePrecertificate is an SCT over a precertificate TBS plus the
	// issuer key hash.
	EntryTypePrecertificate EntryType = 1
)

// Status is the per-SCT verification verdict.
type Status string

const (
	// StatusValid means the SCT decoded, came from a trusted log and its
	// signature verified over data binding it to the certificate.
	StatusValid Status = "Valid"
	// StatusMalformed means the SCT or its list framing could not be decoded.
	StatusMalformed Status = "Malformed"
	// StatusUnknownLog means the SCT log identifier is not present in the
	// configured Registry.
	StatusUnknownLog Status = "UnknownLog"
	// StatusUnsupportedAlgorithm means the log signature algorithm is not
	// supported by this verifier.
	StatusUnsupportedAlgorithm Status = "UnsupportedAlgorithm"
	// StatusInvalidSignature means the SCT signature could not be verified
	// against the trusted log public key.
	StatusInvalidSignature Status = "InvalidSignature"
	// StatusMismatch means the SCT is well-formed and from a trusted log but
	// does not bind to the certificate being validated (for example an SCT
	// issued for a different certificate was attached to this one).
	StatusMismatch Status = "Mismatch"
)

// Valid reports whether the status counts as a successfully verified SCT.
func (s Status) Valid() bool { return s == StatusValid }

// LogState describes the operational state of a CT log in a Registry.
type LogState string

const (
	// LogStateActive is a currently operated, trusted log.
	LogStateActive LogState = "Active"
	// LogStateRetired is a log that stopped accepting entries; its historical
	// SCTs may still be trusted depending on Policy.
	LogStateRetired LogState = "Retired"
	// LogStateRejected is a log that was rejected by the CT program and must
	// not be trusted.
	LogStateRejected LogState = "Rejected"
)

// LogID is the identifier of a CT log: SHA-256 of the log's public key.
type LogID [LogIDLength]byte

// Hex returns the lowercase hexadecimal representation of the log ID.
func (id LogID) Hex() string { return hex.EncodeToString(id[:]) }

// String implements fmt.Stringer and returns the hexadecimal log ID.
func (id LogID) String() string { return id.Hex() }

// LogIDFromPublicKey derives a LogID from a log public key by marshaling it as
// a SubjectPublicKeyInfo and taking SHA-256, matching RFC 6962.
func LogIDFromPublicKey(publicKey crypto.PublicKey) (LogID, error) {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return LogID{}, fmt.Errorf("sct: marshal log public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return LogID(sum), nil
}

// LogInfo describes a single trusted CT log.
type LogInfo struct {
	// ID is the log identifier; when zero it is derived from PublicKey.
	ID LogID
	// Name is a human-readable log name used in records and events.
	Name string
	// URL is the log's base URL, when known.
	URL string
	// Operator is the organization operating the log, when known.
	Operator string
	// State is the log's operational state.
	State LogState
	// PublicKey is the log's signature verification key.
	PublicKey crypto.PublicKey
}

// Registry resolves SCT log identifiers to trusted log information.
type Registry interface {
	// LookupLog returns the log for the given ID and true when the log is
	// registered.
	LookupLog(id LogID) (*LogInfo, bool)
}

// StaticRegistry is an in-memory, concurrency-safe Registry.
type StaticRegistry struct {
	mu   sync.RWMutex
	logs map[LogID]*LogInfo
}

// NewStaticRegistry builds a StaticRegistry containing the given logs. A log
// with a zero ID has its ID derived from its public key.
func NewStaticRegistry(logs ...*LogInfo) *StaticRegistry {
	r := &StaticRegistry{logs: make(map[LogID]*LogInfo, len(logs))}
	for _, log := range logs {
		_ = r.AddLog(log)
	}
	return r
}

// AddLog registers a log. It returns an error when the log has no usable
// public key or a conflicting ID.
func (r *StaticRegistry) AddLog(log *LogInfo) error {
	if log == nil {
		return errors.New("sct: cannot add a nil log")
	}
	if log.PublicKey == nil {
		return fmt.Errorf("sct: log %q has no public key", log.Name)
	}
	info := *log
	if info.ID == (LogID{}) {
		id, err := LogIDFromPublicKey(info.PublicKey)
		if err != nil {
			return err
		}
		info.ID = id
	}
	if info.State == "" {
		info.State = LogStateActive
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.logs[info.ID]; ok && existing.Name != info.Name {
		return fmt.Errorf("sct: log ID %s already registered as %q", info.ID.Hex(), existing.Name)
	}
	r.logs[info.ID] = &info
	return nil
}

// LookupLog implements Registry.
func (r *StaticRegistry) LookupLog(id LogID) (*LogInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	log, ok := r.logs[id]
	if !ok {
		return nil, false
	}
	// Return a copy so callers cannot mutate the registry entry.
	cp := *log
	return &cp, true
}

// Len returns the number of registered logs.
func (r *StaticRegistry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.logs)
}

// Policy defines the SCT compliance requirements enforced for a certificate.
//
// The count threshold is inclusive: a certificate with exactly MinValidSCTs
// successfully verified SCTs satisfies the count requirement.
type Policy struct {
	// MinValidSCTs is the minimum number of SCTs that must verify against
	// trusted logs. Zero defaults to DefaultMinValidSCTs.
	MinValidSCTs int `json:"minValidScts"`
	// RequireDistinctLogs requires the valid SCTs to originate from distinct
	// log identifiers (the Chrome CT policy shape).
	RequireDistinctLogs bool `json:"requireDistinctLogs,omitempty"`
	// MinDistinctLogs is the minimum number of distinct trusted logs that
	// must contribute a valid SCT. When RequireDistinctLogs is true and this
	// is zero, it defaults to MinValidSCTs.
	MinDistinctLogs int `json:"minDistinctLogs,omitempty"`
	// AllowRetiredLogs permits SCTs from logs in LogStateRetired. Rejected
	// logs are never trusted.
	AllowRetiredLogs bool `json:"allowRetiredLogs"`
}

// DefaultMinValidSCTs is the default minimum number of valid SCTs, matching the
// common CT compliance baseline of two SCTs.
const DefaultMinValidSCTs = 2

// DefaultPolicy returns the policy used when a caller does not specify one:
// at least two valid SCTs from trusted logs, retired logs accepted.
func DefaultPolicy() Policy {
	return Policy{
		MinValidSCTs:     DefaultMinValidSCTs,
		AllowRetiredLogs: true,
	}
}

// WithDefaults returns a copy of the policy with zero values filled in.
func (p Policy) WithDefaults() Policy {
	out := p
	if out.MinValidSCTs == 0 {
		out.MinValidSCTs = DefaultMinValidSCTs
	}
	if out.RequireDistinctLogs && out.MinDistinctLogs <= 0 {
		out.MinDistinctLogs = out.MinValidSCTs
	}
	return out
}

// Validate checks the policy for impossible configurations.
func (p Policy) Validate() error {
	p = p.WithDefaults()
	if p.MinValidSCTs < 0 {
		return errors.New("sct: MinValidSCTs must not be negative")
	}
	if p.RequireDistinctLogs && p.MinDistinctLogs < 1 {
		return errors.New("sct: MinDistinctLogs must be at least 1 when RequireDistinctLogs is set")
	}
	if p.RequireDistinctLogs && p.MinDistinctLogs > p.MinValidSCTs {
		return errors.New("sct: MinDistinctLogs must not exceed MinValidSCTs")
	}
	return nil
}

// CertificateRef identifies the cert-manager Certificate resource an SCT
// record belongs to.
type CertificateRef struct {
	// Namespace is the Certificate namespace.
	Namespace string `json:"namespace"`
	// Name is the Certificate name.
	Name string `json:"name"`
	// UID is the Certificate UID, when available.
	UID string `json:"uid,omitempty"`
	// Revision is the issuance/CertificateRequest revision, when known.
	Revision int `json:"revision,omitempty"`
}

// Key returns the stable namespace/name key used by record stores.
func (r CertificateRef) Key() string {
	if r.Namespace == "" {
		return r.Name
	}
	return r.Namespace + "/" + r.Name
}

// CertificateIdentity is the layer-1 record: the certificate the SCT list
// was collected from.
type CertificateIdentity struct {
	Ref               CertificateRef `json:"ref"`
	FingerprintSHA256 string         `json:"fingerprintSha256"`
	Subject           string         `json:"subject,omitempty"`
	SerialNumber      string         `json:"serialNumber,omitempty"`
	NotBefore         time.Time      `json:"notBefore,omitempty"`
	NotAfter          time.Time      `json:"notAfter,omitempty"`
}

// SCT is a parsed Signed Certificate Timestamp (RFC 6962).
type SCT struct {
	// Version is the SCT version (always VersionV1 for RFC 6962).
	Version uint8 `json:"version"`
	// LogID identifies the issuing CT log.
	LogID LogID `json:"logId"`
	// Timestamp is the log timestamp in milliseconds since the Unix epoch.
	Timestamp uint64 `json:"timestamp"`
	// Extensions are the raw CtExtensions bytes (usually empty).
	Extensions []byte `json:"extensions,omitempty"`
	// HashAlgorithm is the TLS HashAlgorithm value used for the signature.
	HashAlgorithm uint8 `json:"hashAlgorithm"`
	// SignatureAlgorithm is the TLS SignatureAlgorithm value.
	SignatureAlgorithm uint8 `json:"signatureAlgorithm"`
	// Signature is the log signature (DER-encoded for ECDSA).
	Signature []byte `json:"signature"`
	// Raw is the exact encoded SCT entry bytes (without the SCT-list frame
	// length prefix).
	Raw []byte `json:"raw,omitempty"`
}

// TimestampTime returns the SCT timestamp as a UTC time.
func (s *SCT) TimestampTime() time.Time {
	return time.UnixMilli(int64(s.Timestamp)).UTC()
}

// SignatureAlgorithmName returns a human-readable signature algorithm name.
func (s *SCT) SignatureAlgorithmName() string {
	hash := "unknown-hash"
	switch s.HashAlgorithm {
	case hashAlgorithmSHA256:
		hash = "SHA256"
	case 2:
		hash = "SHA1"
	case 5:
		hash = "SHA384"
	case 6:
		hash = "SHA512"
	}
	sig := "unknown-sig"
	switch s.SignatureAlgorithm {
	case signatureAlgorithmRSA:
		sig = "RSA-PKCS1v15"
	case signatureAlgorithmECDSA:
		sig = "ECDSA"
	}
	return hash + "-" + sig
}

// SCTEntryRecord is one entry of the collected SCT list (layer 2). Every
// list position has a matching SCTValidationResult by Index.
type SCTEntryRecord struct {
	// Index is the zero-based position in the collected SCT list.
	Index int `json:"index"`
	// TraceID is the stable per-entry trace identifier shared with the
	// validation result.
	TraceID string `json:"traceId"`
	// EncodedLength is the length in bytes of the framed SCT entry.
	EncodedLength int `json:"encodedLength"`
	// RawBase64 is the base64-encoded raw SCT bytes, for offline inspection.
	RawBase64 string `json:"rawBase64,omitempty"`
	// SCT is the parsed SCT; nil when the entry is malformed.
	SCT *SCT `json:"sct,omitempty"`
	// ParseError is the decoding error, when the entry could not be parsed.
	ParseError string `json:"parseError,omitempty"`
}

// SCTListRecord is the collected SCT list attached to a certificate.
type SCTListRecord struct {
	// ExtensionOID is the X.509 extension OID the list was collected from.
	ExtensionOID string `json:"extensionOid"`
	// Found reports whether the SCT list extension was present.
	Found bool `json:"found"`
	// Source describes where the list was collected from.
	Source string `json:"source"`
	// EncodedLength is the total length of the list payload in bytes.
	EncodedLength int `json:"encodedLength"`
	// Entries are the individual SCT entries, index-aligned with Results.
	Entries []SCTEntryRecord `json:"entries"`
}

// SCTValidationResult is the layer-3 record: the verdict for exactly one SCT.
// Results are always produced for every collected list entry, including
// malformed ones, so verification is fully traceable entry by entry.
type SCTValidationResult struct {
	// TraceID is the unique trace identifier for this SCT validation.
	TraceID string `json:"traceId"`
	// Index matches SCTEntryRecord.Index.
	Index int `json:"index"`
	// Status is the verdict.
	Status Status `json:"status"`
	// Reason is a machine- and human-readable explanation of the verdict.
	Reason string `json:"reason,omitempty"`
	// LogID is the hex log identifier parsed from the SCT, when available.
	LogID string `json:"logId,omitempty"`
	// LogName is the registered log name, when the log is known.
	LogName string `json:"logName,omitempty"`
	// LogState is the registered log state, when the log is known.
	LogState LogState `json:"logState,omitempty"`
	// SignatureAlgorithm is the SCT signature algorithm, when parsed.
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
	// CertificateFingerprint is the SHA-256 fingerprint of the certificate
	// this result was produced against.
	CertificateFingerprint string `json:"certificateFingerprint"`
	// VerifiedAt is when the verification ran.
	VerifiedAt time.Time `json:"verifiedAt"`
	// Duration is the time spent verifying this single SCT.
	Duration time.Duration `json:"duration"`
}

// Summary aggregates the per-SCT results and policy evaluation.
type Summary struct {
	TotalEntries         int `json:"totalEntries"`
	ParsedSCTs           int `json:"parsedScts"`
	Valid                int `json:"valid"`
	Malformed            int `json:"malformed"`
	UnknownLog           int `json:"unknownLog"`
	UnsupportedAlgorithm int `json:"unsupportedAlgorithm"`
	InvalidSignature     int `json:"invalidSignature"`
	Mismatch             int `json:"mismatch"`
	DistinctValidLogs    int `json:"distinctValidLogs"`
	RequiredValidSCTs    int `json:"requiredValidScts"`
	RequiredDistinctLogs int `json:"requiredDistinctLogs,omitempty"`
}

// CertificateSCTRecord is the mandatory trace record tying together a
// Certificate (layer 1), its collected SCT list (layer 2) and the per-SCT
// validation results (layer 3).
type CertificateSCTRecord struct {
	// RecordID uniquely identifies this validation record.
	RecordID string `json:"recordId"`
	// Certificate is the validated certificate identity.
	Certificate CertificateIdentity `json:"certificate"`
	// SCTList is the collected SCT list.
	SCTList SCTListRecord `json:"sctList"`
	// Results contains one result per SCT list entry.
	Results []SCTValidationResult `json:"results"`
	// Policy is the policy the record was evaluated against.
	Policy Policy `json:"policy"`
	// Summary is the aggregated counts.
	Summary Summary `json:"summary"`
	// Compliant reports whether the policy is satisfied.
	Compliant bool `json:"compliant"`
	// RejectionReasons lists every policy violation that made the record
	// non-compliant; empty when Compliant is true.
	RejectionReasons []string `json:"rejectionReasons,omitempty"`
	// CollectedAt is when collection completed.
	CollectedAt time.Time `json:"collectedAt"`
	// ValidatedAt is when batch validation completed.
	ValidatedAt time.Time `json:"validatedAt"`
	// Duration is the total collection plus validation wall time.
	Duration time.Duration `json:"duration"`
}

// NonCompliantError is returned (via errors.As) by callers that treat a
// non-compliant record as an issuance rejection.
type NonCompliantError struct {
	Record *CertificateSCTRecord
}

// Error implements error.
func (e *NonCompliantError) Error() string {
	if e == nil || e.Record == nil {
		return "sct: certificate SCT compliance check failed"
	}
	return fmt.Sprintf("sct: certificate %s has insufficient or invalid SCTs: %s",
		e.Record.Certificate.Ref.Key(), joinReasons(e.Record.RejectionReasons))
}

// AsNonCompliant extracts a *NonCompliantError from err.
func AsNonCompliant(err error) (*CertificateSCTRecord, bool) {
	var nc *NonCompliantError
	if errors.As(err, &nc) && nc.Record != nil {
		return nc.Record, true
	}
	return nil, false
}

func joinReasons(reasons []string) string {
	out := ""
	for i, reason := range reasons {
		if i > 0 {
			out += "; "
		}
		out += reason
	}
	return out
}
