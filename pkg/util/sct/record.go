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
	"crypto/x509"
	"fmt"
	"sort"
	"sync"
)

// RecordStore persists CertificateSCTRecord values so the
// "Certificate -> SCT list -> validation result" evidence is retrievable
// after the issuance decision. Implementations must be safe for concurrent
// use.
type RecordStore interface {
	// Save stores a record.
	Save(ctx context.Context, record *CertificateSCTRecord) error
	// Get returns the record with the given RecordID.
	Get(ctx context.Context, recordID string) (*CertificateSCTRecord, error)
	// LatestByCertificate returns the most recent record for the given
	// Certificate resource key (CertificateRef.Key).
	LatestByCertificate(ctx context.Context, certificateKey string) (*CertificateSCTRecord, error)
	// ListByCertificate returns all records for a Certificate resource key,
	// oldest first.
	ListByCertificate(ctx context.Context, certificateKey string) ([]*CertificateSCTRecord, error)
}

// MemoryRecordStore is an in-memory RecordStore suitable for controllers,
// tests and local tooling. Records are retained for the lifetime of the
// process.
type MemoryRecordStore struct {
	mu          sync.RWMutex
	byRecordID  map[string]*CertificateSCTRecord
	byCertKey   map[string][]string
	insertOrder []string
}

// NewMemoryRecordStore creates an empty MemoryRecordStore.
func NewMemoryRecordStore() *MemoryRecordStore {
	return &MemoryRecordStore{
		byRecordID: make(map[string]*CertificateSCTRecord),
		byCertKey:  make(map[string][]string),
	}
}

// Save implements RecordStore.
func (s *MemoryRecordStore) Save(_ context.Context, record *CertificateSCTRecord) error {
	if record == nil {
		return fmt.Errorf("sct: cannot save a nil record")
	}
	if record.RecordID == "" {
		return fmt.Errorf("sct: record is missing RecordID")
	}
	certKey := record.Certificate.Ref.Key()

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.byRecordID[record.RecordID]; !exists {
		s.insertOrder = append(s.insertOrder, record.RecordID)
		s.byCertKey[certKey] = append(s.byCertKey[certKey], record.RecordID)
	}
	// Store a defensive copy so later mutation of the caller's record cannot
	// corrupt the stored evidence.
	cp := *record
	s.byRecordID[record.RecordID] = &cp
	return nil
}

// Get implements RecordStore.
func (s *MemoryRecordStore) Get(_ context.Context, recordID string) (*CertificateSCTRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.byRecordID[recordID]
	if !ok {
		return nil, fmt.Errorf("sct: record %q not found", recordID)
	}
	cp := *record
	return &cp, nil
}

// LatestByCertificate implements RecordStore.
func (s *MemoryRecordStore) LatestByCertificate(_ context.Context, certificateKey string) (*CertificateSCTRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.byCertKey[certificateKey]
	if len(ids) == 0 {
		return nil, fmt.Errorf("sct: no records for certificate %q", certificateKey)
	}
	record := s.byRecordID[ids[len(ids)-1]]
	cp := *record
	return &cp, nil
}

// ListByCertificate implements RecordStore.
func (s *MemoryRecordStore) ListByCertificate(_ context.Context, certificateKey string) ([]*CertificateSCTRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.byCertKey[certificateKey]
	out := make([]*CertificateSCTRecord, 0, len(ids))
	for _, id := range ids {
		record := s.byRecordID[id]
		cp := *record
		out = append(out, &cp)
	}
	return out, nil
}

// Len returns the number of stored records.
func (s *MemoryRecordStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byRecordID)
}

// RecordIDs returns all stored record IDs in insertion order.
func (s *MemoryRecordStore) RecordIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.insertOrder))
	copy(out, s.insertOrder)
	return out
}

// Enforcer is the high-level entry point used by the issuance controller:
// it collects SCTs from an issued certificate, batch-verifies them against a
// registry and policy, persists the trace record and returns it. A
// non-compliant certificate is reported via Record.Compliant=false; the
// caller decides whether to reject issuance.
type Enforcer struct {
	Validator *Validator
	Store     RecordStore
	Policy    Policy
}

// NewEnforcer builds an Enforcer with the given registry, record store and
// default policy. A nil store means records are not persisted; a zero policy
// uses DefaultPolicy.
func NewEnforcer(registry Registry, store RecordStore, policy Policy) *Enforcer {
	if policy.MinValidSCTs == 0 {
		policy = DefaultPolicy()
	}
	return &Enforcer{
		Validator: NewValidator(registry),
		Store:     store,
		Policy:    policy.WithDefaults(),
	}
}

// WithParallelism configures the underlying batch validator concurrency.
func (e *Enforcer) WithParallelism(n int) *Enforcer {
	e.Validator.WithParallelism(n)
	return e
}

// Evaluate collects and verifies the SCTs embedded in certDER and stores the
// resulting record. It returns the record even when the certificate is
// non-compliant; infrastructure/parse errors are returned as errors.
func (e *Enforcer) Evaluate(ctx context.Context, ref CertificateRef, certDER []byte) (*CertificateSCTRecord, error) {
	cert, err := ParseCertificateBytes(certDER)
	if err != nil {
		return nil, err
	}
	record, err := e.Validator.ValidateCertificate(ctx, ref, cert, e.Policy)
	if err != nil {
		return nil, err
	}
	if e.Store != nil {
		if err := e.Store.Save(ctx, record); err != nil {
			return record, fmt.Errorf("sct: persist SCT record: %w", err)
		}
	}
	return record, nil
}

// EvaluateSCTs validates an explicitly collected SCT list against a parsed
// certificate and persists the record. It is used when SCTs are gathered from
// a source other than the certificate extension.
func (e *Enforcer) EvaluateSCTs(ctx context.Context, ref CertificateRef, cert *x509.Certificate, sctValues []*SCT) (*CertificateSCTRecord, error) {
	record, err := e.Validator.ValidateSCTs(ctx, ref, cert, sctValues, e.Policy)
	if err != nil {
		return nil, err
	}
	if e.Store != nil {
		if err := e.Store.Save(ctx, record); err != nil {
			return record, fmt.Errorf("sct: persist SCT record: %w", err)
		}
	}
	return record, nil
}

// EvaluateBatch evaluates many certificates concurrently and persists every
// record through the store.
func (e *Enforcer) EvaluateBatch(ctx context.Context, inputs []CertificateInput) ([]*CertificateSCTRecord, error) {
	records, err := e.Validator.ValidateBatch(ctx, inputs)
	if err != nil {
		return records, err
	}
	if e.Store != nil {
		for _, record := range records {
			if record == nil {
				continue
			}
			if saveErr := e.Store.Save(ctx, record); saveErr != nil {
				return records, fmt.Errorf("sct: persist SCT record %s: %w", record.RecordID, saveErr)
			}
		}
	}
	return records, nil
}

// RejectionSummary returns a stable, short string summarizing why a record is
// non-compliant, suitable for Kubernetes condition messages and events.
func RejectionSummary(record *CertificateSCTRecord) string {
	if record == nil {
		return "SCT validation produced no record"
	}
	if record.Compliant {
		return fmt.Sprintf("SCT compliance satisfied: %d valid SCT(s) from %d distinct log(s)",
			record.Summary.Valid, record.Summary.DistinctValidLogs)
	}
	reasons := append([]string(nil), record.RejectionReasons...)
	sort.Strings(reasons)
	return fmt.Sprintf("SCT compliance check failed for %s: %s",
		record.Certificate.Ref.Key(), joinReasons(record.RejectionReasons))
}
