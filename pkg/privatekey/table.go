/*
Copyright 2026 The cert-manager Authors.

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

package privatekey

import (
	"fmt"
	"sync"
	"time"
)

// Entry is one row of the certificate-to-private-key-backend table.
//
// The four columns demanded by the compliance design are represented directly:
// the map key is the certificate UID (证书), [Entry.BackendID] names the
// private key backend (私钥后端), [Entry.Handle] is the backend key handle
// (句柄) and [Entry.Availability] is the last observed availability
// (可用性).
type Entry struct {
	// CertificateUID is the UID of the cert-manager Certificate the row belongs
	// to. It also serves as the table key.
	CertificateUID string
	// BackendID is the backend that holds the key.
	BackendID string
	// Handle is the opaque key identifier inside BackendID. Empty while the key
	// has not been provisioned yet, or for local Secret-backed keys.
	Handle string
	// Availability is the availability of BackendID as of ObservedAt. Managed
	// backends are re-probed periodically; the value is a cached snapshot.
	Availability Availability
	// ObservedAt records when Availability was last refreshed.
	ObservedAt time.Time
	// HandleValid caches the last backend-side validation of Handle. It is
	// only meaningful when Handle is non-empty. The issuance hot path reads
	// this column instead of performing a synchronous handle lookup.
	HandleValid bool
	// Spec is the key spec the entry was created for. It allows re-validation
	// when the Certificate spec changes.
	Spec KeySpec
}

// Table is the concurrency-safe "证书-私钥后端-句柄-可用性" table.
//
// One table is shared by all issuance workers. Reads on the hot path take an
// RLock only and never touch the network: availability is refreshed out of band
// by [Gate.RefreshAvailability], which keeps the 10k-request budget well under
// the 300 ms requirement.
type Table struct {
	mu      sync.RWMutex
	entries map[string]Entry
}

// NewTable returns an empty table.
func NewTable() *Table {
	return &Table{entries: make(map[string]Entry)}
}

// Lookup returns a copy of the row for certificateUID. The boolean is false
// when the certificate has no row yet.
func (t *Table) Lookup(certificateUID string) (Entry, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	entry, ok := t.entries[certificateUID]
	return entry, ok
}

// Upsert inserts or replaces the row for entry.CertificateUID. The
// CertificateUID must be non-empty.
func (t *Table) Upsert(entry Entry) error {
	if entry.CertificateUID == "" {
		return fmt.Errorf("cannot upsert a private key table entry with an empty certificate UID")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries[entry.CertificateUID] = entry
	return nil
}

// SetAvailability updates only the availability columns of an existing row. It
// returns an error if the row does not exist, so callers cannot accidentally
// create half-initialised rows.
func (t *Table) SetAvailability(certificateUID string, availability Availability, observedAt time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[certificateUID]
	if !ok {
		return fmt.Errorf("no private key table entry for certificate %q", certificateUID)
	}
	entry.Availability = availability
	entry.ObservedAt = observedAt
	t.entries[certificateUID] = entry
	return nil
}

// SetHandle updates the handle column of an existing row once a backend has
// provisioned the key.
func (t *Table) SetHandle(certificateUID, handle string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[certificateUID]
	if !ok {
		return fmt.Errorf("no private key table entry for certificate %q", certificateUID)
	}
	entry.Handle = handle
	t.entries[certificateUID] = entry
	return nil
}

// SetHandleValid updates the cached handle-validation column of an existing
// row.
func (t *Table) SetHandleValid(certificateUID string, valid bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.entries[certificateUID]
	if !ok {
		return fmt.Errorf("no private key table entry for certificate %q", certificateUID)
	}
	entry.HandleValid = valid
	t.entries[certificateUID] = entry
	return nil
}

// Remove deletes the row for certificateUID, if any.
func (t *Table) Remove(certificateUID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, certificateUID)
}

// Snapshot returns a point-in-time copy of every row, keyed by certificate UID.
func (t *Table) Snapshot() map[string]Entry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]Entry, len(t.entries))
	for uid, entry := range t.entries {
		out[uid] = entry
	}
	return out
}

// Len returns the number of rows.
func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.entries)
}

// BackendAvailable reports whether backendID currently has at least one row
// whose cached availability is available. The boolean is false when no row
// references the backend yet, in which case callers treat the backend as
// provision-time checked rather than unavailable.
func (t *Table) BackendAvailable(backendID string, isFresh func(Entry) bool) (bool, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, entry := range t.entries {
		if entry.BackendID == backendID {
			return isFresh(entry) && entry.Availability == AvailabilityAvailable, true
		}
	}
	return false, false
}
