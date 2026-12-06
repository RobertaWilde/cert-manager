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
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

var testSpec = KeySpec{Algorithm: ECDSA, Size: 256}

func newTestGate(t *testing.T, opts ...GateOption) (*Gate, *FakeManagedClient, *Table, *fakeClock) {
	t.Helper()

	client := NewFakeManagedClient()
	kms := NewKMSBackend("kms-main", client, Capabilities{
		Algorithms: []Algorithm{RSA, ECDSA},
	})
	hsmClient := NewFakeManagedClient()
	hsm := NewHSMBackend("hsm-main", hsmClient, Capabilities{
		Algorithms: []Algorithm{RSA},
		Sizes:      map[Algorithm][]int{RSA: {2048, 4096}},
	})

	builder := NewRegistryBuilder()
	require.NoError(t, builder.Register(NewLocalBackend()))
	require.NoError(t, builder.Register(kms))
	require.NoError(t, builder.Register(hsm))

	table := NewTable()
	selector := StaticSelector{BackendID: "kms-main"}
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}

	allOpts := append([]GateOption{WithClock(clock), WithProbeFreshness(time.Minute)}, opts...)
	gate := NewGate(builder.Build(), selector, table, allOpts...)
	return gate, client, table, clock
}

func provisionedEntry(t *testing.T, gate *Gate, uid string) Entry {
	t.Helper()
	entry, err := gate.Provision(context.Background(), IssuanceRequest{
		CertificateUID: uid,
		Spec:           testSpec,
	})
	require.NoError(t, err)
	return entry
}

// TestDecideUnknownBackend: a backend name that no registry entry resolves to
// must deny issuance rather than falling back to a local Secret.
func TestDecideUnknownBackend(t *testing.T) {
	gate, _, _, _ := newTestGate(t)
	gate.selector = StaticSelector{BackendID: "kms-ghost"}

	decision := gate.Decide(IssuanceRequest{CertificateUID: "cert-1", Spec: testSpec})

	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonBackendUnknown, decision.Reason)
	var unknown UnknownBackendError
	assert.True(t, errors.As(decision.Error, &unknown))
}

// TestDecideUnsupportedAlgorithm: the HSM only accepts RSA 2048/4096, so an
// ECDSA request must be denied before any key material is generated.
func TestDecideUnsupportedAlgorithm(t *testing.T) {
	gate, _, _, _ := newTestGate(t)
	gate.selector = StaticSelector{BackendID: "hsm-main"}

	decision := gate.Decide(IssuanceRequest{CertificateUID: "cert-2", Spec: testSpec})

	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonUnsupportedAlgorithm, decision.Reason)
	var unsupported UnsupportedAlgorithmError
	assert.True(t, errors.As(decision.Error, &unsupported))
	assert.Equal(t, 0, gate.table.Len())
}

// TestDecideBackendTemporarilyUnavailable: once a row exists and the health
// loop marks the backend unavailable, issuance is denied; after recovery the
// same request is allowed again without any controller-side retry logic.
func TestDecideBackendTemporarilyUnavailable(t *testing.T) {
	gate, client, table, clock := newTestGate(t)
	entry := provisionedEntry(t, gate, "cert-3")
	require.NotEmpty(t, entry.Handle)

	client.SetAvailable(false)
	availability, err := gate.RefreshAvailability(context.Background(), "kms-main")
	require.NoError(t, err)
	assert.Equal(t, AvailabilityUnavailable, availability)

	decision := gate.Decide(IssuanceRequest{CertificateUID: "cert-3", Spec: testSpec})
	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonBackendUnavailable, decision.Reason)
	assert.True(t, IsUnavailable(decision.Error))

	client.SetAvailable(true)
	availability, err = gate.RefreshAvailability(context.Background(), "kms-main")
	require.NoError(t, err)
	assert.Equal(t, AvailabilityAvailable, availability)

	decision = gate.Decide(IssuanceRequest{CertificateUID: "cert-3", Spec: testSpec})
	assert.Equal(t, ActionAllow, decision.Action)

	// A probe result older than the freshness window is treated as unknown and
	// also denies issuance.
	clock.Advance(2 * time.Minute)
	decision = gate.Decide(IssuanceRequest{CertificateUID: "cert-3", Spec: testSpec})
	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonBackendUnavailable, decision.Reason)

	row, ok := table.Lookup("cert-3")
	require.True(t, ok)
	assert.Equal(t, "kms-main", row.BackendID)
	assert.NotEmpty(t, row.Handle)
}

// TestDecideHandleExpired: when the external key is rotated or deleted, the
// health loop flips HandleValid to false and issuance is denied with the
// invalid-handle reason.
func TestDecideHandleExpired(t *testing.T) {
	gate, client, _, _ := newTestGate(t)
	entry := provisionedEntry(t, gate, "cert-4")

	client.ExpireHandle(entry.Handle)
	availability, err := gate.RefreshAvailability(context.Background(), "kms-main")
	require.NoError(t, err)
	assert.Equal(t, AvailabilityAvailable, availability)

	decision := gate.Decide(IssuanceRequest{CertificateUID: "cert-4", Spec: testSpec})
	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonHandleInvalid, decision.Reason)
	var invalid InvalidHandleError
	assert.True(t, errors.As(decision.Error, &invalid))
}

// TestDecideBackendSwitch: a certificate whose key lives in one backend must
// not be silently re-keyed into another backend. Both Decide and Provision
// reject the switch; after migrating the row back it issues again.
func TestDecideBackendSwitch(t *testing.T) {
	gate, _, table, _ := newTestGate(t)
	_ = provisionedEntry(t, gate, "cert-5")

	gate.selector = StaticSelector{BackendID: "hsm-main"}
	request := IssuanceRequest{CertificateUID: "cert-5", Spec: KeySpec{Algorithm: RSA, Size: 2048}}

	decision := gate.Decide(request)
	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonBackendMismatch, decision.Reason)
	var mismatch MismatchError
	assert.True(t, errors.As(decision.Error, &mismatch))

	_, err := gate.Provision(context.Background(), request)
	var mismatchErr MismatchError
	assert.True(t, errors.As(err, &mismatchErr))

	// Explicit migration: remove the old row, then provision on the new backend.
	table.Remove("cert-5")
	gate.selector = StaticSelector{BackendID: "hsm-main"}
	newEntry, err := gate.Provision(context.Background(), request)
	require.NoError(t, err)
	assert.Equal(t, "hsm-main", newEntry.BackendID)

	decision = gate.Decide(request)
	assert.Equal(t, ActionAllow, decision.Action)
}

// TestDecideNewCertificateProvisionFlow: a certificate without a row first
// asks for provisioning, then allows once the key exists.
func TestDecideNewCertificateProvisionFlow(t *testing.T) {
	gate, client, _, _ := newTestGate(t)
	request := IssuanceRequest{CertificateUID: "cert-6", Spec: testSpec}

	decision := gate.Decide(request)
	require.Equal(t, ActionProvision, decision.Action)

	entry, err := gate.Provision(context.Background(), request)
	require.NoError(t, err)
	assert.NotEmpty(t, entry.Handle)
	assert.Equal(t, 1, client.HandleCount())

	decision = gate.Decide(request)
	assert.Equal(t, ActionAllow, decision.Action)
}

// TestProvisionRejectsUnavailableBackend: provisioning into an offline backend
// must surface an unavailable error and must not create a table row.
func TestProvisionRejectsUnavailableBackend(t *testing.T) {
	gate, client, table, _ := newTestGate(t)
	client.SetAvailable(false)

	_, err := gate.Provision(context.Background(), IssuanceRequest{
		CertificateUID: "cert-7",
		Spec:           testSpec,
	})
	var unavailable UnavailableError
	assert.True(t, errors.As(err, &unavailable))
	assert.Equal(t, 0, table.Len())
}

// TestDecideNewCertificateDeniedWhenBackendDown: even without an existing row,
// a backend whose cached probe says "unavailable" must block provisioning
// instead of falling back to local key generation.
func TestDecideNewCertificateDeniedWhenBackendDown(t *testing.T) {
	gate, client, _, _ := newTestGate(t)
	_ = provisionedEntry(t, gate, "cert-anchor")

	client.SetAvailable(false)
	availability, err := gate.RefreshAvailability(context.Background(), "kms-main")
	require.NoError(t, err)
	require.Equal(t, AvailabilityUnavailable, availability)

	decision := gate.Decide(IssuanceRequest{CertificateUID: "cert-new", Spec: testSpec})
	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonBackendUnavailable, decision.Reason)
}

// TestDecideNewCertificateDeniedOnStaleProbe: a probe result older than the
// freshness window must be treated as unknown and deny a brand-new
// certificate too.
func TestDecideNewCertificateDeniedOnStaleProbe(t *testing.T) {
	gate, _, _, clock := newTestGate(t)
	_ = provisionedEntry(t, gate, "cert-anchor")

	clock.Advance(2 * time.Minute)
	decision := gate.Decide(IssuanceRequest{CertificateUID: "cert-stale", Spec: testSpec})
	require.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, ReasonBackendUnavailable, decision.Reason)
}

// TestLocalBackendFlow: the local backend never produces a handle, supports
// every cert-manager algorithm and stays available without probes.
func TestLocalBackendFlow(t *testing.T) {
	gate, _, _, _ := newTestGate(t)
	gate.selector = StaticSelector{BackendID: LocalBackendID}
	request := IssuanceRequest{CertificateUID: "cert-8", Spec: testSpec}

	decision := gate.Decide(request)
	require.Equal(t, ActionProvision, decision.Action)

	entry, err := gate.Provision(context.Background(), request)
	require.NoError(t, err)
	assert.Empty(t, entry.Handle)

	decision = gate.Decide(request)
	assert.Equal(t, ActionAllow, decision.Action)

	availability, err := gate.RefreshAvailability(context.Background(), LocalBackendID)
	require.NoError(t, err)
	assert.Equal(t, AvailabilityAvailable, availability)
}

// TestDecide10kUnder300ms guards the performance requirement: ten thousand
// backend decisions must complete in under 300 ms. The hot path performs only
// in-memory map reads; no network call is allowed.
func TestDecide10kUnder300ms(t *testing.T) {
	gate, _, _, _ := newTestGate(t)
	for i := 0; i < 100; i++ {
		uid := "cert-perf-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		_ = provisionedEntry(t, gate, uid)
	}

	requests := make([]IssuanceRequest, 10_000)
	for i := range requests {
		uid := "cert-perf-" + string(rune('a'+(i/100)/26)) + string(rune('a'+(i/100)%26))
		requests[i] = IssuanceRequest{CertificateUID: uid, Spec: testSpec}
	}

	start := time.Now()
	for i := 0; i < 10_000; i++ {
		decision := gate.Decide(requests[i])
		if decision.Action != ActionAllow {
			t.Fatalf("request %d: expected Allow, got %s: %v", i, decision.Action, decision.Error)
		}
	}
	elapsed := time.Since(start)

	assert.Less(t, elapsed, 300*time.Millisecond,
		"10 000 backend decisions took %s, budget is 300 ms", elapsed)
	t.Logf("10 000 decisions completed in %s", elapsed)
}

// TestTableConcurrency exercises the table under parallel readers and writers
// to pin down the locking contract used by the hot path.
func TestTableConcurrency(t *testing.T) {
	table := NewTable()
	var wg sync.WaitGroup

	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				uid := "cert"
				entry := Entry{
					CertificateUID: uid,
					BackendID:      "kms-main",
					Handle:         "h",
					Availability:   AvailabilityAvailable,
					Spec:           testSpec,
				}
				_ = table.Upsert(entry)
				_, _ = table.Lookup(uid)
				_ = table.SetHandleValid(uid, true)
			}
		}(worker)
	}
	wg.Wait()
	assert.Equal(t, 1, table.Len())
}

func TestCapabilitiesSupports(t *testing.T) {
	caps := Capabilities{
		Algorithms: []Algorithm{RSA, ECDSA},
		Sizes: map[Algorithm][]int{
			RSA: {2048, 4096},
		},
	}

	assert.True(t, caps.Supports(KeySpec{Algorithm: RSA, Size: 2048}))
	assert.True(t, caps.Supports(KeySpec{Algorithm: ECDSA, Size: 384}))
	assert.False(t, caps.Supports(KeySpec{Algorithm: RSA, Size: 8192}))
	assert.False(t, caps.Supports(KeySpec{Algorithm: Ed25519}))
}

func TestRegistryRejectsDuplicatesAndUnknown(t *testing.T) {
	builder := NewRegistryBuilder()
	require.NoError(t, builder.Register(NewLocalBackend()))
	assert.Error(t, builder.Register(NewLocalBackend()))

	registry := builder.Build()
	_, err := registry.Get("missing")
	var unknown UnknownBackendError
	assert.True(t, errors.As(err, &unknown))

	backend, err := registry.Get(LocalBackendID)
	require.NoError(t, err)
	assert.Equal(t, BackendLocal, backend.Type())
}
