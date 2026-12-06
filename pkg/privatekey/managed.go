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
	"fmt"
	"sync"
)

// ManagedClient is the narrow contract a concrete KMS or HSM integration must
// fulfil. Real implementations wrap the vendor SDK (cloud KMS clients, PKCS#11
// modules, ...); [FakeManagedClient] provides an in-memory implementation for
// tests and dry-run deployments.
//
// The key material is never returned: callers only ever see opaque handles.
type ManagedClient interface {
	// Ping verifies connectivity to the managed backend.
	Ping(ctx context.Context) error
	// CreateKey provisions a new key for spec and returns its handle.
	CreateKey(ctx context.Context, spec KeySpec) (handle string, err error)
	// HasKey reports whether handle still resolves to a usable key whose spec
	// matches the one stored in the table.
	HasKey(ctx context.Context, handle string, spec KeySpec) (bool, error)
}

// ManagedBackend adapts a [ManagedClient] to the [Backend] interface. It is
// shared by the KMS and HSM families; only [Backend.Type] differs.
type ManagedBackend struct {
	id           string
	backendType  BackendType
	client       ManagedClient
	capabilities Capabilities
}

// NewKMSBackend wraps client as a KMS-family backend with the given ID and
// advertised capabilities.
func NewKMSBackend(id string, client ManagedClient, capabilities Capabilities) *ManagedBackend {
	return newManagedBackend(id, BackendKMS, client, capabilities)
}

// NewHSMBackend wraps client as an HSM-family backend with the given ID and
// advertised capabilities.
func NewHSMBackend(id string, client ManagedClient, capabilities Capabilities) *ManagedBackend {
	return newManagedBackend(id, BackendHSM, client, capabilities)
}

func newManagedBackend(id string, backendType BackendType, client ManagedClient, capabilities Capabilities) *ManagedBackend {
	return &ManagedBackend{
		id:           id,
		backendType:  backendType,
		client:       client,
		capabilities: capabilities,
	}
}

func (b *ManagedBackend) ID() string                 { return b.id }
func (b *ManagedBackend) Type() BackendType          { return b.backendType }
func (b *ManagedBackend) Capabilities() Capabilities { return b.capabilities }

func (b *ManagedBackend) Probe(ctx context.Context) error {
	if err := b.client.Ping(ctx); err != nil {
		return newUnavailableError(b.id, err)
	}
	return nil
}

func (b *ManagedBackend) ProvisionKey(ctx context.Context, spec KeySpec) (ProvisionResult, error) {
	if !b.capabilities.Supports(spec) {
		return ProvisionResult{}, newUnsupportedAlgorithmError(b.id, spec)
	}
	if err := b.client.Ping(ctx); err != nil {
		return ProvisionResult{}, newUnavailableError(b.id, err)
	}
	handle, err := b.client.CreateKey(ctx, spec)
	if err != nil {
		return ProvisionResult{}, fmt.Errorf("backend %q failed to create key: %w", b.id, err)
	}
	return ProvisionResult{Handle: handle}, nil
}

func (b *ManagedBackend) CheckHandle(ctx context.Context, handle string, spec KeySpec) error {
	if err := b.client.Ping(ctx); err != nil {
		return newUnavailableError(b.id, err)
	}
	ok, err := b.client.HasKey(ctx, handle, spec)
	if err != nil {
		return newUnavailableError(b.id, err)
	}
	if !ok {
		return newInvalidHandleError(b.id, handle, nil)
	}
	return nil
}

// FakeManagedClient is an in-memory [ManagedClient]. It simulates a real
// managed backend without any network or vendor dependency and supports
// toggling connectivity, expiring handles and overriding capabilities, which
// makes the four compliance edge cases reproducible in unit tests.
type FakeManagedClient struct {
	mu sync.Mutex

	available bool
	nextID    int
	// keys maps handle -> KeySpec. Deleting an entry simulates an expired or
	// rotated handle.
	keys map[string]KeySpec
	// pingErr, when non-nil, is returned by every Ping regardless of
	// available. It models a hard connectivity failure.
	pingErr error
}

// NewFakeManagedClient returns an available, empty fake client.
func NewFakeManagedClient() *FakeManagedClient {
	return &FakeManagedClient{
		available: true,
		keys:      make(map[string]KeySpec),
	}
}

// SetAvailable toggles simulated connectivity.
func (c *FakeManagedClient) SetAvailable(available bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.available = available
}

// SetPingError installs a hard error returned by Ping. Pass nil to clear it.
func (c *FakeManagedClient) SetPingError(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pingErr = err
}

// ExpireHandle deletes handle, simulating key rotation or HSM slot cleanup.
func (c *FakeManagedClient) ExpireHandle(handle string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.keys, handle)
}

// HandleCount returns how many keys the fake currently holds.
func (c *FakeManagedClient) HandleCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.keys)
}

func (c *FakeManagedClient) Ping(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pingErr != nil {
		return c.pingErr
	}
	if !c.available {
		return fmt.Errorf("simulated backend is offline")
	}
	return nil
}

func (c *FakeManagedClient) CreateKey(_ context.Context, spec KeySpec) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.available {
		return "", fmt.Errorf("simulated backend is offline")
	}
	c.nextID++
	handle := fmt.Sprintf("fake-key-%d", c.nextID)
	c.keys[handle] = spec
	return handle, nil
}

func (c *FakeManagedClient) HasKey(_ context.Context, handle string, spec KeySpec) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.available {
		return false, fmt.Errorf("simulated backend is offline")
	}
	stored, ok := c.keys[handle]
	return ok && stored == spec, nil
}

// Compile-time assertion that the fakes and wrappers satisfy the contracts.
var (
	_ Backend       = (*LocalBackend)(nil)
	_ Backend       = (*ManagedBackend)(nil)
	_ ManagedClient = (*FakeManagedClient)(nil)
)
