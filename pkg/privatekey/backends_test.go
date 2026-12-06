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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLocalBackendProvisionsEveryAlgorithm(t *testing.T) {
	backend := NewLocalBackend()
	assert.Equal(t, LocalBackendID, backend.ID())
	assert.Equal(t, BackendLocal, backend.Type())
	require.NoError(t, backend.Probe(context.Background()))

	specs := []KeySpec{
		{Algorithm: RSA, Size: 2048},
		{Algorithm: ECDSA, Size: 256},
		{Algorithm: Ed25519},
		{Algorithm: MLDSA, Size: 44},
	}
	for _, spec := range specs {
		result, err := backend.ProvisionKey(context.Background(), spec)
		require.NoError(t, err, spec.Algorithm)
		assert.NotNil(t, result.Material, spec.Algorithm)
		assert.Empty(t, result.Handle, spec.Algorithm)
	}

	rsaKey, err := backend.ProvisionKey(context.Background(), KeySpec{Algorithm: RSA})
	require.NoError(t, err)
	assert.IsType(t, &rsa.PrivateKey{}, rsaKey.Material)

	ecKey, err := backend.ProvisionKey(context.Background(), KeySpec{Algorithm: ECDSA})
	require.NoError(t, err)
	assert.IsType(t, &ecdsa.PrivateKey{}, ecKey.Material)

	edKey, err := backend.ProvisionKey(context.Background(), KeySpec{Algorithm: Ed25519})
	require.NoError(t, err)
	assert.IsType(t, ed25519.PrivateKey{}, edKey.Material)
}

func TestLocalBackendRejectsUnknownAlgorithm(t *testing.T) {
	backend := NewLocalBackend()
	_, err := backend.ProvisionKey(context.Background(), KeySpec{Algorithm: "Rabin"})
	var unsupported UnsupportedAlgorithmError
	assert.True(t, errors.As(err, &unsupported))

	assert.Error(t, backend.CheckHandle(context.Background(), "unexpected-handle", testSpec))
	assert.NoError(t, backend.CheckHandle(context.Background(), "", testSpec))
}

func TestManagedBackendProvisionAndCheckHandle(t *testing.T) {
	client := NewFakeManagedClient()
	backend := NewKMSBackend("kms-1", client, Capabilities{Algorithms: []Algorithm{ECDSA, RSA}})

	assert.Equal(t, "kms-1", backend.ID())
	assert.Equal(t, BackendKMS, backend.Type())

	result, err := backend.ProvisionKey(context.Background(), testSpec)
	require.NoError(t, err)
	assert.NotEmpty(t, result.Handle)
	assert.Nil(t, result.Material, "managed backends must never expose key material")

	require.NoError(t, backend.CheckHandle(context.Background(), result.Handle, testSpec))

	client.ExpireHandle(result.Handle)
	err = backend.CheckHandle(context.Background(), result.Handle, testSpec)
	var invalid InvalidHandleError
	assert.True(t, errors.As(err, &invalid))
}

func TestManagedBackendUnavailable(t *testing.T) {
	client := NewFakeManagedClient()
	backend := NewHSMBackend("hsm-1", client, Capabilities{Algorithms: []Algorithm{RSA}})

	client.SetAvailable(false)

	err := backend.Probe(context.Background())
	var unavailable UnavailableError
	assert.True(t, errors.As(err, &unavailable))

	_, err = backend.ProvisionKey(context.Background(), KeySpec{Algorithm: RSA, Size: 2048})
	assert.True(t, errors.As(err, &unavailable))

	err = backend.CheckHandle(context.Background(), "any", testSpec)
	assert.True(t, errors.As(err, &unavailable))
}

func TestManagedBackendCapabilityCheck(t *testing.T) {
	client := NewFakeManagedClient()
	backend := NewKMSBackend("kms-rsa", client, Capabilities{
		Algorithms: []Algorithm{RSA},
		Sizes:      map[Algorithm][]int{RSA: {2048}},
	})

	_, err := backend.ProvisionKey(context.Background(), testSpec)
	var unsupported UnsupportedAlgorithmError
	assert.True(t, errors.As(err, &unsupported))

	_, err = backend.ProvisionKey(context.Background(), KeySpec{Algorithm: RSA, Size: 8192})
	assert.True(t, errors.As(err, &unsupported))
	assert.Equal(t, 0, client.HandleCount(), "no key must be created for an unsupported spec")
}

func TestFakeManagedClientPingError(t *testing.T) {
	client := NewFakeManagedClient()
	client.SetPingError(errors.New("connection reset"))

	assert.Error(t, client.Ping(context.Background()))
	// Ping failures are surfaced through the backend wrapper; the fake client
	// itself keeps serving key operations while a ping error is installed.
	handle, err := client.CreateKey(context.Background(), testSpec)
	require.NoError(t, err)
	ok, err := client.HasKey(context.Background(), handle, testSpec)
	require.NoError(t, err)
	assert.True(t, ok)

	client.SetPingError(nil)
	assert.NoError(t, client.Ping(context.Background()))
}

func TestRegistryBuilderValidation(t *testing.T) {
	builder := NewRegistryBuilder()
	assert.Error(t, builder.Register(nil))

	emptyID := NewKMSBackend("", NewFakeManagedClient(), Capabilities{})
	assert.Error(t, builder.Register(emptyID))

	require.NoError(t, builder.Register(NewLocalBackend()))
	assert.Equal(t, []string{LocalBackendID}, builder.Build().IDs())
}

func TestTableUpsertAndMutations(t *testing.T) {
	table := NewTable()
	entry := Entry{
		CertificateUID: "cert",
		BackendID:      "kms",
		Handle:         "h-1",
		Availability:   AvailabilityAvailable,
		Spec:           testSpec,
	}
	require.NoError(t, table.Upsert(entry))
	assert.Error(t, table.Upsert(Entry{}))

	got, ok := table.Lookup("cert")
	require.True(t, ok)
	assert.Equal(t, entry, got)

	require.NoError(t, table.SetHandleValid("cert", false))
	got, _ = table.Lookup("cert")
	assert.False(t, got.HandleValid)

	assert.Error(t, table.SetAvailability("missing", AvailabilityAvailable, time.Now()))
	assert.Error(t, table.SetHandle("missing", "x"))
	assert.Error(t, table.SetHandleValid("missing", true))

	table.Remove("cert")
	_, ok = table.Lookup("cert")
	assert.False(t, ok)
}

func TestOverrideSelector(t *testing.T) {
	selector := OverrideSelector{
		Overrides: map[string]string{"cert-a": "hsm"},
		Default:   StaticSelector{BackendID: LocalBackendID},
	}
	assert.Equal(t, "hsm", selector.SelectBackendID("cert-a"))
	assert.Equal(t, LocalBackendID, selector.SelectBackendID("cert-b"))
}
