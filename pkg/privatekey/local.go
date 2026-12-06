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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

// LocalBackendID is the well-known ID of the in-process, Secret-backed backend.
const LocalBackendID = "local"

// LocalBackend generates key material in-process. The returned signer is
// persisted by the caller in a regular Kubernetes Secret, which preserves the
// historical cert-manager behaviour. It always reports Available: there is no
// external dependency that can fail.
type LocalBackend struct {
	id           string
	capabilities Capabilities
}

// NewLocalBackend returns the local backend. The default capabilities cover
// every algorithm cert-manager can issue with.
func NewLocalBackend() *LocalBackend {
	return &LocalBackend{
		id: LocalBackendID,
		capabilities: Capabilities{
			Algorithms: []Algorithm{RSA, ECDSA, Ed25519, MLDSA},
		},
	}
}

func (b *LocalBackend) ID() string                 { return b.id }
func (b *LocalBackend) Type() BackendType          { return BackendLocal }
func (b *LocalBackend) Capabilities() Capabilities { return b.capabilities }

// Probe always succeeds: the local backend has no external health dependency.
func (b *LocalBackend) Probe(_ context.Context) error { return nil }

func (b *LocalBackend) ProvisionKey(_ context.Context, spec KeySpec) (ProvisionResult, error) {
	if !b.capabilities.Supports(spec) {
		return ProvisionResult{}, newUnsupportedAlgorithmError(b.id, spec)
	}
	signer, err := generateKey(spec)
	if err != nil {
		return ProvisionResult{}, err
	}
	return ProvisionResult{Material: signer}, nil
}

// CheckHandle for the local backend only applies to Secret-stored material,
// which has no external handle. The gate therefore verifies local keys by
// presence of material rather than a handle; any non-empty handle is rejected
// because local keys never produce one.
func (b *LocalBackend) CheckHandle(_ context.Context, handle string, _ KeySpec) error {
	if handle != "" {
		return newInvalidHandleError(b.id, handle, nil)
	}
	return nil
}

func generateKey(spec KeySpec) (crypto.Signer, error) {
	switch spec.Algorithm {
	case RSA:
		size := spec.Size
		if size == 0 {
			size = 2048
		}
		key, err := rsa.GenerateKey(rand.Reader, size)
		if err != nil {
			return nil, fmt.Errorf("failed to generate RSA key: %w", err)
		}
		return key, nil
	case ECDSA:
		curve, err := ecdsaCurve(spec.Size)
		if err != nil {
			return nil, err
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
		}
		return key, nil
	case Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate Ed25519 key: %w", err)
		}
		return key, nil
	case MLDSA:
		params, err := mldsaParameters(spec.Size)
		if err != nil {
			return nil, err
		}
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			return nil, fmt.Errorf("failed to generate ML-DSA key: %w", err)
		}
		return key, nil
	default:
		return nil, newUnsupportedAlgorithmError(LocalBackendID, spec)
	}
}

func ecdsaCurve(size int) (elliptic.Curve, error) {
	switch size {
	case 0, 256:
		return elliptic.P256(), nil
	case 384:
		return elliptic.P384(), nil
	case 521:
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve size: %d", size)
	}
}

func mldsaParameters(size int) (mldsa.Parameters, error) {
	switch size {
	case 0, 44:
		return mldsa.MLDSA44(), nil
	case 65:
		return mldsa.MLDSA65(), nil
	case 87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unsupported ML-DSA parameter set: %d", size)
	}
}
