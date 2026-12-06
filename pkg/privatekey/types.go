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

// Package privatekey defines the abstraction layer for private key
// storage backends.
//
// A cert-manager private key can be held in one of three backend families:
//
//   - BackendLocal: the key material is generated in-process and stored in a
//     regular Kubernetes Secret (the historical behaviour).
//   - BackendKMS: the key material never leaves a managed Key Management
//     Service; cert-manager only holds an opaque key handle.
//   - BackendHSM: like KMS, but backed by a Hardware Security Module.
//
// Every issuance request is routed through [Gate.Decide], which consults the
// certificate-to-backend mapping ([Table]) and the live capability/availability
// information of the selected backend before any certificate signing request is
// produced. An unavailable or incapable backend makes the gate deny issuance;
// the controller must surface the typed denial instead of falling back to a
// local Secret.
package privatekey

import (
	"context"
	"crypto"
	"time"
)

// BackendType identifies the family of a private key backend.
type BackendType string

const (
	// BackendLocal generates and stores key material locally, inside a
	// Kubernetes Secret.
	BackendLocal BackendType = "Local"
	// BackendKMS stores key material in a managed Key Management Service.
	BackendKMS BackendType = "KMS"
	// BackendHSM stores key material in a managed Hardware Security Module.
	BackendHSM BackendType = "HSM"
)

// Algorithm is the key algorithm requested by a Certificate's
// spec.privateKey.algorithm. The values mirror the cert-manager v1 API.
type Algorithm string

const (
	RSA     Algorithm = "RSA"
	ECDSA   Algorithm = "ECDSA"
	Ed25519 Algorithm = "Ed25519"
	MLDSA   Algorithm = "MLDSA"
)

// KeySpec is the algorithm-level description of a requested key. Size uses the
// cert-manager conventions: RSA key size in bits, ECDSA curve size (256/384/
// 521), ML-DSA parameter set (44/65/87) and is ignored for Ed25519.
type KeySpec struct {
	Algorithm Algorithm
	Size      int
}

// Availability is the current reachability state of a backend as observed by
// the last health probe.
type Availability string

const (
	// AvailabilityUnknown means the backend has never been probed or the probe
	// result has expired.
	AvailabilityUnknown Availability = "Unknown"
	// AvailabilityAvailable means the backend answered the last health probe
	// successfully within its freshness window.
	AvailabilityAvailable Availability = "Available"
	// AvailabilityUnavailable means the backend is registered but currently
	// unreachable or unhealthy.
	AvailabilityUnavailable Availability = "Unavailable"
)

// Health is the result of a backend availability probe together with the time
// at which it was observed.
type Health struct {
	Availability Availability
	// ObservedAt is when the probe ran. Zero time means "never probed".
	ObservedAt time.Time
}

// ProvisionResult is what a backend returns after materialising a key.
//
// For managed backends (KMS/HSM) Material is nil and Handle is the opaque
// identifier under which the key lives in the external system. For the local
// backend Handle is empty and Material carries the generated signer, which the
// caller is expected to persist in a Secret.
type ProvisionResult struct {
	// Handle is the backend-local opaque key identifier. Empty for Local.
	Handle string
	// Material is the in-process private key. Nil for managed backends.
	Material crypto.Signer
}

// Backend is a pluggable private key storage backend.
//
// Implementations must be safe for concurrent use. Capabilities describes the
// static, admission-relevant properties of the backend; ProvisionKey creates a
// new key; CheckHandle verifies that a previously returned handle still
// resolves to a usable key of the expected spec.
type Backend interface {
	// ID returns the unique, immutable name under which the backend is
	// registered (for example "kms-production-eu").
	ID() string
	// Type returns the backend family.
	Type() BackendType
	// Capabilities returns the key algorithms the backend supports.
	Capabilities() Capabilities
	// Probe checks whether the backend can currently be reached.
	Probe(ctx context.Context) error
	// ProvisionKey creates a key matching spec and returns its handle (and,
	// for the local backend, its material).
	ProvisionKey(ctx context.Context, spec KeySpec) (ProvisionResult, error)
	// CheckHandle verifies that handle still resolves to a usable key
	// matching spec. It returns an [InvalidHandleError] when the handle is
	// stale and an [UnavailableError] when the backend cannot be reached.
	CheckHandle(ctx context.Context, handle string, spec KeySpec) error
}

// Capabilities lists the key specs a backend is able to provision and use.
type Capabilities struct {
	// Algorithms are the supported key algorithms.
	Algorithms []Algorithm
	// Sizes optionally restricts the accepted sizes per algorithm. An empty
	// slice for an algorithm means any size accepted by cert-manager is
	// allowed.
	Sizes map[Algorithm][]int
}

// Supports reports whether spec is within the backend's capabilities.
func (c Capabilities) Supports(spec KeySpec) bool {
	for _, algorithm := range c.Algorithms {
		if algorithm != spec.Algorithm {
			continue
		}
		sizes := c.Sizes[spec.Algorithm]
		if len(sizes) == 0 {
			return true
		}
		for _, size := range sizes {
			if size == spec.Size {
				return true
			}
		}
		return false
	}
	return false
}
