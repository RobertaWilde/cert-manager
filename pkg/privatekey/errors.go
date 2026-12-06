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
	"errors"
	"fmt"
)

// DenialReason classifies why the pre-issuance gate rejected a request. It
// lets controllers map denials to Certificate condition reasons and metrics
// labels without string matching.
type DenialReason string

const (
	// ReasonBackendUnknown: no backend is registered under the requested name.
	ReasonBackendUnknown DenialReason = "PrivateKeyBackendUnknown"
	// ReasonUnsupportedAlgorithm: the backend cannot provision the requested
	// key algorithm/size.
	ReasonUnsupportedAlgorithm DenialReason = "PrivateKeyAlgorithmUnsupported"
	// ReasonBackendUnavailable: the backend is registered but currently
	// unreachable or its last probe result is stale.
	ReasonBackendUnavailable DenialReason = "PrivateKeyBackendUnavailable"
	// ReasonHandleInvalid: the stored handle no longer resolves to a usable
	// key in the backend.
	ReasonHandleInvalid DenialReason = "PrivateKeyHandleInvalid"
	// ReasonBackendMismatch: a certificate is bound to a different backend
	// than the one named in its current spec.
	ReasonBackendMismatch DenialReason = "PrivateKeyBackendMismatch"
)

// BackendError is the common type for every error produced by this package.
// Reason allows programmatic handling; BackendID names the backend involved
// (empty when no backend could be resolved).
type BackendError struct {
	Reason    DenialReason
	BackendID string
	Message   string
	// Cause wraps the underlying error, if any.
	Cause error
}

func (e *BackendError) Error() string {
	prefix := "private key backend"
	if e.BackendID != "" {
		prefix = fmt.Sprintf("private key backend %q", e.BackendID)
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", prefix, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", prefix, e.Message)
}

func (e *BackendError) Unwrap() error { return e.Cause }

func newBackendError(reason DenialReason, backendID, message string, cause error) *BackendError {
	return &BackendError{
		Reason:    reason,
		BackendID: backendID,
		Message:   message,
		Cause:     cause,
	}
}

// UnknownBackendError reports that no backend is registered under backendID.
type UnknownBackendError struct{ *BackendError }

func (e UnknownBackendError) Unwrap() error { return e.BackendError }

func newUnknownBackendError(backendID string) error {
	return UnknownBackendError{newBackendError(
		ReasonBackendUnknown, backendID,
		fmt.Sprintf("backend %q is not registered", backendID), nil)}
}

// UnsupportedAlgorithmError reports that a backend cannot handle the requested
// key spec.
type UnsupportedAlgorithmError struct{ *BackendError }

func (e UnsupportedAlgorithmError) Unwrap() error { return e.BackendError }

func newUnsupportedAlgorithmError(backendID string, spec KeySpec) error {
	return UnsupportedAlgorithmError{newBackendError(
		ReasonUnsupportedAlgorithm, backendID,
		fmt.Sprintf("backend does not support key algorithm %q size %d", spec.Algorithm, spec.Size), nil)}
}

// UnavailableError reports that the backend cannot currently be reached. It is
// considered transient: issuance may be retried after re-probing.
type UnavailableError struct{ *BackendError }

func (e UnavailableError) Unwrap() error { return e.BackendError }

func newUnavailableError(backendID string, cause error) error {
	return UnavailableError{newBackendError(
		ReasonBackendUnavailable, backendID,
		"backend is temporarily unavailable", cause)}
}

// InvalidHandleError reports that a stored key handle no longer resolves to a
// usable key. The entry must be re-provisioned before issuance can continue.
type InvalidHandleError struct{ *BackendError }

func (e InvalidHandleError) Unwrap() error { return e.BackendError }

func newInvalidHandleError(backendID, handle string, cause error) error {
	return InvalidHandleError{newBackendError(
		ReasonHandleInvalid, backendID,
		fmt.Sprintf("key handle %q is no longer valid", handle), cause)}
}

// MismatchError reports that a certificate already stores a key in one backend
// while its spec now names another. The caller must explicitly migrate or
// re-key instead of silently creating a second key.
type MismatchError struct{ *BackendError }

func (e MismatchError) Unwrap() error { return e.BackendError }

func newMismatchError(certificateUID, currentBackendID, requestedBackendID string) error {
	return MismatchError{newBackendError(
		ReasonBackendMismatch, requestedBackendID,
		fmt.Sprintf("certificate %q is bound to backend %q but spec requests %q",
			certificateUID, currentBackendID, requestedBackendID), nil)}
}

// AsBackendError extracts the typed [*BackendError] from err, if present.
func AsBackendError(err error) (*BackendError, bool) {
	var backendErr *BackendError
	return backendErr, errors.As(err, &backendErr)
}

// IsUnavailable reports whether err is a transient backend-unavailable error.
func IsUnavailable(err error) bool {
	backendErr, ok := AsBackendError(err)
	return ok && backendErr.Reason == ReasonBackendUnavailable
}
