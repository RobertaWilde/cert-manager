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

// Selector decides which backend ID should hold a certificate's private key.
//
// Implementations typically read the (future) Certificate
// spec.privateKey.backend field and fall back to a cluster-wide default when it
// is unset. Keeping the policy behind an interface means the gate does not
// depend on API types and alternative policies (per-namespace defaults,
// admission-driven routing) can be plugged in.
type Selector interface {
	// SelectBackendID returns the backend ID to use for certificateUID.
	SelectBackendID(certificateUID string) string
}

// StaticSelector always returns the same backend ID. It is the default policy
// when no per-certificate override exists.
type StaticSelector struct {
	BackendID string
}

func (s StaticSelector) SelectBackendID(_ string) string { return s.BackendID }

// OverrideSelector returns a per-certificate backend when one is configured,
// otherwise the default selector's result. It models "explicit backend on the
// Certificate, cluster default otherwise".
type OverrideSelector struct {
	// Overrides maps certificate UID -> backend ID.
	Overrides map[string]string
	// Default is used when no override exists.
	Default Selector
}

func (s OverrideSelector) SelectBackendID(certificateUID string) string {
	if id, ok := s.Overrides[certificateUID]; ok {
		return id
	}
	return s.Default.SelectBackendID(certificateUID)
}
