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
	"sort"
)

// Registry holds the private key backends known to this controller process.
//
// A registry is built once at startup via [RegistryBuilder] and is afterwards
// read-only, which keeps the hot issuance path lock-free: lookups are plain
// map reads over an immutable map.
type Registry struct {
	backends map[string]Backend
}

// RegistryBuilder accumulates backends before producing the immutable
// [Registry]. It is not safe for concurrent use; build registries during
// process startup only.
type RegistryBuilder struct {
	backends map[string]Backend
}

// NewRegistryBuilder returns an empty builder.
func NewRegistryBuilder() *RegistryBuilder {
	return &RegistryBuilder{backends: make(map[string]Backend)}
}

// Register adds backend. Registering the same backend ID twice, or a nil
// backend, is a programming error and returns an error instead of silently
// replacing the previous entry.
func (b *RegistryBuilder) Register(backend Backend) error {
	if backend == nil {
		return fmt.Errorf("cannot register a nil private key backend")
	}
	id := backend.ID()
	if id == "" {
		return fmt.Errorf("cannot register a private key backend with an empty ID")
	}
	if _, exists := b.backends[id]; exists {
		return fmt.Errorf("private key backend %q is already registered", id)
	}
	b.backends[id] = backend
	return nil
}

// Build freezes the accumulated backends into an immutable registry.
func (b *RegistryBuilder) Build() *Registry {
	frozen := make(map[string]Backend, len(b.backends))
	for id, backend := range b.backends {
		frozen[id] = backend
	}
	return &Registry{backends: frozen}
}

// Get returns the backend registered under id. It returns an
// [UnknownBackendError] when no such backend exists.
func (r *Registry) Get(id string) (Backend, error) {
	if backend, ok := r.backends[id]; ok {
		return backend, nil
	}
	return nil, newUnknownBackendError(id)
}

// IDs returns the registered backend IDs in lexicographic order, useful for
// diagnostics and tests.
func (r *Registry) IDs() []string {
	ids := make([]string, 0, len(r.backends))
	for id := range r.backends {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Len returns the number of registered backends.
func (r *Registry) Len() int { return len(r.backends) }
