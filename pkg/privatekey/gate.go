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
	"time"
)

// Action tells the issuance controller what [Gate.Decide] concluded.
type Action string

const (
	// ActionAllow: an existing, valid key is ready; issuance may proceed.
	ActionAllow Action = "Allow"
	// ActionProvision: no key exists yet; the controller must call
	// [Gate.Provision] before retrying issuance.
	ActionProvision Action = "Provision"
	// ActionDeny: issuance must not proceed. Reason and Error explain why.
	ActionDeny Action = "Deny"
)

// IssuanceRequest is the minimal input the gate needs. It deliberately does
// not import cert-manager API types so the package stays reusable by webhooks,
// controllers and tests alike.
type IssuanceRequest struct {
	// CertificateUID identifies the Certificate (and its [Table] row).
	CertificateUID string
	// Spec is the requested private key spec.
	Spec KeySpec
}

// Decision is the result of a pre-issuance gate evaluation.
type Decision struct {
	Action    Action
	BackendID string
	// Reason and Error are populated only when Action is ActionDeny.
	Reason DenialReason
	Error  error
	// Entry is the table row consulted (zero value when no row exists).
	Entry Entry
}

// Clock allows tests to control probe freshness without real sleeps.
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Gate is the pre-issuance decision point. It combines the registry of
// backends, the selector policy and the certificate/backend/handle/availability
// table, and it is the single place that answers "may this certificate be
// issued right now?".
type Gate struct {
	registry       *Registry
	selector       Selector
	table          *Table
	clock          Clock
	probeFreshness time.Duration
}

// GateOption customises a [Gate].
type GateOption func(*Gate)

// WithClock overrides the clock (tests only).
func WithClock(clock Clock) GateOption {
	return func(g *Gate) { g.clock = clock }
}

// WithProbeFreshness overrides how long a cached availability probe stays
// valid. Stale entries are treated as Unknown and therefore denied until
// refreshed. Defaults to 30 seconds.
func WithProbeFreshness(freshness time.Duration) GateOption {
	return func(g *Gate) { g.probeFreshness = freshness }
}

// NewGate wires the registry, selector and table into a gate.
func NewGate(registry *Registry, selector Selector, table *Table, opts ...GateOption) *Gate {
	g := &Gate{
		registry:       registry,
		selector:       selector,
		table:          table,
		clock:          systemClock{},
		probeFreshness: 30 * time.Second,
	}
	for _, opt := range opts {
		opt(g)
	}
	return g
}

// Decide runs the pre-issuance checks for req. It never performs network I/O:
// backend availability is taken from the table snapshot refreshed by
// [Gate.RefreshAvailability]. This keeps the hot path at a constant number of
// map reads and makes 10 000 decisions finish well inside the 300 ms budget.
//
// Evaluation order:
//  1. resolve the backend via the selector; unknown backend -> deny;
//  2. compare with the existing table row (no row -> Provision; backend
//     switch -> deny until explicitly migrated);
//  3. verify the backend supports the requested algorithm;
//  4. verify the backend's cached availability is fresh and Available;
//  5. validate the cached handle state; invalid handle -> deny.
func (g *Gate) Decide(req IssuanceRequest) Decision {
	backendID := g.selector.SelectBackendID(req.CertificateUID)

	backend, err := g.registry.Get(backendID)
	if err != nil {
		return deny(req, backendID, err)
	}

	entry, rowExists := g.table.Lookup(req.CertificateUID)

	// A backend switch must be detected and denied before capability and
	// availability checks, otherwise an unrelated transient outage or an
	// algorithm gap would mask the configuration error and block the
	// explicit migration path.
	if rowExists && entry.BackendID != backendID {
		return deny(req, backendID,
			newMismatchError(req.CertificateUID, entry.BackendID, backendID))
	}

	if !backend.Capabilities().Supports(req.Spec) {
		return deny(req, backendID, newUnsupportedAlgorithmError(backendID, req.Spec))
	}

	if !rowExists {
		// First time we see this certificate: the backend still has to be
		// available (with a fresh probe) before we attempt to provision into
		// it.
		if !g.isAvailable(backendID) {
			return deny(req, backendID, newUnavailableError(backendID, nil))
		}
		return Decision{Action: ActionProvision, BackendID: backendID}
	}

	if g.freshAvailability(entry) != AvailabilityAvailable {
		return deny(req, backendID, newUnavailableError(backendID, nil))
	}

	// Managed backends address keys by handle; a missing handle means there is
	// nothing to sign with yet and provisioning is required. The local backend
	// uses empty handles.
	if backend.Type() != BackendLocal && entry.Handle == "" {
		return Decision{Action: ActionProvision, BackendID: backendID, Entry: entry}
	}
	if entry.Handle != "" && !entry.HandleValid {
		return deny(req, backendID, newInvalidHandleError(backendID, entry.Handle, nil))
	}

	return Decision{Action: ActionAllow, BackendID: backendID, Entry: entry}
}

// Provision materialises the private key for req in the selected backend and
// records the resulting row. It is called after [Gate.Decide] returns
// ActionProvision. Provision performs real I/O and therefore is not part of the
// 10 000-decision performance budget.
//
// When the certificate already has a row on a different backend, Provision
// refuses rather than silently creating a second key: backend migration is an
// explicit, audited operation.
func (g *Gate) Provision(ctx context.Context, req IssuanceRequest) (Entry, error) {
	backendID := g.selector.SelectBackendID(req.CertificateUID)
	backend, err := g.registry.Get(backendID)
	if err != nil {
		return Entry{}, err
	}

	if existing, ok := g.table.Lookup(req.CertificateUID); ok && existing.BackendID != backendID {
		return Entry{}, newMismatchError(req.CertificateUID, existing.BackendID, backendID)
	}

	result, err := backend.ProvisionKey(ctx, req.Spec)
	if err != nil {
		return Entry{}, err
	}

	now := g.clock.Now()
	entry := Entry{
		CertificateUID: req.CertificateUID,
		BackendID:      backendID,
		Handle:         result.Handle,
		Availability:   AvailabilityAvailable,
		ObservedAt:     now,
		HandleValid:    true,
		Spec:           req.Spec,
	}
	if err := g.table.Upsert(entry); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

// RefreshAvailability re-probes one backend, re-validates every handle stored
// in it and updates the matching table rows. It is meant to be driven by an
// out-of-band health loop so the issuance hot path stays free of network calls.
func (g *Gate) RefreshAvailability(ctx context.Context, backendID string) (Availability, error) {
	backend, err := g.registry.Get(backendID)
	if err != nil {
		return AvailabilityUnknown, err
	}

	now := g.clock.Now()
	availability := AvailabilityAvailable
	if err := backend.Probe(ctx); err != nil {
		if !IsUnavailable(err) {
			return AvailabilityUnknown, err
		}
		availability = AvailabilityUnavailable
	}

	for uid, entry := range g.table.Snapshot() {
		if entry.BackendID != backendID {
			continue
		}
		if err := g.table.SetAvailability(uid, availability, now); err != nil {
			return availability, err
		}
		// While the backend is reachable, re-validate each handle so a key
		// rotation or slot cleanup surfaces as a denial on the next decision.
		// When it is down we leave the previous handle verdict untouched: the
		// availability column already denies issuance.
		if availability == AvailabilityAvailable && entry.Handle != "" {
			valid := true
			if err := backend.CheckHandle(ctx, entry.Handle, entry.Spec); err != nil {
				backendErr, isBackendError := AsBackendError(err)
				if isBackendError && backendErr.Reason == ReasonHandleInvalid {
					valid = false
				} else if isBackendError && backendErr.Reason == ReasonUnsupportedAlgorithm {
					// The certificate's key spec changed to something the
					// backend cannot serve: the existing handle can no longer
					// be used, record it as invalid and keep refreshing.
					valid = false
				} else {
					return availability, err
				}
			}
			if err := g.table.SetHandleValid(uid, valid); err != nil {
				return availability, err
			}
		}
	}
	return availability, nil
}

// isAvailable reports the fresh cached availability of a backend even before a
// table row exists. Availability is derived from rows currently referencing
// the backend; with no rows yet, a backend is considered available (its first
// Provision probes it explicitly).
func (g *Gate) isAvailable(backendID string) bool {
	available, found := g.table.BackendAvailable(backendID, func(entry Entry) bool {
		return g.clock.Now().Before(entry.ObservedAt.Add(g.probeFreshness))
	})
	if !found {
		// No row references the backend yet: its first Provision probes it
		// explicitly, so do not deny based on absent cache data.
		return true
	}
	return available
}

func (g *Gate) freshAvailability(entry Entry) Availability {
	if entry.Availability == AvailabilityAvailable &&
		g.clock.Now().Sub(entry.ObservedAt) <= g.probeFreshness {
		return AvailabilityAvailable
	}
	if entry.Availability == AvailabilityUnavailable {
		return AvailabilityUnavailable
	}
	return AvailabilityUnknown
}

func deny(req IssuanceRequest, backendID string, err error) Decision {
	backendErr, ok := AsBackendError(err)
	if !ok {
		// Every error constructed in this package carries a BackendError.
		// An error without one is a bug; surface it as an availability
		// denial rather than dropping the reason.
		backendErr = &BackendError{Reason: ReasonBackendUnavailable, Message: err.Error()}
	}
	return Decision{
		Action:    ActionDeny,
		BackendID: backendID,
		Reason:    backendErr.Reason,
		Error:     err,
	}
}
