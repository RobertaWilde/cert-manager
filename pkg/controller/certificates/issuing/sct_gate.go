/*
Copyright The cert-manager Authors.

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

package issuing

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-logr/logr"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/pkg/util/sct"
)

// reasonSCTValidationFailed is the Certificate Issuing condition reason used
// when the SCT compliance gate rejects an issued certificate.
const reasonSCTValidationFailed = "SCTValidationFailed"

// sctComplianceGate is the issuing-controller-facing seam for SCT collection
// and verification. *sct.Enforcer implements it. It is injectable in tests
// and nil when the SCTValidation feature gate is disabled, preserving the
// historical issuance flow exactly.
type sctComplianceGate interface {
	Evaluate(ctx context.Context, ref sct.CertificateRef, certDER []byte) (*sct.CertificateSCTRecord, error)
}

// rejectSCTCompliance records an explicit issuance rejection for a
// non-compliant SCT record by driving the same failure path used for failed
// CertificateRequests: the Issuing condition becomes False with reason
// SCTValidationFailed, attempts/last-failure time are bumped and a warning
// event is emitted. The certificate is never written to the target Secret and
// the Certificate never reaches Ready.
func (c *controller) rejectSCTCompliance(ctx context.Context, log logr.Logger, crt *cmapi.Certificate, record *sct.CertificateSCTRecord) error {
	log.Info("Rejecting issuance: SCT compliance check failed",
		"recordID", record.RecordID,
		"certificate", record.Certificate.Ref.Key(),
		"fingerprint", record.Certificate.FingerprintSHA256,
		"totalEntries", record.Summary.TotalEntries,
		"valid", record.Summary.Valid,
		"malformed", record.Summary.Malformed,
		"unknownLog", record.Summary.UnknownLog,
		"invalidSignature", record.Summary.InvalidSignature,
		"mismatch", record.Summary.Mismatch,
		"distinctValidLogs", record.Summary.DistinctValidLogs,
	)
	for _, result := range record.Results {
		log.V(1).Info("SCT validation result",
			"traceID", result.TraceID,
			"index", result.Index,
			"status", result.Status,
			"logID", result.LogID,
			"logName", result.LogName,
			"reason", result.Reason,
			"duration", result.Duration.String(),
		)
	}

	condition := &cmapi.CertificateRequestCondition{
		Type:    cmapi.CertificateRequestConditionReady,
		Status:  cmmeta.ConditionFalse,
		Reason:  reasonSCTValidationFailed,
		Message: sctRejectionMessage(record),
	}
	return c.failIssueCertificate(ctx, log, crt, condition)
}

// sctRejectionMessage renders the traceable SCT verdict into a compact
// condition/event message. The full per-SCT detail is also emitted as
// structured log fields and persisted in the sct.RecordStore.
func sctRejectionMessage(record *sct.CertificateSCTRecord) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "SCT compliance check rejected the issued certificate: %s",
		strings.Join(record.RejectionReasons, "; "))
	if len(record.Results) > 0 {
		builder.WriteString("; per-SCT results: ")
		parts := make([]string, 0, len(record.Results))
		for _, result := range record.Results {
			logID := result.LogID
			if len(logID) > 12 {
				logID = logID[:12]
			}
			parts = append(parts, fmt.Sprintf("#%d=%s(log=%s)", result.Index, result.Status, logID))
		}
		builder.WriteString(strings.Join(parts, ", "))
	}
	message := builder.String()
	// Kubernetes condition messages and event messages are bounded; keep the
	// human-readable summary within a safe limit while trace IDs remain in
	// logs and the stored record.
	const maxMessageLength = 1024
	if len(message) > maxMessageLength {
		message = message[:maxMessageLength-3] + "..."
	}
	return message
}

// newConfiguredSCTGate returns the production SCT gate when the
// SCTValidation feature gate is enabled, and nil otherwise so the issuance
// flow is unchanged for existing deployments.
func newConfiguredSCTGate() sctComplianceGate {
	if !utilfeature.DefaultFeatureGate.Enabled(feature.SCTValidation) {
		return nil
	}
	return newDefaultSCTGate()
}

// newDefaultSCTGate builds the production SCT gate. It fails closed with an
// empty log registry: operators must register trusted CT logs (or supply a
// configured registry) before enforcement can pass real SCTs.
func newDefaultSCTGate() sctComplianceGate {
	return sct.NewEnforcer(
		sct.NewStaticRegistry(),
		sct.NewMemoryRecordStore(),
		sct.DefaultPolicy(),
	)
}
