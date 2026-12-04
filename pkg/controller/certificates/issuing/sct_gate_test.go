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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	coretesting "k8s.io/client-go/testing"

	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/cert-manager/pkg/controller/certificates/issuing/internal"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
	"github.com/cert-manager/cert-manager/pkg/util/sct"
	testcrypto "github.com/cert-manager/cert-manager/test/unit/crypto"
	"github.com/cert-manager/cert-manager/test/unit/gen"
)

// sctGateFixture builds the standard mid-issuance fixture: a Certificate with
// the Issuing condition at revision 1, a Ready/Issued CertificateRequest at
// revision 2 whose status certificate matches the next private key Secret.
func sctGateFixture(t *testing.T) (*testpkg.Builder, *controllerWrapper, *cmapi.Certificate, *testcrypto.CryptoBundle, *corev1.Secret) {
	t.Helper()
	fixedClock.SetTime(fixedClockStart)

	baseCert := gen.Certificate("test",
		gen.SetCertificateIssuer(cmmeta.IssuerReference{Name: "ca-issuer", Kind: "Issuer", Group: "foo.io"}),
		gen.SetCertificateGeneration(3),
		gen.SetCertificateSecretName("output"),
		gen.SetCertificateRenewBefore(&metav1.Duration{Duration: time.Hour * 36}),
		gen.SetCertificateDNSNames("example.com"),
		gen.SetCertificateRevision(1),
		gen.SetCertificateNextPrivateKeySecretName(nextPrivateKeySecretName),
	)
	bundle := testcrypto.MustCreateCryptoBundle(t, baseCert.DeepCopy(), fixedClock)
	metaNow := metav1.NewTime(fixedClockStart)
	issuingCert := gen.CertificateFrom(baseCert.DeepCopy(),
		gen.SetCertificateStatusCondition(cmapi.CertificateCondition{
			Type:               cmapi.CertificateConditionIssuing,
			Status:             cmmeta.ConditionTrue,
			ObservedGeneration: 3,
			LastTransitionTime: &metaNow,
		}),
	)
	nextSecret := &corev1.Secret{
		ObjectMeta: nextPrivateKeySecretMeta(bundle.Certificate),
		Data: map[string][]byte{
			corev1.TLSPrivateKeyKey: bundle.PrivateKeyBytes,
		},
	}
	issuedRequest := gen.CertificateRequestFrom(bundle.CertificateRequestReady,
		gen.AddCertificateRequestAnnotations(map[string]string{
			cmapi.CertificateRequestRevisionAnnotationKey: "2",
		}),
	)

	b := &testpkg.Builder{
		T:                  t,
		Clock:              fixedClock,
		CertManagerObjects: []runtime.Object{issuingCert, issuedRequest},
		KubeObjects:        []runtime.Object{nextSecret},
	}
	b.InitWithRESTConfig()
	t.Cleanup(b.Stop)

	w := controllerWrapper{}
	_, _, err := w.Register(b.Context)
	require.NoError(t, err)
	w.controller.localTemporarySigner = testLocalTemporarySignerFn(bundle.LocalTemporaryCertificateBytes)

	return b, &w, issuingCert, &bundle, nextSecret
}

// captureStatusUpdate prepends a reactor that captures the Certificate object
// sent to the status subresource update.
func captureStatusUpdate(b *testpkg.Builder) *(*cmapi.Certificate) {
	var updated *cmapi.Certificate
	b.FakeCMClient().PrependReactor("update", "certificates", func(action coretesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "status" {
			updated = action.(coretesting.UpdateAction).GetObject().(*cmapi.Certificate)
		}
		return false, nil, nil
	})
	return &updated
}

// alwaysMatchAction returns an ExpectedAction that matches any action with the
// same verb/resource/subresource/namespace; detailed assertions run on the
// captured object in the test's CheckFn/after ProcessItem.
func alwaysMatchStatusAction(namespace string) testpkg.Action {
	return testpkg.NewCustomMatch(
		coretesting.NewUpdateSubresourceAction(
			cmapi.SchemeGroupVersion.WithResource("certificates"), "status", namespace, &cmapi.Certificate{}),
		func(_, _ coretesting.Action) error { return nil },
	)
}

// TestIssuingController_SCTInsufficientRejectsIssuance verifies that a
// non-compliant SCT record drives the explicit rejection path: the Issuing
// condition becomes False with reason SCTValidationFailed, attempts are
// bumped, a warning event is emitted and the Secret update is never called.
func TestIssuingController_SCTInsufficientRejectsIssuance(t *testing.T) {
	b, w, crt, bundle, _ := sctGateFixture(t)

	// The bundle certificate carries no SCT extension; a real Enforcer with an
	// empty registry and a threshold of one therefore returns a
	// non-compliant record through the same Evaluate entry point the
	// controller uses.
	enforcer := sct.NewEnforcer(
		sct.NewStaticRegistry(),
		sct.NewMemoryRecordStore(),
		sct.Policy{MinValidSCTs: 1},
	)
	preRecord, err := enforcer.Evaluate(t.Context(),
		sct.CertificateRef{Namespace: crt.Namespace, Name: crt.Name, Revision: 2},
		bundle.CertificateRequestReady.Status.Certificate)
	require.NoError(t, err)
	require.False(t, preRecord.Compliant)
	expectedEvent := "Warning " + reasonSCTValidationFailed +
		" The certificate request has failed to complete and will be retried: " +
		sctRejectionMessage(preRecord)

	b.ExpectedEvents = []string{expectedEvent}
	b.ExpectedActions = []testpkg.Action{alwaysMatchStatusAction(crt.Namespace)}
	updatedPtr := captureStatusUpdate(b)

	secretsUpdateCalled := false
	w.controller.secretsUpdateData = func(_ context.Context, _ *cmapi.Certificate, _ internal.SecretData) error {
		secretsUpdateCalled = true
		return nil
	}
	w.controller.sctGate = enforcer

	b.Start()
	err = w.controller.ProcessItem(t.Context(), types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name})
	require.NoError(t, err)
	b.CheckAndFinish()

	assert.False(t, secretsUpdateCalled, "the certificate must not be stored in the Secret when SCT compliance fails")
	require.NotNil(t, *updatedPtr)
	updated := *updatedPtr

	cond := apiutil.GetCertificateCondition(updated, cmapi.CertificateConditionIssuing)
	require.NotNil(t, cond, "Issuing condition must be set to False on rejection")
	assert.Equal(t, cmmeta.ConditionFalse, cond.Status)
	assert.Equal(t, reasonSCTValidationFailed, cond.Reason)
	assert.Contains(t, cond.Message, "SCT compliance check rejected")
	assert.Equal(t, int64(3), cond.ObservedGeneration)
	assert.NotNil(t, updated.Status.LastFailureTime)
	require.NotNil(t, updated.Status.FailedIssuanceAttempts)
	assert.Equal(t, 1, *updated.Status.FailedIssuanceAttempts)
}

// stubSCTGate is a test double for sctComplianceGate.
type stubSCTGate struct {
	record  *sct.CertificateSCTRecord
	err     error
	calls   int
	ref     sct.CertificateRef
	certDER []byte
}

func (g *stubSCTGate) Evaluate(_ context.Context, ref sct.CertificateRef, certDER []byte) (*sct.CertificateSCTRecord, error) {
	g.calls++
	g.ref = ref
	g.certDER = certDER
	return g.record, g.err
}

// TestIssuingController_SCTCompliantAllowsIssuance verifies that a compliant
// SCT record is transparent to the existing issuance flow: the Secret data
// update runs with the issued certificate, the Issuing condition is removed
// and the success event is emitted.
func TestIssuingController_SCTCompliantAllowsIssuance(t *testing.T) {
	b, w, crt, bundle, _ := sctGateFixture(t)

	gate := &stubSCTGate{
		record: &sct.CertificateSCTRecord{
			RecordID:  "test-sct-record",
			Compliant: true,
			Policy:    sct.Policy{MinValidSCTs: 2},
			Summary:   sct.Summary{Valid: 2, DistinctValidLogs: 2, RequiredValidSCTs: 2},
			Results:   []sct.SCTValidationResult{{Index: 0, Status: sct.StatusValid}, {Index: 1, Status: sct.StatusValid}},
		},
	}

	b.ExpectedEvents = []string{"Normal Issuing The certificate has been successfully issued"}
	b.ExpectedActions = []testpkg.Action{alwaysMatchStatusAction(crt.Namespace)}
	updatedPtr := captureStatusUpdate(b)

	var capturedData internal.SecretData
	secretsUpdateCalled := false
	w.controller.secretsUpdateData = func(_ context.Context, _ *cmapi.Certificate, data internal.SecretData) error {
		secretsUpdateCalled = true
		capturedData = data
		return nil
	}
	w.controller.sctGate = gate

	b.Start()
	err := w.controller.ProcessItem(t.Context(), types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name})
	require.NoError(t, err)
	b.CheckAndFinish()

	assert.True(t, secretsUpdateCalled, "compliant SCTs must not block the Secret update")
	assert.Equal(t, bundle.CertificateRequestReady.Status.Certificate, capturedData.Certificate)
	assert.Equal(t, bundle.PrivateKeyBytes, capturedData.PrivateKey)
	assert.Equal(t, 1, gate.calls)
	assert.Equal(t, crt.Namespace, gate.ref.Namespace)
	assert.Equal(t, crt.Name, gate.ref.Name)
	assert.Equal(t, 2, gate.ref.Revision)
	assert.Equal(t, bundle.CertificateRequestReady.Status.Certificate, gate.certDER)

	require.NotNil(t, *updatedPtr)
	updated := *updatedPtr
	assert.Nil(t, apiutil.GetCertificateCondition(updated, cmapi.CertificateConditionIssuing),
		"successful issuance removes the Issuing condition")
	require.NotNil(t, updated.Status.Revision)
	assert.Equal(t, 2, *updated.Status.Revision)
	assert.Nil(t, updated.Status.FailedIssuanceAttempts)
}

// TestIssuingController_SCTGateErrorReturns verifies that an infrastructure
// error from the gate aborts the reconcile with an error (triggering retry)
// rather than being treated as a compliance rejection.
func TestIssuingController_SCTGateErrorReturns(t *testing.T) {
	b, w, crt, _, _ := sctGateFixture(t)

	gateErr := assert.AnError
	gate := &stubSCTGate{err: gateErr}
	w.controller.sctGate = gate

	b.Start()
	err := w.controller.ProcessItem(t.Context(), types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name})
	require.ErrorIs(t, err, gateErr)
	assert.Equal(t, 1, gate.calls)

	// No status write or event should occur on a gate infrastructure error.
	assert.Empty(t, b.Events())
}
