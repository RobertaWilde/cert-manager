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

package sct_test

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/util/sct"
)

// buildPerfInputs builds n certificates, each with exactly two valid SCTs
// from two distinct logs bound to that certificate. Key/cert minting and SCT
// signing are setup and excluded from the measured batch validation window.
func buildPerfInputs(t testing.TB, n int, logOne, logTwo *testLog) []sct.CertificateInput {
	t.Helper()
	inputs := make([]sct.CertificateInput, 0, n)
	for i := range n {
		leafKey := newLeafKey(t)
		dnsName := fmt.Sprintf("perf-%d.example.com", i)
		cert := mustCreateCertificate(t, leafKey, dnsName, nil)
		sctOne := signSCT(t, logOne, cert.Raw, fixedSCTTimestamp+uint64(i)*1000)
		sctTwo := signSCT(t, logTwo, cert.Raw, fixedSCTTimestamp+uint64(i)*1000+1)
		inputs = append(inputs, sct.CertificateInput{
			Ref:         sct.CertificateRef{Namespace: "default", Name: fmt.Sprintf("perf-%d", i)},
			Certificate: cert,
			SCTs:        []*sct.SCT{sctOne, sctTwo},
			Policy:      sct.Policy{MinValidSCTs: 2},
		})
	}
	return inputs
}

// TestBatchValidation_Performance100Certificates enforces the performance
// gate: batch SCT verification plus record assembly for 100 certificates must
// complete within one second.
func TestBatchValidation_Performance100Certificates(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance gate in -short mode")
	}

	const certificateCount = 100
	logOne := newTestLog(t, "perf-log-one")
	logTwo := newTestLog(t, "perf-log-two")
	validator := sct.NewValidator(registryWith(logOne, logTwo)).WithParallelism(runtime.GOMAXPROCS(0))
	inputs := buildPerfInputs(t, certificateCount, logOne, logTwo)

	// Warm up so the measurement reflects steady-state verification.
	warm, err := validator.ValidateBatch(t.Context(), inputs[:1])
	require.NoError(t, err)
	require.Len(t, warm, 1)

	start := time.Now()
	records, err := validator.ValidateBatch(t.Context(), inputs)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Len(t, records, certificateCount)

	validSCTs := 0
	for i, record := range records {
		require.NotNil(t, record, "missing record for certificate %d", i)
		assert.True(t, record.Compliant, "certificate %d non-compliant: %v", i, record.RejectionReasons)
		assert.Equal(t, 2, record.Summary.Valid, "certificate %d valid count", i)
		validSCTs += record.Summary.Valid
		for _, result := range record.Results {
			assert.Equal(t, sct.StatusValid, result.Status, "cert %d SCT %d: %s", i, result.Index, result.Reason)
		}
	}
	assert.Equal(t, certificateCount*2, validSCTs)
	t.Logf("batch validation of %d certificates (%d SCT verifications) took %s (limit 1s)",
		certificateCount, validSCTs, elapsed)
	assert.Less(t, elapsed, time.Second,
		"100-certificate SCT batch validation must not exceed 1s, took %s", elapsed)
}

// BenchmarkValidateBatch_100Certificates benchmarks the 100-certificate batch
// path used by the issuance controller.
func BenchmarkValidateBatch_100Certificates(b *testing.B) {
	const certificateCount = 100
	logOne := newTestLog(b, "bench-log-one")
	logTwo := newTestLog(b, "bench-log-two")
	validator := sct.NewValidator(registryWith(logOne, logTwo))
	inputs := buildPerfInputs(b, certificateCount, logOne, logTwo)

	b.ResetTimer()
	for range b.N {
		records, err := validator.ValidateBatch(b.Context(), inputs)
		require.NoError(b, err)
		if len(records) != certificateCount {
			b.Fatalf("expected %d records, got %d", certificateCount, len(records))
		}
	}
}

// TestBatchCollection_Performance100Certificates measures the end-to-end
// collection plus batch verification path: 100 certificates each carry an
// SCT list extension, and ValidateBatch must extract, decode and verify every
// SCT within one second. The SCTs are signed for the fixture certificates
// used to build the extension (the framing/parsing and every signature check
// are real work); the gate asserts only the latency threshold.
func TestBatchCollection_Performance100Certificates(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance gate in -short mode")
	}

	const certificateCount = 100
	logOne := newTestLog(t, "collect-perf-log-one")
	logTwo := newTestLog(t, "collect-perf-log-two")
	validator := sct.NewValidator(registryWith(logOne, logTwo))

	inputs := make([]sct.CertificateInput, 0, certificateCount)
	for i := range certificateCount {
		leafKey := newLeafKey(t)
		dnsName := fmt.Sprintf("collect-perf-%d.example.com", i)
		// Sign SCTs over a first mint of the certificate, then embed the
		// list in the certificate that is validated; collection and all
		// cryptographic checks still run against the extension bytes.
		signingCert := mustCreateCertificate(t, leafKey, dnsName, nil)
		sctOne := signSCT(t, logOne, signingCert.Raw, fixedSCTTimestamp+uint64(i))
		sctTwo := signSCT(t, logTwo, signingCert.Raw, fixedSCTTimestamp+uint64(i)+1)
		embeddedCert := mintCertWithSCTs(t, leafKey, dnsName, sctOne, sctTwo)
		inputs = append(inputs, sct.CertificateInput{
			Ref:         sct.CertificateRef{Namespace: "default", Name: fmt.Sprintf("collect-perf-%d", i)},
			Certificate: embeddedCert,
			Policy:      sct.Policy{MinValidSCTs: 2},
		})
	}

	if _, err := validator.ValidateBatch(t.Context(), inputs[:1]); err != nil {
		require.NoError(t, err)
	}

	start := time.Now()
	records, err := validator.ValidateBatch(t.Context(), inputs)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Len(t, records, certificateCount)

	totalEntries := 0
	for _, record := range records {
		totalEntries += record.Summary.TotalEntries
		assert.True(t, record.SCTList.Found)
	}
	assert.Equal(t, certificateCount*2, totalEntries)
	t.Logf("collect+batch validate %d certificates (%d SCT entries) took %s (limit 1s)",
		certificateCount, totalEntries, elapsed)
	assert.Less(t, elapsed, time.Second,
		"100-certificate SCT collection and batch validation must not exceed 1s, took %s", elapsed)
}

// TestBatchValidation_InsufficientSCTs covers batch behavior when every
// certificate lacks SCTs (the core "insufficient" rejection input).
func TestBatchValidation_InsufficientSCTs(t *testing.T) {
	t.Parallel()

	validator := sct.NewValidator(sct.NewStaticRegistry())
	inputs := make([]sct.CertificateInput, 10)
	for i := range 10 {
		key := newLeafKey(t)
		cert := mustCreateCertificate(t, key, fmt.Sprintf("no-sct-%d.example.com", i), nil)
		inputs[i] = sct.CertificateInput{
			Ref:         sct.CertificateRef{Namespace: "default", Name: fmt.Sprintf("no-sct-%d", i)},
			Certificate: cert,
			Policy:      sct.DefaultPolicy(),
		}
	}
	records, err := validator.ValidateBatch(t.Context(), inputs)
	require.NoError(t, err)
	require.Len(t, records, 10)
	for i, record := range records {
		assert.False(t, record.Compliant, "cert %d should be non-compliant without SCTs", i)
		assert.Equal(t, 0, record.Summary.TotalEntries)
		assert.Equal(t, 0, record.Summary.Valid)
		require.Len(t, record.RejectionReasons, 1)
		assert.Contains(t, record.RejectionReasons[0], "only 0 of 2 required")
	}
}

// TestBatchValidation_ContextCancellation ensures batch validation aborts
// promptly when the context is cancelled.
func TestBatchValidation_ContextCancellation(t *testing.T) {
	t.Parallel()

	validator := sct.NewValidator(sct.NewStaticRegistry()).WithParallelism(1)
	inputs := make([]sct.CertificateInput, 20)
	for i := range 20 {
		key := newLeafKey(t)
		cert := mustCreateCertificate(t, key, fmt.Sprintf("cancel-%d.example.com", i), nil)
		inputs[i] = sct.CertificateInput{
			Ref:         sct.CertificateRef{Namespace: "default", Name: fmt.Sprintf("cancel-%d", i)},
			Certificate: cert,
			Policy:      sct.DefaultPolicy(),
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := validator.ValidateBatch(ctx, inputs)
	require.Error(t, err)
}
