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
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/util/sct"
)

// realSCTVectors are the three SCTs embedded in the captured Lloyds Banking
// Group certificate (testdata/real-sct-list.pem), with log IDs and
// timestamps independently recorded by the certificate-transparency-go test
// suite. They exercise the canonical outer-length list framing plus the
// redundant DER OCTET STRING wrapping used by real issuers.
var realSCTVectors = []struct {
	logID     string
	timestamp string
}{
	{"bbd9dfbc1f8a71b593942397aa927b473857950aab52e81a909664368e1ed185", "15a1e1ddc08"}, // Google Skydiver
	{"a4b90990b418581487bb13a2cc67700a3c359804f91bdfb8e377cd0ec80ddc10", "15a1e1ddc1a"}, // Google Pilot
	{"5614069a2fd7c2ecd3f5e1bd44b23ec74676b9bc99115cc0ef949855d689d0dd", "15a1e1ddc40"}, // DigiCert
}

// TestRealWorldSCTList decodes the SCT list embedded in a real CT-enabled
// certificate and verifies the per-entry trace record is produced for every
// SCT. With an empty registry all three are reported as unknown logs, which
// is the expected first gate for an unconfigured registry.
func TestRealWorldSCTList(t *testing.T) {
	t.Parallel()

	pemBytes, err := os.ReadFile(filepath.Join("testdata", "real-sct-list.pem"))
	require.NoError(t, err)

	cert, err := sct.ParseCertificateBytes(pemBytes)
	require.NoError(t, err)

	payload, found := sct.ExtractSCTListExtension(cert)
	require.True(t, found, "real certificate must carry the SCT list extension")

	scts, err := sct.DecodeSCTList(payload)
	require.NoError(t, err)
	require.Len(t, scts, len(realSCTVectors))

	for i, vector := range realSCTVectors {
		expectedTS, err := strconv.ParseUint(vector.timestamp, 16, 64)
		require.NoError(t, err)
		assert.Equal(t, vector.logID, scts[i].LogID.Hex(), "SCT %d log ID", i)
		assert.Equal(t, expectedTS, scts[i].Timestamp, "SCT %d timestamp", i)
		assert.Equal(t, uint8(4), scts[i].HashAlgorithm, "SCT %d SHA-256", i)
		assert.Equal(t, uint8(3), scts[i].SignatureAlgorithm, "SCT %d ECDSA", i)
		assert.Len(t, scts[i].Signature, 71, "SCT %d DER ECDSA signature", i)
		assert.Equal(t, sct.VersionV1, scts[i].Version)
	}

	// The full record pipeline traces every real SCT entry.
	record, err := sct.NewValidator(sct.NewStaticRegistry()).ValidateCertificate(
		t.Context(), sct.CertificateRef{Namespace: "default", Name: "real-lloyds"}, cert, sct.DefaultPolicy())
	require.NoError(t, err)
	require.Len(t, record.SCTList.Entries, 3)
	require.Len(t, record.Results, 3)
	assert.False(t, record.Compliant, "empty registry cannot trust any real log")
	assert.Equal(t, 3, record.Summary.UnknownLog)
	assert.Equal(t, 0, record.Summary.Valid)
	for i, result := range record.Results {
		assert.Equal(t, sct.StatusUnknownLog, result.Status, "SCT %d", i)
		assert.Equal(t, record.SCTList.Entries[i].TraceID, result.TraceID)
		assert.Equal(t, realSCTVectors[i].logID, result.LogID)
	}
}
