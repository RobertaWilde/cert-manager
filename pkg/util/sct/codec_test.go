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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/util/sct"
)

// TestCodec_RoundTripAndExtension covers SCT wire encode/decode parity,
// X.509 extension extraction, double OCTET STRING wrapping tolerance and
// PEM/DER parsing.
func TestCodec_RoundTripAndExtension(t *testing.T) {
	t.Parallel()

	log := newTestLog(t, "codec-log")
	leafKey := newLeafKey(t)
	cert := mustCreateCertificate(t, leafKey, "codec.example.com", nil)
	sctValue := signSCT(t, log, cert.Raw, fixedSCTTimestamp)

	list, err := sct.EncodeSCTList([]*sct.SCT{sctValue})
	require.NoError(t, err)
	decoded, err := sct.DecodeSCTList(list)
	require.NoError(t, err)
	require.Len(t, decoded, 1)
	assert.Equal(t, sctValue.LogID, decoded[0].LogID)
	assert.Equal(t, sctValue.Timestamp, decoded[0].Timestamp)
	assert.Equal(t, sctValue.Extensions, decoded[0].Extensions)
	assert.Equal(t, sctValue.HashAlgorithm, decoded[0].HashAlgorithm)
	assert.Equal(t, sctValue.SignatureAlgorithm, decoded[0].SignatureAlgorithm)
	assert.Equal(t, sctValue.Signature, decoded[0].Signature)
	assert.Equal(t, sct.VersionV1, decoded[0].Version)

	// Extension extraction from a certificate minted with the list.
	certWithExt := mintCertWithSCTs(t, leafKey, "codec.example.com", sctValue)
	extracted, found := sct.ExtractSCTListExtension(certWithExt)
	require.True(t, found)
	assert.Equal(t, list, extracted)

	// The collected entry records carry trace IDs and raw base64.
	record, err := sct.NewValidator(registryWith(log)).ValidateCertificate(
		t.Context(), testRef("codec"), certWithExt, sct.DefaultPolicy())
	require.NoError(t, err)
	require.Len(t, record.SCTList.Entries, 1)
	assert.NotEmpty(t, record.SCTList.Entries[0].RawBase64)
	assert.Equal(t, record.SCTList.Entries[0].TraceID, record.Results[0].TraceID)

	// A certificate without the extension reports not found and yields an
	// empty record that fails the default count policy.
	plainCert := mustCreateCertificate(t, leafKey, "plain.example.com", nil)
	_, found = sct.ExtractSCTListExtension(plainCert)
	assert.False(t, found)
	plainRecord, err := sct.NewValidator(sct.NewStaticRegistry()).ValidateCertificate(
		t.Context(), testRef("plain"), plainCert, sct.DefaultPolicy())
	require.NoError(t, err)
	assert.False(t, plainRecord.Compliant)
	assert.Equal(t, 0, plainRecord.Summary.TotalEntries)

	// Double-wrapped extension value (ASN.1 OCTET STRING around the list) is
	// normalized to the raw list.
	wrapped, err := asn1.Marshal(list)
	require.NoError(t, err)
	doubleWrappedCert := mustCreateCertificate(t, leafKey, "double.example.com", func(template *x509.Certificate) {
		template.ExtraExtensions = []pkix.Extension{{
			Id:       sct.SCTListExtensionOIDIdentifier,
			Critical: false,
			Value:    wrapped,
		}}
	})
	extracted, found = sct.ExtractSCTListExtension(doubleWrappedCert)
	require.True(t, found)
	assert.Equal(t, list, extracted)

	// Truncated list framing is reported as an error, not a panic.
	_, err = sct.DecodeSCTList([]byte{0x00, 0x80, 0x01, 0x02})
	require.Error(t, err)

	// A bare frame sequence (no outer list length) with a malformed trailing
	// entry is captured per entry instead of aborting the whole list.
	sctRaw, err := sct.MarshalSCT(sctValue)
	require.NoError(t, err)
	badList := make([]byte, 0, len(sctRaw)+7)
	var frameLen [2]byte
	binary.BigEndian.PutUint16(frameLen[:], uint16(len(sctRaw)))
	badList = append(badList, frameLen[:]...)
	badList = append(badList, sctRaw...)
	badList = append(badList, 0x00, 0x03, 0xff, 0xff, 0xff)
	entries, err := sct.CollectSCTEntriesBytes(badList)
	require.NoError(t, err, "frame-level list structure is intact; per-SCT decode errors are recorded")
	require.Len(t, entries, 2)
	assert.NoError(t, entries[0].ParseError)
	assert.Error(t, entries[1].ParseError)

	// PEM input is accepted by the DER/PEM parser.
	pemBytes := pemEncodeCertificate(t, certWithExt.Raw)
	parsed, err := sct.ParseCertificateBytes(pemBytes)
	require.NoError(t, err)
	assert.Equal(t, certWithExt.Raw, parsed.Raw)

	// Empty input is rejected.
	_, err = sct.ParseCertificateBytes(nil)
	require.Error(t, err)
}

// TestLogIDDerivation checks RFC 6962 log ID derivation and registry
// behavior.
func TestLogIDDerivationAndRegistry(t *testing.T) {
	t.Parallel()

	log := newTestLog(t, "id-log")
	assert.Len(t, log.id, 32)
	assert.Equal(t, log.id.Hex(), log.info.ID.Hex())

	registry := sct.NewStaticRegistry()
	require.NoError(t, registry.AddLog(log.info))
	assert.Equal(t, 1, registry.Len())
	lookedUp, ok := registry.LookupLog(log.id)
	require.True(t, ok)
	assert.Equal(t, log.name, lookedUp.Name)

	_, ok = registry.LookupLog([32]byte{1, 2, 3})
	assert.False(t, ok)

	require.Error(t, registry.AddLog(nil))
	require.Error(t, registry.AddLog(&sct.LogInfo{Name: "no-key"}))
}
