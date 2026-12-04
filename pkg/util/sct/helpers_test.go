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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/pkg/util/sct"
)

// fixedSCTTimestamp is a deterministic SCT timestamp in milliseconds.
const fixedSCTTimestamp uint64 = 1700000000000

// testLog is a synthetic CT log with its signing key and registry entry.
type testLog struct {
	name     string
	key      *ecdsa.PrivateKey
	id       sct.LogID
	info     *sct.LogInfo
	registry *sct.StaticRegistry
}

func newTestLog(t testing.TB, name string) *testLog {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id, err := sct.LogIDFromPublicKey(key.Public())
	require.NoError(t, err)
	info := &sct.LogInfo{
		ID:        id,
		Name:      name,
		URL:       "https://" + name + ".ct.example",
		Operator:  name + "-operator",
		State:     sct.LogStateActive,
		PublicKey: &key.PublicKey,
	}
	registry := sct.NewStaticRegistry(info)
	return &testLog{name: name, key: key, id: id, info: info, registry: registry}
}

// newRogueLog returns a log whose key is NOT registered anywhere.
func newRogueLog(t testing.TB, name string) *testLog {
	t.Helper()
	return newTestLog(t, name)
}

// registryWith builds a StaticRegistry containing the given logs.
func registryWith(logs ...*testLog) *sct.StaticRegistry {
	infos := make([]*sct.LogInfo, 0, len(logs))
	for _, log := range logs {
		infos = append(infos, log.info)
	}
	return sct.NewStaticRegistry(infos...)
}

// mustCreateCertificate mints a self-signed leaf certificate with the given
// key and DNS name, applying mutate to the template before signing.
func mustCreateCertificate(t testing.TB, key *ecdsa.PrivateKey, dnsName string, mutate func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   dnsName,
			Organization: []string{"cert-manager-sct-test"},
		},
		DNSNames:              []string{dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if mutate != nil {
		mutate(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// newLeafKey generates a fresh ECDSA P-256 leaf key.
func newLeafKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// signSCT signs an SCT for certDER with the given log.
func signSCT(t testing.TB, log *testLog, certDER []byte, timestamp uint64) *sct.SCT {
	t.Helper()
	sctValue, err := sct.SignSCTForCertificate(log.key, log.id, certDER, timestamp, nil)
	require.NoError(t, err)
	return sctValue
}

// mintCertWithSCTs creates a certificate whose SCT list extension contains
// the given SCTs.
func mintCertWithSCTs(t testing.TB, leafKey *ecdsa.PrivateKey, dnsName string, scts ...*sct.SCT) *x509.Certificate {
	t.Helper()
	list, err := sct.EncodeSCTList(scts)
	require.NoError(t, err)
	extension, err := sct.SCTListExtension(list)
	require.NoError(t, err)
	return mintCertWithExtension(t, leafKey, dnsName, extension)
}

// mintCertWithExtension mints a certificate carrying the given raw extension.
func mintCertWithExtension(t testing.TB, leafKey *ecdsa.PrivateKey, dnsName string, extension pkix.Extension) *x509.Certificate {
	t.Helper()
	return mustCreateCertificate(t, leafKey, dnsName, func(template *x509.Certificate) {
		template.ExtraExtensions = []pkix.Extension{extension}
	})
}

// pemEncodeCertificate PEM-encodes a DER certificate.
func pemEncodeCertificate(t testing.TB, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func testRef(name string) sct.CertificateRef {
	return sct.CertificateRef{Namespace: "default", Name: name, UID: "uid-" + name, Revision: 2}
}

func fingerprintOf(t testing.TB, cert *x509.Certificate) string {
	t.Helper()
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
