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

package sct

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
)

// SCTListExtensionOIDIdentifier is the ASN.1 OID of the SCT list extension.
var SCTListExtensionOIDIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// ErrInvalidSCT is returned when an SCT wire encoding is truncated or
// malformed.
var ErrInvalidSCT = errors.New("sct: invalid SCT encoding")

// ErrInvalidSCTList is returned when an SCT list frame is malformed.
var ErrInvalidSCTList = errors.New("sct: invalid SCT list encoding")

// ParseCertificateBytes parses a certificate from DER or PEM bytes.
func ParseCertificateBytes(certBytes []byte) (*x509.Certificate, error) {
	if len(certBytes) == 0 {
		return nil, errors.New("sct: empty certificate bytes")
	}
	if block, _ := pem.Decode(certBytes); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("sct: unexpected PEM block type %q", block.Type)
		}
		certBytes = block.Bytes
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("sct: parse X.509 certificate: %w", err)
	}
	return cert, nil
}

// unmarshalReader is a bounds-checked big-endian reader for the TLS-style
// SCT encoding.
type unmarshalReader struct {
	data []byte
	pos  int
}

func (r *unmarshalReader) remaining() int { return len(r.data) - r.pos }

func (r *unmarshalReader) byteValue() (uint8, error) {
	if r.remaining() < 1 {
		return 0, fmt.Errorf("%w: truncated at byte %d", ErrInvalidSCT, r.pos)
	}
	b := r.data[r.pos]
	r.pos++
	return b, nil
}

func (r *unmarshalReader) uint16Value() (uint16, error) {
	if r.remaining() < 2 {
		return 0, fmt.Errorf("%w: truncated uint16 at byte %d", ErrInvalidSCT, r.pos)
	}
	v := binary.BigEndian.Uint16(r.data[r.pos:])
	r.pos += 2
	return v, nil
}

func (r *unmarshalReader) uint64Value() (uint64, error) {
	if r.remaining() < 8 {
		return 0, fmt.Errorf("%w: truncated uint64 at byte %d", ErrInvalidSCT, r.pos)
	}
	v := binary.BigEndian.Uint64(r.data[r.pos:])
	r.pos += 8
	return v, nil
}

func (r *unmarshalReader) fixedBytes(n int) ([]byte, error) {
	if r.remaining() < n {
		return nil, fmt.Errorf("%w: truncated fixed-length field at byte %d, need %d", ErrInvalidSCT, r.pos, n)
	}
	b := r.data[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

func (r *unmarshalReader) lengthPrefixedBytes(lengthSize int) ([]byte, error) {
	var length int
	switch lengthSize {
	case 2:
		v, err := r.uint16Value()
		if err != nil {
			return nil, err
		}
		length = int(v)
	case 3:
		b, err := r.fixedBytes(3)
		if err != nil {
			return nil, err
		}
		length = int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	default:
		return nil, fmt.Errorf("%w: unsupported length prefix size %d", ErrInvalidSCT, lengthSize)
	}
	if r.remaining() < length {
		return nil, fmt.Errorf("%w: length-prefixed field at byte %d declares %d bytes but only %d remain",
			ErrInvalidSCT, r.pos, length, r.remaining())
	}
	if length == 0 {
		return nil, nil
	}
	b := r.data[r.pos : r.pos+length]
	r.pos += length
	return b, nil
}

// UnmarshalSCT decodes a single RFC 6962 SCT from its TLS-encoded bytes
// (the content of one SCT-list entry, without the list frame length prefix).
func UnmarshalSCT(data []byte) (*SCT, error) {
	r := &unmarshalReader{data: data}

	version, err := r.byteValue()
	if err != nil {
		return nil, err
	}
	if version != VersionV1 {
		return nil, fmt.Errorf("%w: unsupported SCT version %d", ErrInvalidSCT, version)
	}

	logIDBytes, err := r.fixedBytes(LogIDLength)
	if err != nil {
		return nil, err
	}
	var logID LogID
	copy(logID[:], logIDBytes)

	timestamp, err := r.uint64Value()
	if err != nil {
		return nil, err
	}

	extensions, err := r.lengthPrefixedBytes(2)
	if err != nil {
		return nil, err
	}

	hashAlg, err := r.byteValue()
	if err != nil {
		return nil, fmt.Errorf("%w: missing signature hash algorithm", ErrInvalidSCT)
	}
	sigAlg, err := r.byteValue()
	if err != nil {
		return nil, fmt.Errorf("%w: missing signature algorithm", ErrInvalidSCT)
	}

	signature, err := r.lengthPrefixedBytes(2)
	if err != nil {
		return nil, err
	}

	if r.pos != len(data) {
		return nil, fmt.Errorf("%w: %d trailing bytes after SCT", ErrInvalidSCT, len(data)-r.pos)
	}
	if len(signature) == 0 {
		return nil, fmt.Errorf("%w: empty signature", ErrInvalidSCT)
	}

	return &SCT{
		Version:            version,
		LogID:              logID,
		Timestamp:          timestamp,
		Extensions:         extensions,
		HashAlgorithm:      hashAlg,
		SignatureAlgorithm: sigAlg,
		Signature:          signature,
		Raw:                data,
	}, nil
}

// MarshalSCT encodes an SCT using the RFC 6962 TLS wire layout.
func MarshalSCT(sctValue *SCT) ([]byte, error) {
	if sctValue == nil {
		return nil, fmt.Errorf("sct: cannot marshal nil SCT")
	}
	if sctValue.Version != VersionV1 {
		return nil, fmt.Errorf("sct: unsupported SCT version %d", sctValue.Version)
	}
	if len(sctValue.Extensions) > 0xffff {
		return nil, fmt.Errorf("sct: extensions too long (%d bytes)", len(sctValue.Extensions))
	}
	if len(sctValue.Signature) == 0 || len(sctValue.Signature) > 0xffff {
		return nil, fmt.Errorf("sct: signature length invalid (%d bytes)", len(sctValue.Signature))
	}

	out := make([]byte, 0, 1+LogIDLength+8+2+len(sctValue.Extensions)+2+2+len(sctValue.Signature))
	out = append(out, sctValue.Version)
	out = append(out, sctValue.LogID[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], sctValue.Timestamp)
	out = append(out, ts[:]...)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(sctValue.Extensions)))
	out = append(out, length[:]...)
	out = append(out, sctValue.Extensions...)
	out = append(out, sctValue.HashAlgorithm, sctValue.SignatureAlgorithm)
	binary.BigEndian.PutUint16(length[:], uint16(len(sctValue.Signature)))
	out = append(out, length[:]...)
	out = append(out, sctValue.Signature...)
	return out, nil
}

// DecodeSCTList decodes a SignedCertificateTimestampList. The canonical
// RFC 6962 TLS presentation encoding is a uint16 total-list length followed by
// SCT entries each prefixed by a uint16 length; this decoder also accepts the
// bare sequence of uint16-prefixed entries used by some collectors. Strict
// decoding returns an error for the first malformed entry; use
// CollectSCTListEntries when every entry must be recorded individually.
func DecodeSCTList(list []byte) ([]*SCT, error) {
	entries, err := CollectSCTListEntries(list)
	if err != nil {
		return nil, err
	}
	scts := make([]*SCT, 0, len(entries))
	for _, entry := range entries {
		if entry.ParseError != nil {
			return nil, fmt.Errorf("sct: entry %d: %s", entry.Index, entry.ParseError)
		}
		scts = append(scts, entry.SCT)
	}
	return scts, nil
}

// CollectedEntry is a frame-level SCT list entry with its decode outcome.
type CollectedEntry struct {
	Index      int
	Frame      []byte
	SCT        *SCT
	ParseError error
}

// CollectSCTListEntries normalizes an SCT list payload (optionally wrapped in
// a DER OCTET STRING and/or carrying the canonical outer length prefix),
// frames every SCT entry and decodes each one. Structural framing errors are
// returned; per-SCT decode errors are recorded on the CollectedEntry so the
// verification record stays complete and traceable.
func CollectSCTListEntries(payload []byte) ([]CollectedEntry, error) {
	list := NormalizeSCTListPayload(payload)
	body, hasOuterLength := splitOuterListLength(list)
	if hasOuterLength {
		entries, err := frameSCTEntries(body)
		if err == nil {
			return entries, nil
		}
		// The declared outer envelope is structurally unusable; fall back to
		// interpreting the payload as a bare frame sequence.
	}
	return frameSCTEntries(list)
}

// NormalizeSCTListPayload removes redundant DER OCTET STRING wrapping from an
// SCT list extension value. X.509 extnValue is itself an OCTET STRING; some
// encoders wrap the TLS list in a second DER OCTET STRING (as observed in
// real certificates and in the CT-go x509 codec).
func NormalizeSCTListPayload(payload []byte) []byte {
	current := payload
	for range 2 {
		if len(current) == 0 || current[0] != asn1.TagOctetString {
			break
		}
		var inner []byte
		rest, err := asn1.Unmarshal(current, &inner)
		if err != nil || len(rest) != 0 || len(inner) == 0 {
			break
		}
		if looksLikeSCTList(inner) || !looksLikeSCTList(current) {
			current = inner
			continue
		}
		break
	}
	return current
}

// splitOuterListLength reports whether data starts with a uint16 length that
// exactly covers the remaining bytes (the canonical
// SignedCertificateTimestampList outer length prefix).
func splitOuterListLength(data []byte) ([]byte, bool) {
	if len(data) < 2 {
		return data, false
	}
	outer := int(binary.BigEndian.Uint16(data[:2]))
	if outer != len(data)-2 {
		return data, false
	}
	return data[2:], true
}

// frameSCTEntries parses a bare sequence of uint16-length-prefixed SCT
// frames. A malformed frame or SCT is recorded as a CollectedEntry with
// ParseError instead of aborting, so callers can produce traceable per-entry
// results.
func frameSCTEntries(list []byte) ([]CollectedEntry, error) {
	entries := make([]CollectedEntry, 0)
	pos := 0
	index := 0
	for pos < len(list) {
		if len(list)-pos < 2 {
			return entries, fmt.Errorf("%w: truncated entry length at offset %d", ErrInvalidSCTList, pos)
		}
		frameLen := int(binary.BigEndian.Uint16(list[pos:]))
		pos += 2
		if frameLen == 0 {
			entries = append(entries, CollectedEntry{
				Index:      index,
				ParseError: fmt.Errorf("%w: empty SCT entry at index %d", ErrInvalidSCTList, index),
			})
			index++
			continue
		}
		if pos+frameLen > len(list) {
			entries = append(entries, CollectedEntry{
				Index: index,
				ParseError: fmt.Errorf("%w: entry %d declares %d bytes at offset %d but only %d remain",
					ErrInvalidSCTList, index, frameLen, pos, len(list)-pos),
			})
			return entries, fmt.Errorf("sct: malformed SCT list at entry %d", index)
		}
		frame := list[pos : pos+frameLen]
		pos += frameLen
		sctValue, err := UnmarshalSCT(frame)
		entry := CollectedEntry{Index: index, Frame: frame, SCT: sctValue}
		if err != nil {
			entry.ParseError = err
		}
		entries = append(entries, entry)
		index++
	}
	return entries, nil
}

// CollectSCTEntriesBytes is the low-level bare-frame framer for callers that
// already stripped any outer list length and ASN.1 wrapping.
func CollectSCTEntriesBytes(list []byte) ([]CollectedEntry, error) {
	return frameSCTEntries(list)
}

// EncodeSCTList encodes SCTs into the canonical SignedCertificateTimestampList
// payload: a uint16 total length followed by each SCT as a uint16-length-prefixed
// frame. This is the same wire shape produced by the CT-go TLS codec and seen
// in real CT-enabled certificates.
func EncodeSCTList(sctValues []*SCT) ([]byte, error) {
	frames := make([]byte, 0)
	for i, sctValue := range sctValues {
		encoded, err := MarshalSCT(sctValue)
		if err != nil {
			return nil, fmt.Errorf("sct: encode SCT %d: %w", i, err)
		}
		if len(encoded) > 0xffff {
			return nil, fmt.Errorf("sct: SCT %d too large for list frame (%d bytes)", i, len(encoded))
		}
		var frameLen [2]byte
		binary.BigEndian.PutUint16(frameLen[:], uint16(len(encoded)))
		frames = append(frames, frameLen[:]...)
		frames = append(frames, encoded...)
	}
	if len(frames) > 0xffff {
		return nil, fmt.Errorf("sct: SCT list too large (%d bytes)", len(frames))
	}
	list := make([]byte, 0, 2+len(frames))
	var outerLen [2]byte
	binary.BigEndian.PutUint16(outerLen[:], uint16(len(frames)))
	list = append(list, outerLen[:]...)
	list = append(list, frames...)
	return list, nil
}

// ExtractSCTListExtension returns the normalized SCT list payload from a
// parsed certificate's SCT list extension. Redundant ASN.1 OCTET STRING
// wrapping is removed; the canonical outer length prefix, if present, is
// retained and handled by the list decoder. When the extension is absent it
// returns nil, false.
func ExtractSCTListExtension(cert *x509.Certificate) ([]byte, bool) {
	if cert == nil {
		return nil, false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(SCTListExtensionOIDIdentifier) {
			continue
		}
		return NormalizeSCTListPayload(ext.Value), true
	}
	return nil, false
}

// looksLikeSCTList reports whether data contains at least one fully decoded
// SCT entry under the tolerant list framing.
func looksLikeSCTList(data []byte) bool {
	entries, err := CollectSCTListEntries(data)
	if err != nil || len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		if entry.ParseError != nil || entry.SCT == nil {
			return false
		}
	}
	return true
}

// SignatureInputForX509 builds the RFC 6962 TBSCertificateTimestamp bytes
// that an SCT over an x509_entry commits to:
//
//	version(1) || signature_type=0(1) || timestamp(8) ||
//	entry_type=0(2) || cert_length(3) || cert_der ||
//	extensions_length(2) || extensions
//
// The layout follows the TLS serialization of CertificateTimestamp in
// RFC 6962 section 3.2.
func SignatureInputForX509(sctValue *SCT, certDER []byte) ([]byte, error) {
	if sctValue == nil {
		return nil, fmt.Errorf("sct: nil SCT")
	}
	if len(certDER) == 0 {
		return nil, fmt.Errorf("sct: empty certificate DER")
	}
	if len(certDER) > 0xffffff {
		return nil, fmt.Errorf("sct: certificate too large (%d bytes)", len(certDER))
	}
	if len(sctValue.Extensions) > 0xffff {
		return nil, fmt.Errorf("sct: extensions too long (%d bytes)", len(sctValue.Extensions))
	}

	buf := make([]byte, 0, 1+1+8+2+3+len(certDER)+2+len(sctValue.Extensions))
	buf = append(buf, VersionV1)
	buf = append(buf, 0x00) // CertificateTimestamp signature type
	var uint64Bytes [8]byte
	binary.BigEndian.PutUint64(uint64Bytes[:], sctValue.Timestamp)
	buf = append(buf, uint64Bytes[:]...)
	var uint16Bytes [2]byte
	binary.BigEndian.PutUint16(uint16Bytes[:], uint16(EntryTypeX509))
	buf = append(buf, uint16Bytes[:]...)
	// ASN.1Cert is an opaque<0..2^24-1> with a 3-byte length prefix.
	buf = append(buf, byte(len(certDER)>>16), byte(len(certDER)>>8), byte(len(certDER)))
	buf = append(buf, certDER...)
	binary.BigEndian.PutUint16(uint16Bytes[:], uint16(len(sctValue.Extensions)))
	buf = append(buf, uint16Bytes[:]...)
	buf = append(buf, sctValue.Extensions...)
	return buf, nil
}

// SignSCTForCertificate creates an SCT signed by logKey over the given
// certificate DER using the x509_entry binding. The log ID is derived from
// logKey's public key when the supplied LogID is zero. ECDSA keys produce
// SHA-256/ECDSA SCTs; RSA keys produce SHA-256/RSA-PKCS#1v15 SCTs.
func SignSCTForCertificate(logKey crypto.Signer, logID LogID, certDER []byte, timestampMillis uint64, extensions []byte) (*SCT, error) {
	if logKey == nil {
		return nil, fmt.Errorf("sct: nil log signing key")
	}
	if logID == (LogID{}) {
		id, err := LogIDFromPublicKey(logKey.Public())
		if err != nil {
			return nil, err
		}
		logID = id
	}

	sctValue := &SCT{
		Version:    VersionV1,
		LogID:      logID,
		Timestamp:  timestampMillis,
		Extensions: append([]byte(nil), extensions...),
	}

	input, err := SignatureInputForX509(sctValue, certDER)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(input)

	switch key := logKey.(type) {
	case *ecdsa.PrivateKey:
		sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			return nil, fmt.Errorf("sct: sign SCT with ECDSA: %w", err)
		}
		sctValue.HashAlgorithm = hashAlgorithmSHA256
		sctValue.SignatureAlgorithm = signatureAlgorithmECDSA
		sctValue.Signature = sig
	case *rsa.PrivateKey:
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			return nil, fmt.Errorf("sct: sign SCT with RSA: %w", err)
		}
		sctValue.HashAlgorithm = hashAlgorithmSHA256
		sctValue.SignatureAlgorithm = signatureAlgorithmRSA
		sctValue.Signature = sig
	default:
		return nil, fmt.Errorf("sct: unsupported log key type %T", logKey)
	}

	raw, err := MarshalSCT(sctValue)
	if err != nil {
		return nil, err
	}
	sctValue.Raw = raw
	return sctValue, nil
}

// SCTListExtension builds a non-critical X.509 extension carrying the encoded
// SCT list, suitable for assignment to x509.Certificate.ExtraExtensions when
// minting test or auxiliary certificates.
func SCTListExtension(list []byte) (pkix.Extension, error) {
	if !looksLikeSCTList(list) {
		return pkix.Extension{}, fmt.Errorf("sct: refusing to build extension from invalid SCT list")
	}
	return pkix.Extension{
		Id:       SCTListExtensionOIDIdentifier,
		Critical: false,
		Value:    list,
	}, nil
}

// MustBase64Raw returns the base64 encoding of an SCT's raw bytes.
func MustBase64Raw(sctValue *SCT) string {
	if sctValue == nil || len(sctValue.Raw) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(sctValue.Raw)
}
