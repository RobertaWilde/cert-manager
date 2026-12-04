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

// Package sct implements collection, parsing and batch verification of
// Signed Certificate Timestamps (SCTs) as defined by RFC 6962.
//
// SCTs are returned by Certificate Transparency logs and are embedded in an
// issued leaf certificate through the SCT list X.509 extension
// (OID 1.3.6.1.4.1.11129.2.4.2). The package models the mandatory
// "Certificate -> SCT list -> per-SCT validation result" record as a
// CertificateSCTRecord, so every verification decision is traceable to a
// single SCT entry.
//
// The verification pipeline checks, for every collected SCT:
//
//   - wire decoding (RFC 6962 TLS encoding),
//   - the log identifier against a Registry of trusted CT logs,
//   - the log signature over the RFC 6962 certificate timestamp input that
//     binds the SCT to the presented certificate,
//   - the count and distinct-log policy enforced by Policy.
//
// Validator.ValidateBatch verifies many certificates concurrently and is
// designed for the issuance hot path (100 certificates with two SCTs each in
// well under one second on commodity hardware).
package sct
