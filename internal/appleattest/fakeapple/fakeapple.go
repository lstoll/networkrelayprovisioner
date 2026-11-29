// Package fakeapple builds Apple-style attestation objects signed by a test
// root, for tests.
package fakeapple

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

var (
	oidSerial = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 1}
	oidUDID   = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 2}
	oidNonce  = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 11, 1}
)

// CA is a fake attestation root plus sub CA.
type CA struct {
	root, sub *x509.Certificate
	subKey    *ecdsa.PrivateKey
}

// New creates a fake attestation CA.
func New(t testing.TB) *CA {
	t.Helper()
	rk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	sk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now()
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake Attestation Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	rder, err := x509.CreateCertificate(rand.Reader, rt, rt, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rder)
	st := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Fake Attestation Sub CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	sder, err := x509.CreateCertificate(rand.Reader, st, root, &sk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := x509.ParseCertificate(sder)
	return &CA{root: root, sub: sub, subKey: sk}
}

// Roots returns a pool with the fake root.
func (c *CA) Roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.root)
	return p
}

// Attest returns a CBOR attestation object for pub, bound to token. Empty
// serial omits the serial extension.
func (c *CA) Attest(t testing.TB, pub crypto.PublicKey, token, serial, udid string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	exts := []pkix.Extension{{Id: oidNonce, Value: sum[:]}, {Id: oidUDID, Value: []byte(udid)}}
	if serial != "" {
		exts = append(exts, pkix.Extension{Id: oidSerial, Value: []byte(serial)})
	}
	now := time.Now()
	lt := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "attest"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtraExtensions: exts}
	der, err := x509.CreateCertificate(rand.Reader, lt, c.sub, pub, c.subKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cbor.Marshal(map[string]any{
		"fmt":      "apple",
		"attStmt":  map[string]any{"x5c": [][]byte{der, c.sub.Raw}},
		"authData": []byte{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
