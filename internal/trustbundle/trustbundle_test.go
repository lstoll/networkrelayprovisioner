package trustbundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
)

func testCert(t *testing.T) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestCTB(t *testing.T) {
	ctx := t.Context()
	s := &CTB{Client: fake.NewClientset(), Name: "lds.li:device-signer:ca", SignerName: "lds.li/device-signer"}

	certs, v, err := s.Get(ctx)
	if err != nil || len(certs) != 0 || v != "" {
		t.Fatalf("empty get: %v %v %q", certs, err, v)
	}
	a, b := testCert(t), testCert(t)
	if err := s.Put(ctx, []*x509.Certificate{a}, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, []*x509.Certificate{a}, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create: want conflict, got %v", err)
	}
	certs, v, err = s.Get(ctx)
	if err != nil || len(certs) != 1 || !certs[0].Equal(a) {
		t.Fatalf("get after create: %v", err)
	}
	if err := s.Put(ctx, []*x509.Certificate{a, b}, v); err != nil {
		t.Fatal(err)
	}
	certs, _, _ = s.Get(ctx)
	if len(certs) != 2 {
		t.Fatalf("want 2 certs, got %d", len(certs))
	}

	wrong := &CTB{Client: s.Client, Name: s.Name, SignerName: "other/signer"}
	if _, _, err := wrong.Get(ctx); err == nil {
		t.Fatal("expected signerName mismatch error")
	}
}
