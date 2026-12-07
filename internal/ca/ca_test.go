package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"lds.li/networkrelayprovisioner/internal/trustbundle"
)

func newKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func opts(now *time.Time) Options {
	return Options{
		CommonName:   "Test Device CA",
		CAValidity:   10 * 365 * 24 * time.Hour,
		LeafValidity: 365 * 24 * time.Hour,
		Now:          func() time.Time { return *now },
	}
}

func TestEnsureAndRotate(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	store := &trustbundle.Memory{}
	k1 := newKey(t, elliptic.P384())

	c1, err := New(ctx, k1, store, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	if len(c1.Bundle()) != 1 || !c1.Certificate().IsCA || !c1.Certificate().MaxPathLenZero {
		t.Fatalf("unexpected first bundle")
	}

	// Restart: reuses the existing cert.
	c1b, err := New(ctx, k1, store, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	if !c1b.Certificate().Equal(c1.Certificate()) || len(c1b.Bundle()) != 1 {
		t.Fatalf("expected reuse of existing CA cert")
	}

	// New key version: both certs published.
	k2 := newKey(t, elliptic.P384())
	c2, err := New(ctx, k2, store, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.Bundle()) != 2 {
		t.Fatalf("want 2 certs after rotation, got %d", len(c2.Bundle()))
	}

	// Close to expiry of k2's cert: re-issued for the same key, the
	// expired-by-then k1 cert is not yet pruned (still valid).
	now = c2.Certificate().NotAfter.Add(-30 * 24 * time.Hour)
	c3, err := New(ctx, k2, store, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	if c3.Certificate().Equal(c2.Certificate()) {
		t.Fatalf("expected re-issued CA cert near expiry")
	}
	// k1's cert expired at about the same time as c2's; check pruning
	// once everything old has expired.
	now = c3.Certificate().NotAfter.Add(-30 * 24 * time.Hour)
	c4, err := New(ctx, k2, store, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range c4.Bundle() {
		if !now.Before(c.NotAfter) {
			t.Errorf("expired cert %s kept in bundle", c.SerialNumber)
		}
	}
}

func TestIssue(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c, err := New(ctx, newKey(t, elliptic.P384()), &trustbundle.Memory{}, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	dev := newKey(t, elliptic.P384())
	chain, err := c.Issue(ctx, Device{
		PublicKey:         &dev.PublicKey,
		User:              "01965028-e3d9-7023-ba57-7320ef6e4891",
		DeviceID:          "C02XYZ123",
		Name:              "Lincoln's MacBook",
		PreferredUsername: "lstoll",
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.Certificate())
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(leaf.URIs) != 1 {
		t.Fatalf("want 1 URI SAN, got %d", len(leaf.URIs))
	}
	urn := leaf.URIs[0].String()
	if urn != "urn:lds.li:device:v1:01965028-e3d9-7023-ba57-7320ef6e4891:C02XYZ123" {
		t.Errorf("urn: %s", urn)
	}
	if n := len(strings.Split(urn, ":")); n != 6 {
		t.Errorf("urn has %d fields, want 6", n)
	}
	if leaf.Subject.CommonName != "Lincoln's MacBook" {
		t.Errorf("CN: %q", leaf.Subject.CommonName)
	}
	var uid string
	for _, n := range leaf.Subject.Names {
		if n.Type.Equal(OIDUserID) {
			uid, _ = n.Value.(string)
		}
	}
	if uid != "lstoll" {
		t.Errorf("UID: %q", uid)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || leaf.IsCA {
		t.Errorf("unexpected key usage / CA flag")
	}
	if got := leaf.NotAfter.Sub(now); got != 365*24*time.Hour {
		t.Errorf("validity %v", got)
	}
	if string(leaf.AuthorityKeyId) != string(c.Certificate().SubjectKeyId) || len(leaf.AuthorityKeyId) == 0 {
		t.Errorf("AKI does not match CA SKI")
	}
}

func TestIssueCappedAtCA(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	o := opts(&now)
	c, err := New(ctx, newKey(t, elliptic.P384()), &trustbundle.Memory{}, o)
	if err != nil {
		t.Fatal(err)
	}
	// Pretend time moved on without a restart.
	now = c.Certificate().NotAfter.Add(-24 * time.Hour)
	dev := newKey(t, elliptic.P384())
	chain, err := c.Issue(ctx, Device{PublicKey: &dev.PublicKey, User: "u", DeviceID: "D", Name: "n"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	if !leaf.NotAfter.Equal(c.Certificate().NotAfter) {
		t.Errorf("leaf not capped at CA NotAfter")
	}
}

func TestIssueRejects(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	c, err := New(ctx, newKey(t, elliptic.P384()), &trustbundle.Memory{}, opts(&now))
	if err != nil {
		t.Fatal(err)
	}
	p384 := &newKey(t, elliptic.P384()).PublicKey
	for name, d := range map[string]Device{
		"p256 key":       {PublicKey: &newKey(t, elliptic.P256()).PublicKey, User: "u", DeviceID: "D", Name: "n"},
		"colon user":     {PublicKey: p384, User: "a:b", DeviceID: "D", Name: "n"},
		"upper user":     {PublicKey: p384, User: "Lstoll", DeviceID: "D", Name: "n"},
		"lower device":   {PublicKey: p384, User: "u", DeviceID: "d", Name: "n"},
		"empty name":     {PublicKey: p384, User: "u", DeviceID: "D"},
		"control in uid": {PublicKey: p384, User: "u", DeviceID: "D", Name: "n", PreferredUsername: "a\nb"},
	} {
		if _, err := c.Issue(ctx, d); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func caCert(t *testing.T, k *ecdsa.PrivateKey, now time.Time, isCA bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Configured CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConfiguredCert(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	store := &trustbundle.Memory{}
	k := newKey(t, elliptic.P384())
	cert := caCert(t, k, now, true)

	// An existing self-signed cert for another key stays in the bundle.
	if _, err := New(ctx, newKey(t, elliptic.P384()), store, opts(&now)); err != nil {
		t.Fatal(err)
	}
	o := opts(&now)
	o.Cert = cert
	o.CAValidity = 0 // ignored with a configured cert
	c, err := New(ctx, k, store, o)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Certificate().Equal(cert) || len(c.Bundle()) != 2 {
		t.Fatalf("want configured cert added to bundle, got %d certs", len(c.Bundle()))
	}
	// Restart: not re-added, and never re-issued even near expiry.
	now = cert.NotAfter.Add(-24 * time.Hour)
	c, err = New(ctx, k, store, o)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Certificate().Equal(cert) || len(c.Bundle()) != 2 {
		t.Fatalf("want configured cert reused, got %d certs", len(c.Bundle()))
	}
	chain, err := c.Issue(ctx, Device{User: "u", DeviceID: "ABC", Name: "d", PublicKey: newKey(t, elliptic.P384()).Public()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.Equal(cert.NotAfter) {
		t.Errorf("leaf not capped at CA expiry: %v", leaf.NotAfter)
	}
	if err := leaf.CheckSignatureFrom(cert); err != nil {
		t.Error(err)
	}

	now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		key  *ecdsa.PrivateKey
		cert *x509.Certificate
		want string
	}{
		"wrong key": {newKey(t, elliptic.P384()), cert, "does not match"},
		"not a CA":  {k, caCert(t, k, now, false), "not a CA"},
	} {
		t.Run(name, func(t *testing.T) {
			o := opts(&now)
			o.Cert = tc.cert
			if _, err := New(ctx, tc.key, &trustbundle.Memory{}, o); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	now = cert.NotAfter.Add(time.Hour)
	o = opts(&now)
	o.Cert = cert
	if _, err := New(ctx, k, &trustbundle.Memory{}, o); err == nil || !strings.Contains(err.Error(), "not valid now") {
		t.Errorf("expired: got %v", err)
	}
}
