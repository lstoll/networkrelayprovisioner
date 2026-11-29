package appleattest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"lds.li/networkrelayprovisioner/internal/appleattest/fakeapple"
)

func TestEmbeddedRoot(t *testing.T) {
	_ = AppleRoots() // panics if bad
}

func TestVerify(t *testing.T) {
	fa := fakeapple.New(t)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	v := &Verifier{Roots: fa.Roots()}

	raw := fa.Attest(t, &dev.PublicKey, "tok123", "c02abc", "UDID1")
	a, err := v.Verify(raw, "tok123")
	if err != nil {
		t.Fatal(err)
	}
	if a.SerialNumber != "C02ABC" || a.UDID != "UDID1" {
		t.Errorf("fields: %+v", a)
	}
	if !a.PublicKey.(*ecdsa.PublicKey).Equal(&dev.PublicKey) {
		t.Error("public key mismatch")
	}

	if _, err := v.Verify(raw, "other"); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("wrong token: %v", err)
	}
	if _, err := (&Verifier{}).Verify(raw, "tok123"); err == nil {
		t.Error("fake chain accepted against Apple root")
	}
	if _, err := v.Verify(fa.Attest(t, &dev.PublicKey, "tok123", "", "U"), "tok123"); err == nil {
		t.Error("missing serial accepted")
	}
}

func TestVerifyRejectsSelfSigned(t *testing.T) {
	// A leaf that is not issued by the trusted roots.
	fa := fakeapple.New(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sum := sha256.Sum256([]byte("t"))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: OIDNonce, Value: sum[:]}, {Id: OIDSerialNumber, Value: []byte("S")}},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	raw, _ := cbor.Marshal(map[string]any{"fmt": "apple", "attStmt": map[string]any{"x5c": [][]byte{der}}})
	if _, err := (&Verifier{Roots: fa.Roots()}).Verify(raw, "t"); err == nil {
		t.Fatal("self-signed leaf accepted")
	}
}
