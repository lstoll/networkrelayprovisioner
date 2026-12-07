package cakey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lds.li/networkrelayprovisioner/internal/config"
)

func writePair(t *testing.T, dir string) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func TestKeyPair(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := writePair(t, dir)
	c2, k2 := writePair(t, dir)
	for name, tc := range map[string]struct {
		cert, key []byte
		want      string
	}{
		"ok":       {c1, k1, ""},
		"chain":    {append(c1, c2...), k1, "exactly 1"},
		"mismatch": {c1, k2, "does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			cf, kf := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
			if err := os.WriteFile(cf, tc.cert, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(kf, tc.key, 0o600); err != nil {
				t.Fatal(err)
			}
			s, cert, err := Open(t.Context(), config.CA{KeyPair: &config.KeyPair{CertFile: cf, KeyFile: kf}})
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !cert.IsCA || !s.Public().(*ecdsa.PublicKey).Equal(cert.PublicKey) {
				t.Errorf("unexpected signer/cert")
			}
		})
	}
}
