// Package cakey opens the device CA's signing key: a flykms key, or a
// certificate and private key from files.
package cakey

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"lds.li/networkrelayprovisioner/internal/config"
)

// Open returns the CA signer and, for a key pair, its configured CA
// certificate (nil means the CA self-signs).
func Open(ctx context.Context, c config.CA) (crypto.Signer, *x509.Certificate, error) {
	switch {
	case c.FlyKMS != nil:
		s, err := openFlyKMS(ctx, *c.FlyKMS)
		return s, nil, err
	case c.KeyPair != nil:
		return loadKeyPair(*c.KeyPair)
	}
	return nil, nil, errors.New("no CA key configured")
}

func loadKeyPair(kp config.KeyPair) (crypto.Signer, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(kp.CertFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(kp.KeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA key: %w", err)
	}
	if n := countCerts(certPEM); n != 1 {
		return nil, nil, fmt.Errorf("CA certificate file: want exactly 1 certificate, got %d", n)
	}
	// X509KeyPair parses PKCS #8, SEC 1 and PKCS #1 keys and checks that the
	// key matches the certificate.
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("loading CA key pair: %w", err)
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("CA key %T is not a signer", pair.PrivateKey)
	}
	return signer, pair.Leaf, nil
}

func countCerts(b []byte) int {
	n := 0
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return n
		}
		if blk.Type == "CERTIFICATE" {
			n++
		}
	}
}
