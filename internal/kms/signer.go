// Package kms opens the device CA's signing key in flykms.
package kms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"os"
	"strings"

	flykms "lds.li/flykms/client"

	"lds.li/networkrelayprovisioner/internal/config"
)

// NewSigner returns a crypto.Signer for the flykms key in c. The key must be
// ECDSA P-384.
func NewSigner(ctx context.Context, c config.FlyKMS) (*flykms.Signer, error) {
	b, err := os.ReadFile(c.HandleFile)
	if err != nil {
		return nil, fmt.Errorf("reading flykms handle: %w", err)
	}
	handle := strings.TrimSpace(string(b))
	if handle == "" {
		return nil, errors.New("flykms handle file is empty")
	}
	s, err := flykms.New(c.URL, flykms.FileToken(c.TokenFile, 0)).Signer(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("opening flykms signing key: %w", err)
	}
	if pub, ok := s.Public().(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		return nil, fmt.Errorf("flykms key is %T, want ECDSA P-384", s.Public())
	}
	return s, nil
}
