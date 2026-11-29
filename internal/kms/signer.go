// Package kms provides a crypto.Signer backed by a Google Cloud KMS
// asymmetric signing key version.
package kms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	gkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// signTimeout bounds each KMS sign call; crypto.Signer has no context.
const signTimeout = 15 * time.Second

// Signer implements crypto.Signer using a Cloud KMS key version.
type Signer struct {
	client         *gkms.KeyManagementClient
	keyVersionName string
	publicKey      crypto.PublicKey
}

var _ crypto.Signer = (*Signer)(nil)

// NewSigner creates a Signer for the given KMS cryptoKeyVersion resource name.
func NewSigner(ctx context.Context, keyVersionName string) (*Signer, error) {
	client, err := gkms.NewKeyManagementClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("creating KMS client: %w", err)
	}
	resp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: keyVersionName})
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("fetching KMS public key: %w", err)
	}
	if resp.GetName() != keyVersionName {
		_ = client.Close()
		return nil, fmt.Errorf("KMS returned public key for %q, want %q", resp.GetName(), keyVersionName)
	}
	if resp.GetPemCrc32C() != nil && int64(crc32c([]byte(resp.GetPem()))) != resp.GetPemCrc32C().GetValue() {
		_ = client.Close()
		return nil, fmt.Errorf("KMS public key CRC32C mismatch")
	}
	block, _ := pem.Decode([]byte(resp.GetPem()))
	if block == nil {
		_ = client.Close()
		return nil, fmt.Errorf("decoding KMS public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("parsing KMS public key: %w", err)
	}
	return &Signer{client: client, keyVersionName: keyVersionName, publicKey: pub}, nil
}

// Close releases the KMS client.
func (s *Signer) Close() error { return s.client.Close() }

// Public returns the KMS key's public key.
func (s *Signer) Public() crypto.PublicKey { return s.publicKey }

// Sign signs digest with the KMS key.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var d *kmspb.Digest
	switch opts.HashFunc() {
	case crypto.SHA256:
		d = &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest}}
	case crypto.SHA384:
		d = &kmspb.Digest{Digest: &kmspb.Digest_Sha384{Sha384: digest}}
	case crypto.SHA512:
		d = &kmspb.Digest{Digest: &kmspb.Digest_Sha512{Sha512: digest}}
	default:
		return nil, fmt.Errorf("unsupported hash function: %v", opts.HashFunc())
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	resp, err := s.client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:         s.keyVersionName,
		Digest:       d,
		DigestCrc32C: wrapperspb.Int64(int64(crc32c(digest))),
	})
	if err != nil {
		return nil, fmt.Errorf("KMS asymmetric sign: %w", err)
	}
	if !resp.GetVerifiedDigestCrc32C() || resp.GetName() != s.keyVersionName ||
		int64(crc32c(resp.GetSignature())) != resp.GetSignatureCrc32C().GetValue() {
		return nil, fmt.Errorf("KMS asymmetric sign: integrity check failed")
	}
	return resp.GetSignature(), nil
}

// PublicKeysEqual reports whether two public keys are equivalent.
func PublicKeysEqual(a, b crypto.PublicKey) bool {
	ab, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	bb, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

func crc32c(b []byte) uint32 { return crc32.Checksum(b, crc32cTable) }
