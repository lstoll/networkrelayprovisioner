// Package trustbundle stores CA certificates in a Kubernetes
// ClusterTrustBundle.
package trustbundle

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	certsv1beta1 "k8s.io/api/certificates/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// ErrConflict is returned by Put when the bundle changed since Get.
var ErrConflict = errors.New("trust bundle changed concurrently")

// Store reads and writes a set of CA certificates.
type Store interface {
	// Get returns the current certificates and an opaque version. A missing
	// bundle returns no certificates and an empty version.
	Get(ctx context.Context) (certs []*x509.Certificate, version string, err error)
	// Put replaces the certificates if the bundle is still at version.
	Put(ctx context.Context, certs []*x509.Certificate, version string) error
}

// CTB is a Store backed by a ClusterTrustBundle.
type CTB struct {
	Client     kubernetes.Interface
	Name       string
	SignerName string
}

var _ Store = (*CTB)(nil)

// Get implements Store.
func (c *CTB) Get(ctx context.Context) ([]*x509.Certificate, string, error) {
	ctb, err := c.Client.CertificatesV1beta1().ClusterTrustBundles().Get(ctx, c.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("getting ClusterTrustBundle %s: %w", c.Name, err)
	}
	if ctb.Spec.SignerName != c.SignerName {
		return nil, "", fmt.Errorf("ClusterTrustBundle %s has signerName %q, want %q", c.Name, ctb.Spec.SignerName, c.SignerName)
	}
	certs, err := ParsePEM([]byte(ctb.Spec.TrustBundle))
	if err != nil {
		return nil, "", fmt.Errorf("ClusterTrustBundle %s: %w", c.Name, err)
	}
	// Prefix so an existing object never has an empty version, even if the
	// server (or a fake) leaves resourceVersion unset.
	return certs, versionPrefix + ctb.ResourceVersion, nil
}

const versionPrefix = "rv:"

// Put implements Store.
func (c *CTB) Put(ctx context.Context, certs []*x509.Certificate, version string) error {
	ctb := &certsv1beta1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:            c.Name,
			ResourceVersion: strings.TrimPrefix(version, versionPrefix),
			Labels:          map[string]string{"app.kubernetes.io/managed-by": "networkrelayprovisioner"},
		},
		Spec: certsv1beta1.ClusterTrustBundleSpec{
			SignerName:  c.SignerName,
			TrustBundle: string(EncodePEM(certs)),
		},
	}
	var err error
	if version == "" {
		_, err = c.Client.CertificatesV1beta1().ClusterTrustBundles().Create(ctx, ctb, metav1.CreateOptions{})
	} else {
		_, err = c.Client.CertificatesV1beta1().ClusterTrustBundles().Update(ctx, ctb, metav1.UpdateOptions{})
	}
	if apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("writing ClusterTrustBundle %s: %w", c.Name, err)
	}
	return nil
}

// ParsePEM parses concatenated PEM CERTIFICATE blocks.
func ParsePEM(b []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// EncodePEM encodes certs as concatenated PEM CERTIFICATE blocks.
func EncodePEM(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// Memory is an in-memory Store for tests and local development.
type Memory struct {
	certs   []*x509.Certificate
	version int
}

var _ Store = (*Memory)(nil)

// Get implements Store.
func (m *Memory) Get(context.Context) ([]*x509.Certificate, string, error) {
	if m.version == 0 {
		return nil, "", nil
	}
	return append([]*x509.Certificate(nil), m.certs...), fmt.Sprint(m.version), nil
}

// Put implements Store.
func (m *Memory) Put(_ context.Context, certs []*x509.Certificate, version string) error {
	want := ""
	if m.version != 0 {
		want = fmt.Sprint(m.version)
	}
	if version != want {
		return ErrConflict
	}
	m.certs = append([]*x509.Certificate(nil), certs...)
	m.version++
	return nil
}
