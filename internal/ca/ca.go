// Package ca implements the self-managed device CA: it maintains the CA
// certificate for a (flykms) signing key in a trust bundle, and issues device
// client certificates.
package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"lds.li/networkrelayprovisioner/internal/trustbundle"
)

// OIDUserID is the LDAP userid (UID) attribute.
var OIDUserID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}

const (
	// backdate allows for clock skew on verifiers.
	backdate = 5 * time.Minute
	// urnPrefix is the device identity URI SAN prefix (6 ':' fields total).
	urnPrefix = "lds.li:device:v1:"
)

// Options configure the CA.
type Options struct {
	// CommonName and CAValidity apply to self-signed CA certificates.
	CommonName   string
	CAValidity   time.Duration
	LeafValidity time.Duration
	// Cert, if set, is a configured CA certificate for the signer. It is
	// used as is (published to the bundle if missing) and never re-issued.
	Cert *x509.Certificate
	// Now overrides the clock, for tests.
	Now func() time.Time
}

// CA issues device certificates with a signer whose CA certificate lives in
// a trust bundle.
type CA struct {
	signer crypto.Signer
	opts   Options
	cert   *x509.Certificate
	bundle []*x509.Certificate
}

// New loads the bundle and ensures it holds a usable CA certificate for
// signer: opts.Cert if set, otherwise a self-signed one, issued and published
// if needed. Expired certificates are pruned from the bundle when it is
// rewritten.
func New(ctx context.Context, signer crypto.Signer, store trustbundle.Store, opts Options) (*CA, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Cert != nil {
		if err := checkConfigured(opts.Cert, signer, opts.Now()); err != nil {
			return nil, err
		}
		if opts.Cert.NotAfter.Sub(opts.Now()) < opts.LeafValidity {
			slog.WarnContext(ctx, "configured CA certificate expires within the leaf validity; leaves will be capped",
				"not_after", opts.Cert.NotAfter)
		}
	} else if opts.CAValidity <= opts.LeafValidity {
		return nil, errors.New("CA validity must exceed leaf validity")
	}
	for attempt := 0; ; attempt++ {
		c, err := ensure(ctx, signer, store, opts)
		if errors.Is(err, trustbundle.ErrConflict) && attempt < 3 {
			continue
		}
		return c, err
	}
}

func ensure(ctx context.Context, signer crypto.Signer, store trustbundle.Store, opts Options) (*CA, error) {
	certs, version, err := store.Get(ctx)
	if err != nil {
		return nil, err
	}
	now := opts.Now()

	if opts.Cert != nil {
		if slices.ContainsFunc(certs, opts.Cert.Equal) {
			return &CA{signer: signer, opts: opts, cert: opts.Cert, bundle: certs}, nil
		}
		return publish(ctx, signer, store, opts, certs, version, opts.Cert, "published configured CA certificate")
	}

	// Prefer the matching, currently valid cert that lasts longest.
	var current *x509.Certificate
	for _, c := range certs {
		if !publicKeysEqual(c.PublicKey, signer.Public()) || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			continue
		}
		if current == nil || c.NotAfter.After(current.NotAfter) {
			current = c
		}
	}
	// Re-issue for the same key once leaves would start being capped.
	if current != nil && current.NotAfter.Sub(now) > opts.LeafValidity {
		return &CA{signer: signer, opts: opts, cert: current, bundle: certs}, nil
	}

	cert, err := selfSign(signer, opts.CommonName, now, opts.CAValidity)
	if err != nil {
		return nil, err
	}
	return publish(ctx, signer, store, opts, certs, version, cert, "published new self-signed CA certificate")
}

// publish adds cert to the bundle, pruning expired certificates.
func publish(ctx context.Context, signer crypto.Signer, store trustbundle.Store, opts Options,
	certs []*x509.Certificate, version string, cert *x509.Certificate, msg string) (*CA, error) {
	now := opts.Now()
	keep := slices.DeleteFunc(slices.Clone(certs), func(c *x509.Certificate) bool { return !now.Before(c.NotAfter) })
	keep = append(keep, cert)
	if err := store.Put(ctx, keep, version); err != nil {
		return nil, err
	}
	slog.InfoContext(ctx, msg,
		"serial", cert.SerialNumber.Text(16), "not_after", cert.NotAfter, "bundle_size", len(keep))
	return &CA{signer: signer, opts: opts, cert: cert, bundle: keep}, nil
}

// checkConfigured checks that a configured CA certificate can issue leaves
// with signer now.
func checkConfigured(cert *x509.Certificate, signer crypto.Signer, now time.Time) error {
	switch {
	case !publicKeysEqual(cert.PublicKey, signer.Public()):
		return errors.New("CA certificate does not match the CA key")
	case !cert.BasicConstraintsValid || !cert.IsCA:
		return errors.New("CA certificate is not a CA (basicConstraints CA:TRUE)")
	case cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0:
		return errors.New("CA certificate lacks the certSign key usage")
	case now.Before(cert.NotBefore) || !now.Before(cert.NotAfter):
		return fmt.Errorf("CA certificate is not valid now (valid %s to %s)", cert.NotBefore, cert.NotAfter)
	}
	return nil
}

func selfSign(signer crypto.Signer, cn string, now time.Time, validity time.Duration) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("self-signing CA certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// Certificate returns the CA certificate used for issuing.
func (c *CA) Certificate() *x509.Certificate { return c.cert }

// Bundle returns all CA certificates relays should trust.
func (c *CA) Bundle() []*x509.Certificate { return slices.Clone(c.bundle) }

// Device describes the device certificate to issue.
type Device struct {
	// PublicKey is the attested Secure Enclave key; must be ECDSA P-384.
	PublicKey crypto.PublicKey
	// User is the OIDC subject.
	User string
	// DeviceID is the attested serial number.
	DeviceID string
	// Name is the user-chosen device name, used as the subject CN.
	Name string
	// PreferredUsername is optional, added as the subject UID.
	PreferredUsername string
}

var (
	userRe     = regexp.MustCompile(`^[a-z0-9._-]{1,128}$`)
	deviceIDRe = regexp.MustCompile(`^[A-Z0-9]{1,64}$`)
)

// ValidUser reports whether user can appear in the identity URN.
func ValidUser(user string) bool { return userRe.MatchString(user) }

// ValidDeviceID reports whether id can appear in the identity URN.
func ValidDeviceID(id string) bool { return deviceIDRe.MatchString(id) }

// IdentityURI returns the device identity URI SAN.
func IdentityURI(user, deviceID string) (*url.URL, error) {
	if !ValidUser(user) {
		return nil, fmt.Errorf("invalid user %q", user)
	}
	if !ValidDeviceID(deviceID) {
		return nil, fmt.Errorf("invalid device ID %q", deviceID)
	}
	return &url.URL{Scheme: "urn", Opaque: urnPrefix + user + ":" + deviceID}, nil
}

// ValidDisplayString reports whether s is acceptable as a subject display
// value (device name, preferred username).
func ValidDisplayString(s string) bool {
	if s == "" || len(s) > 64 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Issue signs a device certificate. It returns the DER chain (leaf, CA).
func (c *CA) Issue(ctx context.Context, d Device) ([][]byte, error) {
	pub, ok := d.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil, errors.New("device key must be ECDSA P-384")
	}
	uri, err := IdentityURI(d.User, d.DeviceID)
	if err != nil {
		return nil, err
	}
	if !ValidDisplayString(d.Name) {
		return nil, fmt.Errorf("invalid device name %q", d.Name)
	}
	subject := pkix.Name{CommonName: d.Name}
	if d.PreferredUsername != "" {
		if !ValidDisplayString(d.PreferredUsername) {
			return nil, fmt.Errorf("invalid preferred username %q", d.PreferredUsername)
		}
		subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: OIDUserID, Value: d.PreferredUsername}}
	}

	now := c.opts.Now()
	notAfter := now.Add(c.opts.LeafValidity)
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, errors.New("CA certificate has expired")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		URIs:                  []*url.URL{uri},
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.signer)
	if err != nil {
		return nil, fmt.Errorf("signing device certificate: %w", err)
	}
	slog.InfoContext(ctx, "issued device certificate",
		"serial", serial.Text(16), "identity", uri.String(), "name", d.Name, "not_after", notAfter)
	return [][]byte{der, c.cert.Raw}, nil
}

// randomSerial returns a positive random 128-bit serial number.
func randomSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ab, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	bb, err := x509.MarshalPKIXPublicKey(b)
	return err == nil && bytes.Equal(ab, bb)
}
