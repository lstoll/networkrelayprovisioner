// Package appleattest verifies Apple Managed Device Attestation statements
// presented in ACME device-attest-01 challenges (attestation format "apple").
package appleattest

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

//go:embed apple_enterprise_attestation_root_ca.pem
var appleRootPEM []byte

// Apple attestation certificate extension OIDs.
var (
	OIDSerialNumber = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 1}
	OIDUDID         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 2}
	OIDProductType  = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 4}
	OIDOSVersion    = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 10, 1}
	OIDSEPVersion   = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 10, 2}
	OIDNonce        = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 11, 1}
)

// AppleRoots returns a pool holding the Apple Enterprise Attestation Root CA.
func AppleRoots() *x509.CertPool {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(appleRootPEM) {
		panic("appleattest: bad embedded root")
	}
	return p
}

// Attestation is a verified attestation.
type Attestation struct {
	// PublicKey is the attested (Secure Enclave) key.
	PublicKey crypto.PublicKey
	// SerialNumber is the attested hardware serial.
	SerialNumber string
	// Informational fields, may be empty.
	UDID, ProductType, OSVersion, SEPVersion string
}

// Verifier verifies attestation objects.
type Verifier struct {
	// Roots are the trusted attestation roots; nil means Apple's.
	Roots *x509.CertPool
	// Now overrides the clock, for tests.
	Now func() time.Time
}

type attObj struct {
	Fmt     string `cbor:"fmt"`
	AttStmt struct {
		X5C [][]byte `cbor:"x5c"`
	} `cbor:"attStmt"`
}

var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		MaxArrayElements: 16,
		MaxMapPairs:      16,
		MaxNestedLevels:  8,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Verify checks a CBOR attestation object against the ACME challenge token:
// the x5c chain must lead to a trusted root, and the nonce extension must be
// sha256(token).
func (v *Verifier) Verify(raw []byte, challengeToken string) (*Attestation, error) {
	var obj attObj
	if err := decMode.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("decoding attestation object: %w", err)
	}
	if obj.Fmt != "apple" {
		return nil, fmt.Errorf("unsupported attestation format %q", obj.Fmt)
	}
	if len(obj.AttStmt.X5C) == 0 {
		return nil, errors.New("attestation has no x5c")
	}
	leaf, err := x509.ParseCertificate(obj.AttStmt.X5C[0])
	if err != nil {
		return nil, fmt.Errorf("parsing attestation certificate: %w", err)
	}
	inter := x509.NewCertPool()
	for _, der := range obj.AttStmt.X5C[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing attestation intermediate: %w", err)
		}
		inter.AddCert(c)
	}
	roots := v.Roots
	if roots == nil {
		roots = AppleRoots()
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("attestation chain: %w", err)
	}

	a := &Attestation{PublicKey: leaf.PublicKey}
	var nonce []byte
	for _, e := range leaf.Extensions {
		switch {
		case e.Id.Equal(OIDNonce):
			nonce = e.Value
		case e.Id.Equal(OIDSerialNumber):
			a.SerialNumber = string(e.Value)
		case e.Id.Equal(OIDUDID):
			a.UDID = string(e.Value)
		case e.Id.Equal(OIDProductType):
			a.ProductType = string(e.Value)
		case e.Id.Equal(OIDOSVersion):
			a.OSVersion = string(e.Value)
		case e.Id.Equal(OIDSEPVersion):
			a.SEPVersion = string(e.Value)
		}
	}
	want := sha256.Sum256([]byte(challengeToken))
	if len(nonce) == 0 || subtle.ConstantTimeCompare(nonce, want[:]) != 1 {
		return nil, errors.New("attestation nonce does not match challenge token")
	}
	a.SerialNumber = strings.ToUpper(strings.TrimSpace(a.SerialNumber))
	if a.SerialNumber == "" || bytes.ContainsAny([]byte(a.SerialNumber), ":\x00") {
		return nil, errors.New("attestation has no usable serial number")
	}
	return a, nil
}
