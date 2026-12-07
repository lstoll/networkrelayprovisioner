// Package config loads the provisioner's YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// Config is the top-level provisioner configuration.
type Config struct {
	// Issuer is the OIDC issuer URL users sign in with.
	Issuer string `json:"issuer"`
	// ClientID is the OIDC client ID. Defaults to BaseURL.
	ClientID string `json:"clientID,omitempty"`
	// RequireGroup, if set, must appear in the ID token's groups claim to
	// mint enroll tokens.
	RequireGroup string `json:"requireGroup,omitempty"`
	// BaseURL is the public https origin serving the UI, ACME and assets.
	BaseURL string `json:"baseURL"`
	// ProfileFormat is the default profile format offered in the UI:
	// "legacy" (ACME + Relay payloads; iOS 17 / macOS 14 and later, relay
	// payload deprecated in 27) or "declarations" (iOS 27 / macOS 27 and
	// later). Defaults to "legacy". Users can pick the other per download.
	ProfileFormat string `json:"profileFormat,omitempty"`

	CA       CA       `json:"ca"`
	Relays   []Relay  `json:"relays"`
	Denylist Denylist `json:"denylist,omitempty"`
}

// CA configures the device CA. Exactly one of FlyKMS or KeyPair is set.
type CA struct {
	// FlyKMS locates the CA signing key in flykms. The app self-signs and
	// re-issues the CA certificate.
	FlyKMS *FlyKMS `json:"flykms,omitempty"`
	// KeyPair is a CA certificate and private key from files, used as is.
	KeyPair *KeyPair `json:"keyPair,omitempty"`
	// CommonName for self-signed CA certificates (flykms only).
	CommonName string `json:"commonName"`
	// LeafValidity is how long device certificates are valid. Capped at the
	// CA certificate's NotAfter.
	LeafValidity Duration `json:"leafValidity"`
	// CAValidity is how long newly self-signed CA certificates are valid
	// (flykms only).
	CAValidity Duration `json:"caValidity"`
	// TrustBundleName is the ClusterTrustBundle holding the CA certs.
	TrustBundleName string `json:"trustBundleName"`
	// SignerName is the signerName on the ClusterTrustBundle.
	SignerName string `json:"signerName"`
}

// FlyKMS locates an ECDSA P-384 signing key in flykms.
type FlyKMS struct {
	// URL is the flykms service origin.
	URL string `json:"url"`
	// HandleFile holds the key handle (mounted from a Secret).
	HandleFile string `json:"handleFile"`
	// TokenFile holds the bearer token (a projected service account token
	// with the flykms URL as audience). Re-read periodically.
	TokenFile string `json:"tokenFile"`
}

// KeyPair is a CA certificate and its private key, PEM files. The
// certificate file holds exactly the CA certificate (no chain); the key may
// be PKCS #8, SEC 1 EC or PKCS #1 RSA.
type KeyPair struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// Relay is a network relay offered in generated profiles.
type Relay struct {
	// ID is a stable identifier, used in forms and declaration identifiers.
	ID string `json:"id"`
	// Name is shown to users and used as the relay's VisibleName.
	Name string `json:"name"`
	// HTTP2URL is the relay's HTTP2RelayURL.
	HTTP2URL string `json:"http2URL"`
	// MatchDomains are suffix-matched domains routed via the relay.
	MatchDomains []string `json:"matchDomains"`
	// Default relays are pre-selected in the UI.
	Default bool `json:"default,omitempty"`
}

// Denylist refuses issuance for listed devices.
type Denylist struct {
	// DeviceIDs are attested serial numbers that may not enroll.
	DeviceIDs []string `json:"deviceIDs,omitempty"`
}

// Duration is a time.Duration that unmarshals from a Go duration string.
type Duration struct{ time.Duration }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = v
	return nil
}

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + d.String() + `"`), nil
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses and validates YAML config, rejecting unknown fields.
func Parse(b []byte) (*Config, error) {
	var c Config
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	c.setDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) setDefaults() {
	if c.ClientID == "" {
		c.ClientID = c.BaseURL
	}
	if c.ProfileFormat == "" {
		c.ProfileFormat = "legacy"
	}
	if c.CA.CommonName == "" {
		c.CA.CommonName = "Device CA"
	}
	if c.CA.LeafValidity.Duration == 0 {
		c.CA.LeafValidity.Duration = 365 * 24 * time.Hour
	}
	if c.CA.CAValidity.Duration == 0 {
		c.CA.CAValidity.Duration = 10 * 365 * 24 * time.Hour
	}
	if c.CA.SignerName == "" {
		c.CA.SignerName = "lds.li/device-signer"
	}
	if c.CA.TrustBundleName == "" {
		c.CA.TrustBundleName = strings.ReplaceAll(c.CA.SignerName, "/", ":") + ":ca"
	}
}

var (
	relayIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	deviceIDRe = regexp.MustCompile(`^[A-Z0-9]+$`)
)

func (c *Config) validate() error {
	var errs []error
	if err := httpsURL(c.Issuer, false); err != nil {
		errs = append(errs, fmt.Errorf("issuer: %w", err))
	}
	if err := httpsURL(c.BaseURL, true); err != nil {
		errs = append(errs, fmt.Errorf("baseURL: %w", err))
	}
	// Mirrors profile.Formats (profile imports config, so not referenced).
	if c.ProfileFormat != "legacy" && c.ProfileFormat != "declarations" {
		errs = append(errs, fmt.Errorf("profileFormat: must be legacy or declarations, got %q", c.ProfileFormat))
	}
	switch fk, kp := c.CA.FlyKMS, c.CA.KeyPair; {
	case (fk == nil) == (kp == nil):
		errs = append(errs, errors.New("ca: set exactly one of flykms or keyPair"))
	case fk != nil:
		if err := httpsURL(fk.URL, true); err != nil {
			errs = append(errs, fmt.Errorf("ca.flykms.url: %w", err))
		}
		if fk.HandleFile == "" || fk.TokenFile == "" {
			errs = append(errs, errors.New("ca.flykms: handleFile and tokenFile are required"))
		}
		if c.CA.CAValidity.Duration <= c.CA.LeafValidity.Duration {
			errs = append(errs, errors.New("ca: caValidity must exceed leafValidity"))
		}
	case kp != nil:
		if kp.CertFile == "" || kp.KeyFile == "" {
			errs = append(errs, errors.New("ca.keyPair: certFile and keyFile are required"))
		}
	}
	if c.CA.LeafValidity.Duration <= 0 {
		errs = append(errs, errors.New("ca.leafValidity: must be positive"))
	}
	if !strings.HasPrefix(c.CA.TrustBundleName, strings.ReplaceAll(c.CA.SignerName, "/", ":")+":") {
		errs = append(errs, errors.New("ca.trustBundleName: must be prefixed with signerName (/ replaced by :) and ':'"))
	}
	if len(c.Relays) == 0 {
		errs = append(errs, errors.New("relays: at least one relay is required"))
	}
	seen := map[string]bool{}
	domains := map[string]string{}
	for i, r := range c.Relays {
		p := fmt.Sprintf("relays[%d]", i)
		if !relayIDRe.MatchString(r.ID) {
			errs = append(errs, fmt.Errorf("%s.id: must match %s", p, relayIDRe))
		}
		if seen[r.ID] {
			errs = append(errs, fmt.Errorf("%s.id: duplicate %q", p, r.ID))
		}
		seen[r.ID] = true
		if r.Name == "" {
			errs = append(errs, fmt.Errorf("%s.name: required", p))
		}
		if err := httpsURL(r.HTTP2URL, true); err != nil {
			errs = append(errs, fmt.Errorf("%s.http2URL: %w", p, err))
		}
		if len(r.MatchDomains) == 0 {
			// No match domains means full tunnel on Apple devices; refuse
			// that by accident.
			errs = append(errs, fmt.Errorf("%s.matchDomains: at least one domain is required", p))
		}
		for _, d := range r.MatchDomains {
			d = strings.ToLower(d)
			if other, ok := domains[d]; ok {
				// Overlap precedence between relay configs is unknown; keep disjoint.
				errs = append(errs, fmt.Errorf("%s.matchDomains: %q already used by relay %q", p, d, other))
			}
			domains[d] = r.ID
		}
	}
	for i, d := range c.Denylist.DeviceIDs {
		if !deviceIDRe.MatchString(d) {
			errs = append(errs, fmt.Errorf("denylist.deviceIDs[%d]: must be an uppercase serial", i))
		}
	}
	return errors.Join(errs...)
}

// Denied reports whether deviceID is on the denylist.
func (c *Config) Denied(deviceID string) bool {
	for _, d := range c.Denylist.DeviceIDs {
		if d == deviceID {
			return true
		}
	}
	return false
}

func httpsURL(s string, originOnly bool) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("must be an https URL, got %q", s)
	}
	if originOnly && strings.Trim(u.Path, "/") != "" {
		return fmt.Errorf("must not have a path, got %q", s)
	}
	return nil
}
