package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientID != c.BaseURL {
		t.Errorf("clientID default: got %q", c.ClientID)
	}
	if c.CA.TrustBundleName != "lds.li:device-signer:ca" {
		t.Errorf("trust bundle default: got %q", c.CA.TrustBundleName)
	}
	if c.ProfileFormat != "legacy" {
		t.Errorf("profile format default: got %q", c.ProfileFormat)
	}
	if c.CA.LeafValidity.Duration != 8760*time.Hour {
		t.Errorf("leaf validity: got %v", c.CA.LeafValidity)
	}
}

func TestInvalid(t *testing.T) {
	base := `
issuer: https://id.example.com
baseURL: https://enroll.example.com
ca:
  flykms:
    url: https://kms.example.com
    handleFile: /h
    tokenFile: /t
relays:
  - id: a
    name: A
    http2URL: https://a.example.com/
    matchDomains: [a.example]
`
	for name, tc := range map[string]struct{ yaml, want string }{
		"unknown field": {base + "bogus: 1\n", "unknown field"},
		"no relays":     {strings.Split(base, "relays:")[0], "at least one relay"},
		"overlap": {base + `  - id: b
    name: B
    http2URL: https://b.example.com/
    matchDomains: [A.example]
`, "already used"},
		"no match domains": {strings.Replace(base, "    matchDomains: [a.example]\n", "", 1), "at least one domain"},
		"http relay":       {strings.Replace(base, "https://a.", "http://a.", 1), "https URL"},
		"http flykms":      {strings.Replace(base, "https://kms.", "http://kms.", 1), "ca.flykms.url"},
		"no handle":        {strings.Replace(base, "    handleFile: /h\n", "", 1), "handleFile"},
		"both keys":        {strings.Replace(base, "ca:\n", "ca:\n  keyPair: {certFile: /c, keyFile: /k}\n", 1), "exactly one"},
		"no key":           {strings.Replace(base, "  flykms:\n    url: https://kms.example.com\n    handleFile: /h\n    tokenFile: /t\n", "  commonName: x\n", 1), "exactly one"},
		"keyPair no key":   {strings.Replace(base, "  flykms:\n    url: https://kms.example.com\n    handleFile: /h\n    tokenFile: /t\n", "  keyPair: {certFile: /c}\n", 1), "keyFile"},
		"lower denylist":   {base + "denylist:\n  deviceIDs: [abc]\n", "uppercase"},
		"bad format":       {base + "profileFormat: mdm\n", "profileFormat"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
