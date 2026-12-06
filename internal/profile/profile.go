// Package profile generates the Apple configuration profile that enrolls a
// device: a hardware-bound, attested ACME identity plus one network relay
// configuration per selected relay. It has two formats; see Format.
package profile

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"howett.net/plist"

	"lds.li/networkrelayprovisioner/internal/config"
)

// ContentType is the MIME type for configuration profiles.
const ContentType = "application/x-apple-aspen-config"

// Format selects how the identity and relays are expressed.
type Format string

const (
	// FormatLegacy uses the com.apple.security.acme and
	// com.apple.relay.managed payloads. The relay payload works from iOS 17 /
	// macOS 14 but is deprecated in 27. Settings shows the payload details.
	FormatLegacy Format = "legacy"
	// FormatDeclarations wraps a credential asset, network relay
	// configurations and an activation in a com.apple.declarations payload.
	// The relay configuration needs iOS 27 / macOS 27. Settings shows only an
	// opaque declarations item.
	FormatDeclarations Format = "declarations"
)

// Formats lists the supported formats.
var Formats = []Format{FormatLegacy, FormatDeclarations}

// Valid reports whether f is a supported format.
func (f Format) Valid() bool { return slices.Contains(Formats, f) }

// Request describes one profile download.
type Request struct {
	// Format is the profile format.
	Format Format
	// BaseURL is the app's public origin.
	BaseURL string
	// DirectoryURL is the ACME directory URL (legacy format).
	DirectoryURL string
	// Token is the enroll token, the ACME ClientIdentifier (legacy format).
	Token string
	// AssetURL is the credential-asset URL containing the enroll token
	// (declarations format).
	AssetURL string
	// ProfileID is stable per (user, device) so reinstalling replaces.
	ProfileID string
	// DeviceName is shown in the profile and Settings.
	DeviceName string
	// Relays to include; at least one.
	Relays []config.Relay
}

// ProfileID derives the stable profile identifier suffix for a device.
func ProfileID(user, deviceName string) string {
	sum := sha256.Sum256([]byte(user + "\x00" + strings.ToLower(strings.TrimSpace(deviceName))))
	return hex.EncodeToString(sum[:12])
}

// identifierPrefix reverses the base URL host: enroll.example.com ->
// com.example.enroll.
func identifierPrefix(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid base URL %q", baseURL)
	}
	parts := strings.Split(u.Hostname(), ".")
	slices.Reverse(parts)
	return strings.Join(parts, "."), nil
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]))
}

type declaration struct {
	Type        string `json:"Type"`
	Identifier  string `json:"Identifier"`
	ServerToken string `json:"ServerToken"`
	Payload     any    `json:"Payload"`
}

// Build returns the .mobileconfig bytes. Payload and declaration
// identifiers are fresh on every call, so installing over an existing profile
// (same PayloadIdentifier, whichever format) re-runs enrollment.
func Build(r Request) ([]byte, error) {
	if len(r.Relays) == 0 {
		return nil, errors.New("profile: at least one relay is required")
	}
	if r.ProfileID == "" || r.DeviceName == "" {
		return nil, errors.New("profile: profile ID and device name are required")
	}
	prefix, err := identifierPrefix(r.BaseURL)
	if err != nil {
		return nil, err
	}
	ident := prefix + ".device." + r.ProfileID

	var content []any
	switch r.Format {
	case FormatLegacy:
		if r.DirectoryURL == "" || r.Token == "" {
			return nil, errors.New("profile: legacy format needs the directory URL and token")
		}
		content = legacyPayloads(r, ident)
	case FormatDeclarations:
		if r.AssetURL == "" {
			return nil, errors.New("profile: declarations format needs the asset URL")
		}
		content, err = declarationsPayloads(r, ident)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("profile: unknown format %q", r.Format)
	}

	prof := map[string]any{
		"PayloadType":        "Configuration",
		"PayloadVersion":     1,
		"PayloadIdentifier":  ident,
		"PayloadUUID":        newUUID(),
		"PayloadDisplayName": "Device access: " + r.DeviceName,
		"PayloadDescription": "Installs a hardware-bound device certificate and network relay configuration.",
		// System scope is required: with User scope the relay silently
		// connects without the identity.
		"PayloadScope":   "System",
		"PayloadContent": content,
	}
	var buf bytes.Buffer
	enc := plist.NewEncoderForFormat(&buf, plist.XMLFormat)
	enc.Indent("\t")
	if err := enc.Encode(prof); err != nil {
		return nil, fmt.Errorf("encoding profile: %w", err)
	}
	return buf.Bytes(), nil
}

// legacyPayloads returns an ACME Certificate payload and one Relay payload
// per relay, each pointing at the ACME identity by PayloadCertificateUUID.
func legacyPayloads(r Request, ident string) []any {
	acmeUUID := newUUID()
	acme := acmeSettings(r.DirectoryURL, r.Token, r.DeviceName)
	maps.Copy(acme, map[string]any{
		"PayloadType":        "com.apple.security.acme",
		"PayloadVersion":     1,
		"PayloadIdentifier":  ident + ".acme",
		"PayloadUUID":        acmeUUID,
		"PayloadDisplayName": "Device certificate",
	})
	content := []any{acme}
	for _, rl := range r.Relays {
		content = append(content, map[string]any{
			"PayloadType":        "com.apple.relay.managed",
			"PayloadVersion":     1,
			"PayloadIdentifier":  ident + ".relay." + rl.ID,
			"PayloadUUID":        newUUID(),
			"PayloadDisplayName": rl.Name,
			"Relays":             []any{map[string]any{"HTTP2RelayURL": rl.HTTP2URL, "PayloadCertificateUUID": acmeUUID}},
			"MatchDomains":       rl.MatchDomains,
		})
	}
	return content
}

// declarationsPayloads returns a declarations payload holding the ACME
// credential asset, one network relay configuration per relay and an
// activation.
func declarationsPayloads(r Request, ident string) ([]any, error) {
	assetID := newUUID()
	decls := []declaration{{
		Type:        "com.apple.asset.credential.acme",
		Identifier:  assetID,
		ServerToken: newUUID(),
		Payload: map[string]any{
			"Reference":      map[string]any{"DataURL": r.AssetURL, "ContentType": "application/json"},
			"Authentication": map[string]any{"Type": "None"},
		},
	}}
	var relayIDs []string
	for _, rl := range r.Relays {
		id := newUUID()
		relayIDs = append(relayIDs, id)
		decls = append(decls, declaration{
			Type:        "com.apple.configuration.network.relay",
			Identifier:  id,
			ServerToken: newUUID(),
			Payload: map[string]any{
				"VisibleName":  rl.Name,
				"Relays":       []any{map[string]any{"HTTP2RelayURL": rl.HTTP2URL, "IdentityAssetReference": assetID}},
				"MatchDomains": rl.MatchDomains,
			},
		})
	}
	decls = append(decls, declaration{
		Type:        "com.apple.activation.simple",
		Identifier:  newUUID(),
		ServerToken: newUUID(),
		Payload:     map[string]any{"StandardConfigurations": relayIDs},
	})

	var items [][]byte
	for _, d := range decls {
		b, err := json.Marshal(d)
		if err != nil {
			return nil, err
		}
		items = append(items, b)
	}
	return []any{map[string]any{
		"PayloadType":        "com.apple.declarations",
		"PayloadVersion":     1,
		"PayloadIdentifier":  ident + ".declarations",
		"PayloadUUID":        newUUID(),
		"PayloadDisplayName": "Device access declarations",
		"Declarations":       items,
	}}, nil
}

// acmeSettings are the ACME client settings shared by the legacy ACME
// payload and the credential asset, so both formats request the same key.
func acmeSettings(directoryURL, token, deviceName string) map[string]any {
	return map[string]any{
		"DirectoryURL":     directoryURL,
		"ClientIdentifier": token,
		"KeyType":          "ECSECPrimeRandom",
		"KeySize":          384,
		"HardwareBound":    true,
		"Attest":           true,
		"Subject":          [][][]string{{{"CN", deviceName}}},
		"ExtendedKeyUsage": []string{"1.3.6.1.5.5.7.3.2"},
		"UsageFlags":       1,
	}
}

// CredentialAsset returns the ACME credential asset JSON served at the
// asset URL (fetched unauthenticated by RemoteManagementDaemon).
func CredentialAsset(directoryURL, token, deviceName string) ([]byte, error) {
	return json.Marshal(acmeSettings(directoryURL, token, deviceName))
}
