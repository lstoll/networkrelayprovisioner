// Package profile generates the Apple configuration profile that enrolls a
// device: a declarations payload holding an ACME credential asset, one
// network relay configuration per selected relay, and an activation.
package profile

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"howett.net/plist"

	"lds.li/networkrelayprovisioner/internal/config"
)

// ContentType is the MIME type for configuration profiles.
const ContentType = "application/x-apple-aspen-config"

// Request describes one profile download.
type Request struct {
	// BaseURL is the app's public origin.
	BaseURL string
	// AssetURL is the credential-asset URL (contains the enroll token).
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

// Build returns the .mobileconfig bytes. Declaration identifiers and server
// tokens are fresh on every call, so installing over an existing profile
// (same PayloadIdentifier) re-runs enrollment.
func Build(r Request) ([]byte, error) {
	if len(r.Relays) == 0 {
		return nil, errors.New("profile: at least one relay is required")
	}
	if r.ProfileID == "" || r.AssetURL == "" || r.DeviceName == "" {
		return nil, errors.New("profile: profile ID, asset URL and device name are required")
	}
	prefix, err := identifierPrefix(r.BaseURL)
	if err != nil {
		return nil, err
	}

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

	ident := prefix + ".device." + r.ProfileID
	prof := map[string]any{
		"PayloadType":        "Configuration",
		"PayloadVersion":     1,
		"PayloadIdentifier":  ident,
		"PayloadUUID":        newUUID(),
		"PayloadDisplayName": "Device access: " + r.DeviceName,
		"PayloadDescription": "Installs a hardware-bound device certificate and network relay configuration.",
		// System scope is required: with User scope the relay silently
		// connects without the identity.
		"PayloadScope": "System",
		"PayloadContent": []any{map[string]any{
			"PayloadType":        "com.apple.declarations",
			"PayloadVersion":     1,
			"PayloadIdentifier":  ident + ".declarations",
			"PayloadUUID":        newUUID(),
			"PayloadDisplayName": "Device access declarations",
			"Declarations":       items,
		}},
	}
	var buf bytes.Buffer
	enc := plist.NewEncoderForFormat(&buf, plist.XMLFormat)
	enc.Indent("\t")
	if err := enc.Encode(prof); err != nil {
		return nil, fmt.Errorf("encoding profile: %w", err)
	}
	return buf.Bytes(), nil
}

// CredentialAsset returns the ACME credential asset JSON served at the
// asset URL (fetched unauthenticated by RemoteManagementDaemon).
func CredentialAsset(directoryURL, token, deviceName string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"DirectoryURL":     directoryURL,
		"ClientIdentifier": token,
		"KeyType":          "ECSECPrimeRandom",
		"KeySize":          256,
		"HardwareBound":    true,
		"Attest":           true,
		"Subject":          [][][]string{{{"CN", deviceName}}},
		"ExtendedKeyUsage": []string{"1.3.6.1.5.5.7.3.2"},
		"UsageFlags":       1,
	})
}
