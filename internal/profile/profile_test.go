package profile

import (
	"encoding/json"
	"testing"

	"howett.net/plist"

	"lds.li/networkrelayprovisioner/internal/config"
)

func TestBuild(t *testing.T) {
	req := Request{
		BaseURL:    "https://enroll.example.com",
		AssetURL:   "https://enroll.example.com/asset/tok",
		ProfileID:  ProfileID("u1", "My Mac"),
		DeviceName: "My Mac",
		Relays: []config.Relay{
			{ID: "a", Name: "Relay A", HTTP2URL: "https://a.example.com/", MatchDomains: []string{"a.example"}},
			{ID: "b", Name: "Relay B", HTTP2URL: "https://b.example.com/", MatchDomains: []string{"b.example"}},
		},
	}
	b1, err := Build(req)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		PayloadIdentifier string
		PayloadScope      string
		PayloadContent    []struct {
			PayloadType  string
			Declarations [][]byte
		}
	}
	if _, err := plist.Unmarshal(b1, &p); err != nil {
		t.Fatal(err)
	}
	if p.PayloadScope != "System" {
		t.Errorf("scope %q", p.PayloadScope)
	}
	if p.PayloadIdentifier != "com.example.enroll.device."+req.ProfileID {
		t.Errorf("identifier %q", p.PayloadIdentifier)
	}
	if len(p.PayloadContent) != 1 || p.PayloadContent[0].PayloadType != "com.apple.declarations" {
		t.Fatalf("content: %+v", p.PayloadContent)
	}
	decls := p.PayloadContent[0].Declarations
	if len(decls) != 4 {
		t.Fatalf("want 4 declarations, got %d", len(decls))
	}
	var asset, relay, act map[string]any
	json.Unmarshal(decls[0], &asset)
	json.Unmarshal(decls[1], &relay)
	json.Unmarshal(decls[3], &act)
	if asset["Type"] != "com.apple.asset.credential.acme" || relay["Type"] != "com.apple.configuration.network.relay" || act["Type"] != "com.apple.activation.simple" {
		t.Fatalf("types: %v %v %v", asset["Type"], relay["Type"], act["Type"])
	}
	rp := relay["Payload"].(map[string]any)
	if rp["Relays"].([]any)[0].(map[string]any)["IdentityAssetReference"] != asset["Identifier"] {
		t.Error("relay does not reference identity asset")
	}
	if _, ok := rp["Relays"].([]any)[0].(map[string]any)["HTTP3RelayURL"]; ok {
		t.Error("HTTP3RelayURL must not be set")
	}
	if n := len(act["Payload"].(map[string]any)["StandardConfigurations"].([]any)); n != 2 {
		t.Errorf("activation activates %d configs, want 2", n)
	}

	// Fresh identifiers each build; stable profile identifier.
	b2, _ := Build(req)
	var p2 struct {
		PayloadIdentifier string
		PayloadContent    []struct{ Declarations [][]byte }
	}
	plist.Unmarshal(b2, &p2)
	var asset2 map[string]any
	json.Unmarshal(p2.PayloadContent[0].Declarations[0], &asset2)
	if p2.PayloadIdentifier != p.PayloadIdentifier {
		t.Error("profile identifier not stable")
	}
	if asset2["Identifier"] == asset["Identifier"] || asset2["ServerToken"] == asset["ServerToken"] {
		t.Error("declaration identifiers/server tokens reused")
	}
}

func TestProfileIDStable(t *testing.T) {
	if ProfileID("u", "Mac ") != ProfileID("u", "mac") || ProfileID("u", "a") == ProfileID("v", "a") {
		t.Error("ProfileID normalisation")
	}
}

func TestCredentialAsset(t *testing.T) {
	b, err := CredentialAsset("https://e/acme/directory", "tok", "Mac")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["ClientIdentifier"] != "tok" || m["HardwareBound"] != true || m["Attest"] != true || m["KeySize"] != float64(384) {
		t.Errorf("asset: %s", b)
	}
}
