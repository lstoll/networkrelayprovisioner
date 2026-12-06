package profile

import (
	"encoding/json"
	"testing"

	"howett.net/plist"

	"lds.li/networkrelayprovisioner/internal/config"
)

func testRelays() []config.Relay {
	return []config.Relay{
		{ID: "a", Name: "Relay A", HTTP2URL: "https://a.example.com/", MatchDomains: []string{"a.example"}},
		{ID: "b", Name: "Relay B", HTTP2URL: "https://b.example.com/", MatchDomains: []string{"b.example"}},
	}
}

func TestBuildDeclarations(t *testing.T) {
	req := Request{
		Format:     FormatDeclarations,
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

func TestBuildLegacy(t *testing.T) {
	req := Request{
		Format:       FormatLegacy,
		BaseURL:      "https://enroll.example.com",
		DirectoryURL: "https://enroll.example.com/acme/directory",
		Token:        "tok",
		ProfileID:    ProfileID("u1", "My Mac"),
		DeviceName:   "My Mac",
		Relays:       testRelays(),
	}
	b, err := Build(req)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		PayloadIdentifier string
		PayloadScope      string
		PayloadContent    []map[string]any
	}
	if _, err := plist.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if p.PayloadScope != "System" || p.PayloadIdentifier != "com.example.enroll.device."+req.ProfileID {
		t.Errorf("scope %q identifier %q", p.PayloadScope, p.PayloadIdentifier)
	}
	if len(p.PayloadContent) != 3 {
		t.Fatalf("want ACME + 2 relay payloads, got %d", len(p.PayloadContent))
	}
	acme := p.PayloadContent[0]
	if acme["PayloadType"] != "com.apple.security.acme" {
		t.Fatalf("first payload %v", acme["PayloadType"])
	}
	// Same key request as the credential asset.
	var asset map[string]any
	ab, _ := CredentialAsset(req.DirectoryURL, req.Token, req.DeviceName)
	json.Unmarshal(ab, &asset)
	for k, v := range asset {
		got, _ := json.Marshal(acme[k])
		want, _ := json.Marshal(v)
		if string(got) != string(want) {
			t.Errorf("ACME payload %s = %s, credential asset has %s", k, got, want)
		}
	}
	for i, rl := range req.Relays {
		rp := p.PayloadContent[i+1]
		if rp["PayloadType"] != "com.apple.relay.managed" || rp["PayloadIdentifier"] != p.PayloadIdentifier+".relay."+rl.ID {
			t.Errorf("relay %d: %v %v", i, rp["PayloadType"], rp["PayloadIdentifier"])
		}
		item := rp["Relays"].([]any)[0].(map[string]any)
		if item["PayloadCertificateUUID"] != acme["PayloadUUID"] || item["HTTP2RelayURL"] != rl.HTTP2URL {
			t.Errorf("relay %d item: %v", i, item)
		}
		if _, ok := item["HTTP3RelayURL"]; ok {
			t.Error("HTTP3RelayURL must not be set")
		}
		if md := rp["MatchDomains"].([]any); len(md) != 1 || md[0] != rl.MatchDomains[0] {
			t.Errorf("relay %d match domains %v", i, md)
		}
	}

	// Fresh payload UUIDs each build.
	b2, _ := Build(req)
	var p2 struct{ PayloadContent []map[string]any }
	plist.Unmarshal(b2, &p2)
	if p2.PayloadContent[0]["PayloadUUID"] == acme["PayloadUUID"] {
		t.Error("ACME PayloadUUID reused")
	}
}

func TestBuildErrors(t *testing.T) {
	base := Request{BaseURL: "https://e.example.com", ProfileID: "p", DeviceName: "d", Relays: testRelays()}
	for name, r := range map[string]Request{
		"no format":         base,
		"unknown format":    func() Request { r := base; r.Format = "mdm"; return r }(),
		"legacy no token":   func() Request { r := base; r.Format = FormatLegacy; r.DirectoryURL = "https://e/d"; return r }(),
		"declarations bare": func() Request { r := base; r.Format = FormatDeclarations; return r }(),
		"no relays": func() Request {
			r := base
			r.Format = FormatDeclarations
			r.AssetURL = "https://e/a"
			r.Relays = nil
			return r
		}(),
	} {
		if _, err := Build(r); err == nil {
			t.Errorf("%s: expected error", name)
		}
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
