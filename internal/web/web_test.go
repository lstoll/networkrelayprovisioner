package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"howett.net/plist"
	"lds.li/keyset/insecurecleartext"
	"lds.li/keyset/memstore"
	"lds.li/oauth2ext/jwttest"
	"lds.li/oauth2ext/middleware"

	"lds.li/networkrelayprovisioner/internal/acme"
	"lds.li/networkrelayprovisioner/internal/appleattest"
	"lds.li/networkrelayprovisioner/internal/ca"
	"lds.li/networkrelayprovisioner/internal/config"
	"lds.li/networkrelayprovisioner/internal/enrolltoken"
	"lds.li/networkrelayprovisioner/internal/keys"
	"lds.li/networkrelayprovisioner/internal/trustbundle"
)

// fakeIdP is a minimal OIDC provider: /authorize immediately redirects back
// with a code, /token returns an ID token with the configured claims.
type fakeIdP struct {
	srv      *httptest.Server
	signer   *jwttest.Signer
	clientID string

	mu       sync.Mutex
	claims   map[string]any
	nonces   map[string]string
	authTime time.Time
}

func newFakeIdP(t *testing.T, clientID string) *fakeIdP {
	f := &fakeIdP{signer: jwttest.NewSigner(t), clientID: clientID, nonces: map[string]string{}, authTime: time.Now()}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"ES256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(f.signer.JWKS())
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("max_age") != "600" {
			http.Error(w, "max_age not requested", http.StatusBadRequest)
			return
		}
		code := rand.Text()
		f.mu.Lock()
		f.nonces[code] = q.Get("nonce")
		f.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		nonce := f.nonces[r.PostForm.Get("code")]
		c := maps.Clone(f.claims)
		at := f.authTime
		f.mu.Unlock()
		now := time.Now()
		c["iss"], c["aud"], c["nonce"] = f.srv.URL, f.clientID, nonce
		c["iat"], c["exp"], c["auth_time"] = now.Unix(), now.Add(15*time.Minute).Unix(), at.Unix()
		idt, err := f.signer.SignClaims(c)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 900, "id_token": idt})
	})
	return f
}

type webEnv struct {
	app *httptest.Server
	idp *fakeIdP
	hc  *http.Client
}

func newWebEnv(t *testing.T, requireGroup string) *webEnv {
	t.Helper()
	ctx := t.Context()
	app := httptest.NewUnstartedServer(nil)
	app.StartTLS()
	t.Cleanup(app.Close)
	base := app.URL

	idp := newFakeIdP(t, base)
	idp.claims = map[string]any{"sub": "01965028-e3d9-7023-ba57-7320ef6e4891", "preferred_username": "tester", "groups": []string{"infraadmin"}}

	cfg := &config.Config{
		Issuer: idp.srv.URL, ClientID: base, BaseURL: base, RequireGroup: requireGroup, ProfileFormat: "legacy",
		Relays: []config.Relay{{ID: "tailnet", Name: "Tailnet", HTTP2URL: "https://relay.example.com/", MatchDomains: []string{"example.ts.net"}, Default: true}},
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	c, err := ca.New(ctx, caKey, &trustbundle.Memory{}, ca.Options{CommonName: "T", CAValidity: 87600 * time.Hour, LeafValidity: 8760 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keys.Start(ctx, slog.Default(), memstore.New(insecurecleartext.Keeper))
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := enrolltoken.New(ks.EnrollToken)
	if err != nil {
		t.Fatal(err)
	}
	// Tests use a plain client-secret OIDC client against the fake IdP.
	sso, err := middleware.NewIDSSOHandlerFromDiscovery(ctx, nil, idp.srv.URL, base, "secret", base+CallbackPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(ctx, Deps{
		Config: cfg, CA: c, Tokens: tokens, OIDCClient: ks.OIDCClient, SSO: sso,
		ACME: acme.New(base, c, tokens, &appleattest.Verifier{}, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	app.Config.Handler = srv

	jar, _ := cookiejar.New(nil)
	hc := app.Client()
	hc.Jar = jar
	return &webEnv{app: app, idp: idp, hc: hc}
}

func (e *webEnv) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := e.hc.Get(e.app.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (e *webEnv) postForm(t *testing.T, path string, v url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.app.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := e.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestEnrollFlow(t *testing.T) {
	e := newWebEnv(t, "infraadmin")

	resp, body := e.get(t, "/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Enroll a device") || !strings.Contains(body, "tester") {
		t.Fatalf("home: %d %s", resp.StatusCode, body)
	}

	resp, body = e.postForm(t, "/enroll", url.Values{"device_name": {"Work Mac"}, "relay": {"tailnet"}, "profile_format": {"declarations"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Install the profile now") {
		t.Fatalf("enroll: %d %s", resp.StatusCode, body)
	}

	resp, body = e.get(t, "/enroll/profile")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("profile: %d %s", resp.StatusCode, body)
	}
	var p struct {
		PayloadContent []struct{ Declarations [][]byte }
	}
	if _, err := plist.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	var asset struct {
		Payload struct{ Reference struct{ DataURL string } }
	}
	_ = json.Unmarshal(p.PayloadContent[0].Declarations[0], &asset)
	assetURL := asset.Payload.Reference.DataURL
	if !strings.HasPrefix(assetURL, e.app.URL+"/asset/") {
		t.Fatalf("asset URL %q", assetURL)
	}

	// One-shot download.
	if resp, _ := e.get(t, "/enroll/profile"); resp.StatusCode != http.StatusGone {
		t.Errorf("second download: %d", resp.StatusCode)
	}

	// Credential asset, fetched without cookies like RemoteManagementDaemon.
	resp2, err := e.app.Client().Get(assetURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var cred map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&cred)
	if resp2.StatusCode != http.StatusOK || cred["DirectoryURL"] != e.app.URL+"/acme/directory" || cred["ClientIdentifier"] == "" {
		t.Fatalf("asset: %d %v", resp2.StatusCode, cred)
	}
}

func TestEnrollFlowLegacy(t *testing.T) {
	e := newWebEnv(t, "")
	e.get(t, "/")
	// No profile_format: the config default (legacy).
	if resp, body := e.postForm(t, "/enroll", url.Values{"device_name": {"Work Mac"}, "relay": {"tailnet"}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll: %d %s", resp.StatusCode, body)
	}
	resp, body := e.get(t, "/enroll/profile")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("profile: %d %s", resp.StatusCode, body)
	}
	var p struct{ PayloadContent []map[string]any }
	if _, err := plist.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.PayloadContent) != 2 || p.PayloadContent[0]["PayloadType"] != "com.apple.security.acme" || p.PayloadContent[1]["PayloadType"] != "com.apple.relay.managed" {
		t.Fatalf("payloads: %v", p.PayloadContent)
	}
	acme := p.PayloadContent[0]
	if acme["DirectoryURL"] != e.app.URL+"/acme/directory" {
		t.Errorf("directory URL %v", acme["DirectoryURL"])
	}
	// The inline ClientIdentifier is a live enroll token.
	tok, _ := acme["ClientIdentifier"].(string)
	if resp, err := e.app.Client().Get(e.app.URL + "/asset/" + tok); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("client identifier is not a valid token: %v %v", resp, err)
	}
}

func TestEnrollBadFormat(t *testing.T) {
	e := newWebEnv(t, "")
	e.get(t, "/")
	resp, body := e.postForm(t, "/enroll", url.Values{"device_name": {"Mac"}, "relay": {"tailnet"}, "profile_format": {"mdm"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "valid profile format") {
		t.Fatalf("bad format: %d %s", resp.StatusCode, body)
	}
}

func TestEnrollRequiresRecentAuth(t *testing.T) {
	e := newWebEnv(t, "")
	e.idp.authTime = time.Now().Add(-time.Hour)
	e.get(t, "/")
	_, body := e.postForm(t, "/enroll", url.Values{"device_name": {"Mac"}, "relay": {"tailnet"}})
	if !strings.Contains(body, "recent sign-in") {
		t.Fatalf("expected reauth prompt: %s", body)
	}
}

func TestRequireGroup(t *testing.T) {
	e := newWebEnv(t, "other-group")
	resp, _ := e.get(t, "/")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	e := newWebEnv(t, "")
	e.get(t, "/")
	req, _ := http.NewRequest(http.MethodPost, e.app.URL+"/enroll", strings.NewReader("device_name=x&relay=tailnet"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := e.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestPublicEndpoints(t *testing.T) {
	e := newWebEnv(t, "")
	c := e.app.Client() // no cookies
	for path, ct := range map[string]string{
		"/ca.pem":         "application/x-pem-file",
		JWKSPath:          "application/jwk-set+json",
		"/acme/directory": "application/json",
	} {
		resp, err := c.Get(e.app.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != ct {
			t.Errorf("%s: %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	resp, err := c.Get(e.app.URL + "/asset/not-a-token")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("bad asset token: %d", resp.StatusCode)
	}
}
