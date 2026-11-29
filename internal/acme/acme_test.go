package acme

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"lds.li/keyset/insecurecleartext"
	"lds.li/keyset/memstore"

	"lds.li/networkrelayprovisioner/internal/appleattest"
	"lds.li/networkrelayprovisioner/internal/appleattest/fakeapple"
	"lds.li/networkrelayprovisioner/internal/ca"
	"lds.li/networkrelayprovisioner/internal/enrolltoken"
	"lds.li/networkrelayprovisioner/internal/keys"
	"lds.li/networkrelayprovisioner/internal/trustbundle"
)

type env struct {
	t      *testing.T
	srv    *httptest.Server
	base   string
	ca     *ca.CA
	tokens *enrolltoken.Service
	fake   *fakeapple.CA
	denied map[string]bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, fake: fakeapple.New(t), denied: map[string]bool{}}
	mux := http.NewServeMux()
	e.srv = httptest.NewTLSServer(mux)
	t.Cleanup(e.srv.Close)
	e.base = e.srv.URL

	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	var err error
	e.ca, err = ca.New(t.Context(), caKey, &trustbundle.Memory{}, ca.Options{
		CommonName: "Test CA", CAValidity: 10 * 365 * 24 * time.Hour, LeafValidity: 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	ks, err := keys.Start(t.Context(), slog.Default(), memstore.New(insecurecleartext.Keeper))
	if err != nil {
		t.Fatal(err)
	}
	e.tokens, err = enrolltoken.New(e.base, ks.EnrollToken.Signer, ks.EnrollToken.Keys)
	if err != nil {
		t.Fatal(err)
	}
	s := New(e.base, e.ca, e.tokens, &appleattest.Verifier{Roots: e.fake.Roots()}, func(id string) bool { return e.denied[id] })
	mux.Handle(PathPrefix, s.Handler())
	return e
}

func (e *env) mint(user string) string {
	tok, _, err := e.tokens.Mint(e.t.Context(), enrolltoken.Claims{User: user, DeviceName: "Test Mac", ProfileID: "p1", PreferredUsername: "tester"})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// client is a minimal ACME client that behaves like Apple's.
type client struct {
	t      *testing.T
	e      *env
	hc     *http.Client
	key    *ecdsa.PrivateKey
	kid    string
	nonce  string
	devKey *ecdsa.PrivateKey
}

func (e *env) clientT(t *testing.T) *client {
	c := e.client()
	c.t = t
	return c
}

func (e *env) client() *client {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &client{t: e.t, e: e, hc: e.srv.Client(), key: k, devKey: dk}
}

func (c *client) dir() map[string]string {
	resp, err := c.hc.Get(c.e.base + "/acme/directory")
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var d map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&d)
	out := map[string]string{}
	for k, v := range d {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	c.nonce = resp.Header.Get("Replay-Nonce")
	return out
}

func (c *client) post(url string, payload any) (*http.Response, []byte) {
	c.t.Helper()
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	opts := &jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]any{"url": url, "nonce": c.nonce}}
	if c.kid != "" {
		opts.ExtraHeaders["kid"] = c.kid
	} else {
		opts.EmbedJWK = true
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.key}, opts)
	if err != nil {
		c.t.Fatal(err)
	}
	jws, err := signer.Sign(body)
	if err != nil {
		c.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(flattened(c.t, jws)))
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	c.nonce = resp.Header.Get("Replay-Nonce")
	return resp, b
}

// flattened serializes like ACME clients do, always including "payload"
// (empty for POST-as-GET); go-jose's FullSerialize omits it when empty.
func flattened(t *testing.T, jws *jose.JSONWebSignature) []byte {
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(compact, ".")
	b, _ := json.Marshal(map[string]string{"protected": p[0], "payload": p[1], "signature": p[2]})
	return b
}

func (c *client) mustPost(url string, payload any, want int) (*http.Response, map[string]any) {
	c.t.Helper()
	resp, b := c.post(url, payload)
	if resp.StatusCode != want {
		c.t.Fatalf("POST %s: status %d, want %d: %s", url, resp.StatusCode, want, b)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return resp, m
}

func (c *client) csr() string {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:   pkix.Name{CommonName: "ignored by CA"},
		DNSNames:  []string{"evil.example.com"},
		PublicKey: &c.devKey.PublicKey,
	}, c.devKey)
	if err != nil {
		c.t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

// enroll runs the full flow up to and including the challenge.
func (c *client) enrollTo(tok, serial string, attKey crypto.PublicKey) (order map[string]any, orderURL string) {
	d := c.dir()
	resp, acct := c.mustPost(d["newAccount"], map[string]any{"termsOfServiceAgreed": true}, http.StatusCreated)
	c.kid = resp.Header.Get("Location")
	if acct["status"] != "valid" || acct["orders"] != c.kid+"/orders" {
		c.t.Fatalf("account object missing required fields: %v", acct)
	}

	resp, order = c.mustPost(d["newOrder"], map[string]any{"identifiers": []map[string]string{{"type": "permanent-identifier", "value": tok}}}, http.StatusCreated)
	orderURL = resp.Header.Get("Location")

	authzURL := order["authorizations"].([]any)[0].(string)
	_, authz := c.mustPost(authzURL, nil, http.StatusOK)
	ch := authz["challenges"].([]any)[0].(map[string]any)
	if ch["type"] != "device-attest-01" {
		c.t.Fatalf("challenge type %v", ch["type"])
	}
	att := c.e.fake.Attest(c.t, attKey, ch["token"].(string), serial, "UDID-1")
	_, chResp := c.mustPost(ch["url"].(string), map[string]string{"attObj": base64.RawURLEncoding.EncodeToString(att)}, http.StatusOK)
	_ = chResp
	_, order = c.mustPost(orderURL, nil, http.StatusOK)
	return order, orderURL
}

func TestFullFlow(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	user := "01965028-e3d9-7023-ba57-7320ef6e4891"
	order, orderURL := c.enrollTo(e.mint(user), "c02serial", &c.devKey.PublicKey)
	if order["status"] != "ready" {
		t.Fatalf("order status %v, want ready", order["status"])
	}
	_, order = c.mustPost(order["finalize"].(string), map[string]string{"csr": c.csr()}, http.StatusOK)
	if order["status"] != "valid" {
		t.Fatalf("finalized status %v", order["status"])
	}
	_, order = c.mustPost(orderURL, nil, http.StatusOK)
	resp, body := c.post(order["certificate"].(string), nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pem-certificate-chain" {
		t.Fatalf("cert: %d %s", resp.StatusCode, body)
	}
	block, rest := pem.Decode(body)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := pem.Decode(rest); b2 == nil || !bytes.Equal(b2.Bytes, e.ca.Certificate().Raw) {
		t.Error("chain does not include CA")
	}
	if got := leaf.URIs[0].String(); got != "urn:lds.li:device:v1:"+user+":C02SERIAL" {
		t.Errorf("identity %s", got)
	}
	if leaf.Subject.CommonName != "Test Mac" || len(leaf.DNSNames) != 0 {
		t.Errorf("CSR contents leaked into cert: CN=%q DNS=%v", leaf.Subject.CommonName, leaf.DNSNames)
	}
	if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&c.devKey.PublicKey) {
		t.Error("leaf key is not the device key")
	}
}

func TestTokenSingleUse(t *testing.T) {
	e := newEnv(t)
	tok := e.mint("u1")
	c1 := e.client()
	if o, _ := c1.enrollTo(tok, "S1", &c1.devKey.PublicKey); o["status"] != "ready" {
		t.Fatalf("first use: %v", o["status"])
	}
	c2 := e.client()
	d := c2.dir()
	resp, _ := c2.mustPost(d["newAccount"], map[string]any{}, http.StatusCreated)
	c2.kid = resp.Header.Get("Location")
	c2.mustPost(d["newOrder"], map[string]any{"identifiers": []map[string]string{{"type": "permanent-identifier", "value": tok}}}, http.StatusForbidden)
}

func TestRejections(t *testing.T) {
	e := newEnv(t)

	t.Run("bad token", func(t *testing.T) {
		c := e.clientT(t)
		d := c.dir()
		resp, _ := c.mustPost(d["newAccount"], map[string]any{}, http.StatusCreated)
		c.kid = resp.Header.Get("Location")
		c.mustPost(d["newOrder"], map[string]any{"identifiers": []map[string]string{{"type": "permanent-identifier", "value": "garbage"}}}, http.StatusForbidden)
	})

	t.Run("denylisted device", func(t *testing.T) {
		e.denied["BADDEV"] = true
		c := e.clientT(t)
		o, _ := c.enrollTo(e.mint("u1"), "baddev", &c.devKey.PublicKey)
		if o["status"] != "invalid" {
			t.Fatalf("status %v, want invalid", o["status"])
		}
	})

	t.Run("csr key mismatch", func(t *testing.T) {
		c := e.clientT(t)
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		o, _ := c.enrollTo(e.mint("u1"), "S2", &other.PublicKey)
		c.mustPost(o["finalize"].(string), map[string]string{"csr": c.csr()}, http.StatusBadRequest)
	})

	t.Run("finalize before ready", func(t *testing.T) {
		c := e.clientT(t)
		d := c.dir()
		resp, _ := c.mustPost(d["newAccount"], map[string]any{}, http.StatusCreated)
		c.kid = resp.Header.Get("Location")
		_, o := c.mustPost(d["newOrder"], map[string]any{"identifiers": []map[string]string{{"type": "permanent-identifier", "value": e.mint("u1")}}}, http.StatusCreated)
		c.mustPost(o["finalize"].(string), map[string]string{"csr": c.csr()}, http.StatusForbidden)
	})

	t.Run("other account's order", func(t *testing.T) {
		c := e.clientT(t)
		_, orderURL := c.enrollTo(e.mint("u1"), "S3", &c.devKey.PublicKey)
		c2 := e.clientT(t)
		d := c2.dir()
		resp, _ := c2.mustPost(d["newAccount"], map[string]any{}, http.StatusCreated)
		c2.kid = resp.Header.Get("Location")
		c2.mustPost(orderURL, nil, http.StatusForbidden)
	})

	t.Run("nonce reuse", func(t *testing.T) {
		c := e.clientT(t)
		d := c.dir()
		n := c.nonce
		c.mustPost(d["newAccount"], map[string]any{}, http.StatusCreated)
		c.nonce = n
		resp, b := c.post(d["newAccount"], map[string]any{})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(b), "badNonce") {
			t.Fatalf("reused nonce: %d %s", resp.StatusCode, b)
		}
	})

	t.Run("url mismatch", func(t *testing.T) {
		c := e.clientT(t)
		d := c.dir()
		// Signed for new-order but sent to new-account.
		body, _ := json.Marshal(map[string]any{})
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.key}, &jose.SignerOptions{
			EmbedJWK: true, ExtraHeaders: map[jose.HeaderKey]any{"url": d["newOrder"], "nonce": c.nonce}})
		jws, _ := signer.Sign(body)
		req, _ := http.NewRequest(http.MethodPost, d["newAccount"], bytes.NewReader(flattened(t, jws)))
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
}
