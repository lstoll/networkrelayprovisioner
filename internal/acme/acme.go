// Package acme is a minimal RFC 8555 ACME server for Apple's managed device
// attestation client (device-attest-01, permanent-identifier orders).
//
// The order identifier value is an enroll token (the profile's
// ClientIdentifier). The token is verified at order creation and burned when
// device attestation succeeds. The issued certificate's identity comes from
// the token (user, device name) and the attestation (serial), never from the
// CSR, which only supplies the attested public key.
//
// All state is in memory and bounded; orders complete in seconds.
package acme

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"lds.li/networkrelayprovisioner/internal/appleattest"
	"lds.li/networkrelayprovisioner/internal/ca"
	"lds.li/networkrelayprovisioner/internal/enrolltoken"
)

const (
	// PathPrefix is where the ACME API is mounted.
	PathPrefix = "/acme/"

	nonceTTL   = time.Hour
	accountTTL = 24 * time.Hour
	orderTTL   = time.Hour
	maxNonces  = 50000
	maxAccts   = 10000
	maxOrders  = 10000
	maxBody    = 64 << 10

	identifierType = "permanent-identifier"
	challengeType  = "device-attest-01"
)

var allowedAlgs = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.PS256, jose.EdDSA}

// Issuer issues device certificates.
type Issuer interface {
	Issue(ctx context.Context, d ca.Device) ([][]byte, error)
}

// Tokens verifies and redeems enroll tokens.
type Tokens interface {
	Verify(tok string) (enrolltoken.Claims, error)
	Redeem(tok string) (enrolltoken.Claims, error)
}

// Attester verifies attestation objects.
type Attester interface {
	Verify(attObj []byte, challengeToken string) (*appleattest.Attestation, error)
}

// Server is the ACME server.
type Server struct {
	baseURL  string
	issuer   Issuer
	tokens   Tokens
	attester Attester
	denied   func(deviceID string) bool
	now      func() time.Time

	mu       sync.Mutex
	nonces   map[string]time.Time
	accounts map[string]*account
	orders   map[string]*order
	authzs   map[string]*order // authz/challenge ID -> order
}

type account struct {
	id      string
	key     *jose.JSONWebKey
	expires time.Time
}

type order struct {
	id, acctID, authzID string
	token               string // enroll token
	claims              enrolltoken.Claims
	challToken          string
	status              string // pending, ready, valid, invalid
	challStatus         string // pending, valid, invalid
	challErr            *problem
	attestation         *appleattest.Attestation
	chain               [][]byte
	expires             time.Time
}

// New creates a Server. baseURL is the public origin (no trailing slash).
func New(baseURL string, issuer Issuer, tokens Tokens, attester Attester, denied func(string) bool) *Server {
	if denied == nil {
		denied = func(string) bool { return false }
	}
	return &Server{
		baseURL:  strings.TrimSuffix(baseURL, "/"),
		issuer:   issuer,
		tokens:   tokens,
		attester: attester,
		denied:   denied,
		now:      time.Now,
		nonces:   map[string]time.Time{},
		accounts: map[string]*account{},
		orders:   map[string]*order{},
		authzs:   map[string]*order{},
	}
}

// DirectoryURL is the ACME directory URL for profiles.
func (s *Server) DirectoryURL() string { return s.url("directory") }

func (s *Server) url(p string) string { return s.baseURL + PathPrefix + p }

// Handler serves the ACME API under PathPrefix.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /acme/directory", s.directory)
	mux.HandleFunc("HEAD /acme/new-nonce", s.newNonce)
	mux.HandleFunc("GET /acme/new-nonce", s.newNonce)
	mux.HandleFunc("POST /acme/new-account", s.newAccount)
	mux.HandleFunc("POST /acme/account/{id}", s.accountH)
	mux.HandleFunc("POST /acme/account/{id}/orders", s.ordersH)
	mux.HandleFunc("POST /acme/new-order", s.newOrder)
	mux.HandleFunc("POST /acme/order/{id}", s.orderH)
	mux.HandleFunc("POST /acme/authz/{id}", s.authzH)
	mux.HandleFunc("POST /acme/chall/{id}", s.challH)
	mux.HandleFunc("POST /acme/finalize/{id}", s.finalizeH)
	mux.HandleFunc("POST /acme/cert/{id}", s.certH)
	mux.HandleFunc("/acme/", func(w http.ResponseWriter, r *http.Request) {
		s.problem(w, r, &problem{status: http.StatusNotFound, typ: "malformed", detail: "not found"})
	})
	return logRequests(mux)
}

// logRequests logs every ACME request with its response status, so a
// client that silently stops mid-flow is visible.
func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		h.ServeHTTP(sw, r)
		slog.InfoContext(r.Context(), "acme: request", "method", r.Method, "path", r.URL.Path,
			"status", sw.status, "duration", time.Since(start), "user_agent", r.UserAgent())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// ---- responses ----

type problem struct {
	status int
	typ    string
	detail string
}

func (p *problem) Error() string { return p.typ + ": " + p.detail }

func malformed(f string, a ...any) *problem {
	return &problem{http.StatusBadRequest, "malformed", fmt.Sprintf(f, a...)}
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, p *problem) {
	s.headers(w)
	if p.status >= 500 {
		slog.ErrorContext(r.Context(), "acme: server error", "path", r.URL.Path, "error", p.detail)
	} else {
		slog.InfoContext(r.Context(), "acme: request rejected", "path", r.URL.Path, "type", p.typ, "detail", p.detail)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "urn:ietf:params:acme:error:" + p.typ,
		"detail": p.detail,
		"status": p.status,
	})
}

func (s *Server) json(w http.ResponseWriter, status int, v any) {
	s.headers(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) headers(w http.ResponseWriter) {
	if n, err := s.issueNonce(); err == nil {
		w.Header().Set("Replay-Nonce", n)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"index\"", s.url("directory")))
}

func randID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) issueNonce() (string, error) {
	n := randID(16)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.nonces) >= maxNonces {
		s.gcLocked(now)
		if len(s.nonces) >= maxNonces {
			return "", errors.New("nonce table full")
		}
	}
	s.nonces[n] = now.Add(nonceTTL)
	return n, nil
}

// gcLocked drops expired state.
func (s *Server) gcLocked(now time.Time) {
	for n, exp := range s.nonces {
		if now.After(exp) {
			delete(s.nonces, n)
		}
	}
	for id, a := range s.accounts {
		if now.After(a.expires) {
			delete(s.accounts, id)
		}
	}
	for id, o := range s.orders {
		if now.After(o.expires) {
			delete(s.orders, id)
			delete(s.authzs, o.authzID)
		}
	}
}

// ---- JWS ----

type request struct {
	payload []byte
	acct    *account         // set for kid requests
	jwk     *jose.JSONWebKey // set for jwk requests
}

// parse verifies a JWS POST per RFC 8555 §6.2–6.5. needJWK selects jwk
// (new-account) vs kid authentication.
func (s *Server) parse(r *http.Request, needJWK bool) (*request, *problem) {
	if ct := r.Header.Get("Content-Type"); ct != "application/jose+json" {
		return nil, &problem{http.StatusUnsupportedMediaType, "malformed", "Content-Type must be application/jose+json"}
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return nil, malformed("reading body: %v", err)
	}
	jws, err := parseFlattened(body)
	if err != nil {
		return nil, malformed("bad JWS: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, malformed("exactly one signature required")
	}
	h := jws.Signatures[0].Protected
	gotURL, _ := h.ExtraHeaders[jose.HeaderKey("url")].(string)
	if gotURL != s.baseURL+r.URL.Path {
		return nil, &problem{http.StatusUnauthorized, "unauthorized", "JWS url does not match request URL"}
	}
	if !s.consumeNonce(h.Nonce) {
		return nil, &problem{http.StatusBadRequest, "badNonce", "invalid or reused nonce"}
	}

	req := &request{}
	var key any
	switch {
	case h.JSONWebKey != nil && h.KeyID != "":
		return nil, malformed("jwk and kid are mutually exclusive")
	case needJWK:
		if h.JSONWebKey == nil || !h.JSONWebKey.Valid() || !h.JSONWebKey.IsPublic() {
			return nil, malformed("a valid public jwk is required")
		}
		req.jwk = h.JSONWebKey
		key = h.JSONWebKey.Key
	default:
		if h.KeyID == "" {
			return nil, malformed("kid is required")
		}
		id, ok := strings.CutPrefix(h.KeyID, s.url("account/"))
		if !ok {
			return nil, &problem{http.StatusBadRequest, "accountDoesNotExist", "unknown account"}
		}
		s.mu.Lock()
		a := s.accounts[id]
		s.mu.Unlock()
		if a == nil || s.now().After(a.expires) {
			return nil, &problem{http.StatusBadRequest, "accountDoesNotExist", "unknown account"}
		}
		req.acct = a
		key = a.key.Key
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, &problem{http.StatusUnauthorized, "unauthorized", "JWS signature verification failed"}
	}
	req.payload = payload
	return req, nil
}

// parseFlattened parses an ACME flattened JWS (RFC 8555 §6.2). go-jose
// rejects an empty payload, which ACME uses for POST-as-GET, so the
// signature is parsed in detached form with the payload supplied.
func parseFlattened(body []byte) (*jose.JSONWebSignature, error) {
	var f struct {
		Protected string          `json:"protected"`
		Payload   *string         `json:"payload"`
		Signature string          `json:"signature"`
		Header    json.RawMessage `json:"header"`
		Sigs      json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, err
	}
	if f.Header != nil || f.Sigs != nil {
		return nil, errors.New("only flattened JWS with a protected header is accepted")
	}
	if f.Protected == "" || f.Signature == "" || f.Payload == nil {
		return nil, errors.New("protected, payload and signature are required")
	}
	payload, err := base64.RawURLEncoding.DecodeString(*f.Payload)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	return jose.ParseDetached(f.Protected+".."+f.Signature, payload, allowedAlgs)
}

func (s *Server) consumeNonce(n string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.nonces[n]
	delete(s.nonces, n)
	return ok && !s.now().After(exp)
}

func decode(payload []byte, v any) *problem {
	if err := json.Unmarshal(payload, v); err != nil {
		return malformed("bad payload: %v", err)
	}
	return nil
}

// ---- handlers ----

func (s *Server) directory(w http.ResponseWriter, _ *http.Request) {
	s.json(w, http.StatusOK, map[string]any{
		"newNonce":   s.url("new-nonce"),
		"newAccount": s.url("new-account"),
		"newOrder":   s.url("new-order"),
		"meta":       map[string]any{"externalAccountRequired": false},
	})
}

func (s *Server) newNonce(w http.ResponseWriter, r *http.Request) {
	s.headers(w)
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, true)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	var body struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	if len(req.payload) > 0 {
		if p := decode(req.payload, &body); p != nil {
			s.problem(w, r, p)
			return
		}
	}
	thumb, err := req.jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		s.problem(w, r, malformed("jwk thumbprint: %v", err))
		return
	}
	id := hex.EncodeToString(thumb)
	now := s.now()

	s.mu.Lock()
	a, existed := s.accounts[id]
	if !existed && body.OnlyReturnExisting {
		s.mu.Unlock()
		s.problem(w, r, &problem{http.StatusBadRequest, "accountDoesNotExist", "no such account"})
		return
	}
	if !existed {
		if len(s.accounts) >= maxAccts {
			s.gcLocked(now)
		}
		if len(s.accounts) >= maxAccts {
			s.mu.Unlock()
			s.problem(w, r, &problem{http.StatusServiceUnavailable, "rateLimited", "too many accounts"})
			return
		}
		a = &account{id: id, key: req.jwk}
		s.accounts[id] = a
	}
	a.expires = now.Add(accountTTL)
	s.mu.Unlock()

	w.Header().Set("Location", s.url("account/"+id))
	status := http.StatusCreated
	if existed {
		status = http.StatusOK
	}
	s.json(w, status, s.accountJSON(id))
}

// accountJSON is the RFC 8555 §7.1.2 account object. "orders" is required by
// the RFC (and by strict clients); contact is always empty.
func (s *Server) accountJSON(id string) map[string]any {
	return map[string]any{
		"status":  "valid",
		"contact": []string{},
		"orders":  s.url("account/" + id + "/orders"),
	}
}

func (s *Server) ordersH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	if req.acct.id != r.PathValue("id") {
		s.problem(w, r, &problem{http.StatusForbidden, "unauthorized", "not your account"})
		return
	}
	urls := []string{}
	s.mu.Lock()
	for _, o := range s.orders {
		if o.acctID == req.acct.id && (o.status == "pending" || o.status == "ready") {
			urls = append(urls, s.url("order/"+o.id))
		}
	}
	s.mu.Unlock()
	s.json(w, http.StatusOK, map[string]any{"orders": urls})
}

func (s *Server) accountH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	if req.acct.id != r.PathValue("id") {
		s.problem(w, r, &problem{http.StatusForbidden, "unauthorized", "not your account"})
		return
	}
	s.json(w, http.StatusOK, s.accountJSON(req.acct.id))
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	var body struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if p := decode(req.payload, &body); p != nil {
		s.problem(w, r, p)
		return
	}
	if len(body.Identifiers) != 1 || body.Identifiers[0].Type != identifierType {
		s.problem(w, r, &problem{http.StatusBadRequest, "rejectedIdentifier", "exactly one permanent-identifier is required"})
		return
	}
	tok := body.Identifiers[0].Value
	claims, err := s.tokens.Verify(tok)
	if err != nil {
		s.problem(w, r, &problem{http.StatusForbidden, "rejectedIdentifier", "enroll token rejected"})
		slog.InfoContext(r.Context(), "acme: enroll token rejected at new-order", "error", err)
		return
	}

	now := s.now()
	o := &order{
		id:          randID(18),
		authzID:     randID(18),
		acctID:      req.acct.id,
		token:       tok,
		claims:      claims,
		challToken:  randID(32),
		status:      "pending",
		challStatus: "pending",
		expires:     now.Add(orderTTL),
	}
	if claims.ExpiresAt.Before(o.expires) {
		o.expires = claims.ExpiresAt
	}
	s.mu.Lock()
	if len(s.orders) >= maxOrders {
		s.gcLocked(now)
	}
	if len(s.orders) >= maxOrders {
		s.mu.Unlock()
		s.problem(w, r, &problem{http.StatusServiceUnavailable, "rateLimited", "too many orders"})
		return
	}
	s.orders[o.id] = o
	s.authzs[o.authzID] = o
	resp := s.orderJSONLocked(o)
	s.mu.Unlock()

	slog.InfoContext(r.Context(), "acme: order created", "order", o.id, "jti", claims.ID, "user", claims.User, "device_name", claims.DeviceName)
	w.Header().Set("Location", s.url("order/"+o.id))
	s.json(w, http.StatusCreated, resp)
}

func (s *Server) orderJSONLocked(o *order) map[string]any {
	m := map[string]any{
		"status":         o.status,
		"expires":        o.expires.UTC().Format(time.RFC3339),
		"identifiers":    []map[string]string{{"type": identifierType, "value": o.token}},
		"authorizations": []string{s.url("authz/" + o.authzID)},
		"finalize":       s.url("finalize/" + o.id),
	}
	if o.chain != nil {
		m["certificate"] = s.url("cert/" + o.id)
	}
	return m
}

func (s *Server) challengeJSONLocked(o *order) map[string]any {
	m := map[string]any{
		"type":   challengeType,
		"url":    s.url("chall/" + o.authzID),
		"token":  o.challToken,
		"status": o.challStatus,
	}
	if o.challErr != nil {
		m["error"] = map[string]any{"type": "urn:ietf:params:acme:error:" + o.challErr.typ, "detail": o.challErr.detail}
	}
	return m
}

// lookup finds an order by ID (or authz ID) owned by the requesting account.
func (s *Server) lookup(req *request, id string, byAuthz bool) (*order, *problem) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.orders[id]
	if byAuthz {
		o = s.authzs[id]
	}
	if o == nil || s.now().After(o.expires) {
		return nil, &problem{http.StatusNotFound, "malformed", "not found"}
	}
	if o.acctID != req.acct.id {
		return nil, &problem{http.StatusForbidden, "unauthorized", "not your order"}
	}
	return o, nil
}

func (s *Server) orderH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	o, p := s.lookup(req, r.PathValue("id"), false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	s.mu.Lock()
	resp := s.orderJSONLocked(o)
	s.mu.Unlock()
	s.json(w, http.StatusOK, resp)
}

func (s *Server) authzH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	o, p := s.lookup(req, r.PathValue("id"), true)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	s.mu.Lock()
	resp := map[string]any{
		"status":     o.challStatus,
		"expires":    o.expires.UTC().Format(time.RFC3339),
		"identifier": map[string]string{"type": identifierType, "value": o.token},
		"challenges": []map[string]any{s.challengeJSONLocked(o)},
	}
	s.mu.Unlock()
	s.json(w, http.StatusOK, resp)
}

func (s *Server) challH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	o, p := s.lookup(req, r.PathValue("id"), true)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	var body struct {
		AttObj string `json:"attObj"`
	}
	if len(req.payload) > 0 {
		if p := decode(req.payload, &body); p != nil {
			s.problem(w, r, p)
			return
		}
	}

	s.mu.Lock()
	pending := o.challStatus == "pending"
	s.mu.Unlock()
	if pending && body.AttObj != "" {
		s.validate(r.Context(), o, body.AttObj)
	}

	w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"up\"", s.url("authz/"+o.authzID)))
	s.mu.Lock()
	resp := s.challengeJSONLocked(o)
	s.mu.Unlock()
	s.json(w, http.StatusOK, resp)
}

// validate checks the attestation, burns the enroll token and applies the
// denylist. Any failure invalidates the order.
func (s *Server) validate(ctx context.Context, o *order, attObjB64 string) {
	fail := func(typ, detail string, attrs ...any) {
		slog.WarnContext(ctx, "acme: device attestation failed", append([]any{"order", o.id, "jti", o.claims.ID, "user", o.claims.User, "reason", detail}, attrs...)...)
		s.mu.Lock()
		o.challStatus, o.status = "invalid", "invalid"
		o.challErr = &problem{http.StatusForbidden, typ, detail}
		s.mu.Unlock()
	}
	// The probe saw base64url; tolerate standard base64 too.
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(attObjB64, "="))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(attObjB64, "="))
	}
	if err != nil {
		fail("badAttestationStatement", "attObj is not base64url")
		return
	}
	att, err := s.attester.Verify(raw, o.challToken)
	if err != nil {
		fail("badAttestationStatement", "attestation rejected", "error", err)
		return
	}
	if !ca.ValidDeviceID(att.SerialNumber) {
		fail("badAttestationStatement", "unusable attested serial number", "serial", att.SerialNumber)
		return
	}
	claims, err := s.tokens.Redeem(o.token)
	if err != nil {
		fail("rejectedIdentifier", "enroll token rejected", "serial", att.SerialNumber, "error", err)
		return
	}
	if s.denied(att.SerialNumber) {
		fail("unauthorized", "device is denylisted", "serial", att.SerialNumber)
		return
	}
	slog.InfoContext(ctx, "acme: device attested, enroll token redeemed",
		"order", o.id, "jti", claims.ID, "user", claims.User, "device_name", claims.DeviceName,
		"serial", att.SerialNumber, "udid", att.UDID, "product", att.ProductType, "os", att.OSVersion)
	s.mu.Lock()
	o.attestation = att
	o.challStatus, o.status = "valid", "ready"
	s.mu.Unlock()
}

func (s *Server) finalizeH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	o, p := s.lookup(req, r.PathValue("id"), false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	s.mu.Lock()
	ready := o.status == "ready"
	att := o.attestation
	s.mu.Unlock()
	if !ready {
		s.problem(w, r, &problem{http.StatusForbidden, "orderNotReady", "order is not ready"})
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if p := decode(req.payload, &body); p != nil {
		s.problem(w, r, p)
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(body.CSR)
	if err != nil {
		s.problem(w, r, &problem{http.StatusBadRequest, "badCSR", "CSR is not base64url"})
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		s.problem(w, r, &problem{http.StatusBadRequest, "badCSR", "invalid CSR"})
		return
	}
	if !publicKeysEqual(csr.PublicKey, att.PublicKey) {
		s.problem(w, r, &problem{http.StatusBadRequest, "badCSR", "CSR key does not match attested key"})
		return
	}

	// Mark processing so a concurrent finalize can't double-issue.
	s.mu.Lock()
	if o.status != "ready" {
		s.mu.Unlock()
		s.problem(w, r, &problem{http.StatusForbidden, "orderNotReady", "order is not ready"})
		return
	}
	o.status = "processing"
	s.mu.Unlock()

	chain, err := s.issuer.Issue(r.Context(), ca.Device{
		PublicKey:         csr.PublicKey,
		User:              o.claims.User,
		DeviceID:          att.SerialNumber,
		Name:              o.claims.DeviceName,
		PreferredUsername: o.claims.PreferredUsername,
	})
	s.mu.Lock()
	if err != nil {
		o.status = "invalid"
		s.mu.Unlock()
		s.problem(w, r, &problem{http.StatusInternalServerError, "serverInternal", "issuing certificate: " + err.Error()})
		return
	}
	o.chain, o.status = chain, "valid"
	resp := s.orderJSONLocked(o)
	s.mu.Unlock()

	w.Header().Set("Location", s.url("order/"+o.id))
	s.json(w, http.StatusOK, resp)
}

func (s *Server) certH(w http.ResponseWriter, r *http.Request) {
	req, p := s.parse(r, false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	o, p := s.lookup(req, r.PathValue("id"), false)
	if p != nil {
		s.problem(w, r, p)
		return
	}
	s.mu.Lock()
	chain := o.chain
	s.mu.Unlock()
	if chain == nil {
		s.problem(w, r, &problem{http.StatusNotFound, "malformed", "no certificate"})
		return
	}
	s.headers(w)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	for _, der := range chain {
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	ea, ok := a.(equaler)
	return ok && ea.Equal(b)
}
