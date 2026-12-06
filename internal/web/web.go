// Package web serves the enrollment UI and the unauthenticated endpoints
// devices and relays use: ACME, the credential asset, the CA bundle and the
// OIDC client JWKS.
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"lds.li/oauth2ext/claims"
	"lds.li/oauth2ext/clientjwt"
	"lds.li/oauth2ext/middleware"
	"lds.li/oauth2ext/oauth2client"
	"lds.li/session"

	"lds.li/networkrelayprovisioner/internal/acme"
	"lds.li/networkrelayprovisioner/internal/ca"
	"lds.li/networkrelayprovisioner/internal/config"
	"lds.li/networkrelayprovisioner/internal/enrolltoken"
	"lds.li/networkrelayprovisioner/internal/keys"
	"lds.li/networkrelayprovisioner/internal/profile"
	"lds.li/networkrelayprovisioner/internal/trustbundle"
)

const (
	// CallbackPath is the OIDC redirect path.
	CallbackPath = "/oidc/callback"
	// JWKSPath serves the private_key_jwt public keys for the IdP.
	JWKSPath = "/oidc/jwks"

	// recentAuth is how recently the user must have authenticated at the IdP
	// to mint an enroll token. Logins request max_age to match.
	recentAuth = 10 * time.Minute

	sessionLifetime = time.Hour
)

//go:embed templates/*.html
var templateFS embed.FS

var templates = func() map[string]*template.Template {
	funcs := template.FuncMap{"join": strings.Join}
	out := map[string]*template.Template{}
	for _, name := range []string{"home", "ready", "message"} {
		out[name] = template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html"))
	}
	return out
}()

// Session keys.
var (
	oidcKey = session.NewKey[middleware.SessionData]("oidc")
	// pendingKey holds a minted token until the one-shot profile download.
	pendingKey = session.NewKey[pending]("enroll", session.KeyMaxAge(enrolltoken.TTL))
)

type pending struct {
	Token      string         `json:"token"`
	DeviceName string         `json:"device_name"`
	ProfileID  string         `json:"profile_id"`
	RelayIDs   []string       `json:"relay_ids"`
	Format     profile.Format `json:"format"`
	Expires    time.Time      `json:"expires"`
}

// Deps are the server's collaborators.
type Deps struct {
	Config     *config.Config
	CA         *ca.CA
	Tokens     *enrolltoken.Service
	ACME       *acme.Server
	OIDCClient *keys.JWT
	// SSO overrides the OIDC handler, for tests. Nil discovers Config.Issuer.
	SSO *middleware.IDSSOHandler[*claims.VerifiedID]
}

// Server is the HTTP application.
type Server struct {
	cfg      *config.Config
	ca       *ca.CA
	tokens   *enrolltoken.Service
	acme     *acme.Server
	oidcKeys *keys.JWT
	sso      *middleware.IDSSOHandler[*claims.VerifiedID]
	sessions *session.Middleware
	handler  http.Handler
}

// New builds the server, discovering the OIDC issuer unless d.SSO is set.
func New(ctx context.Context, d Deps) (*Server, error) {
	mgr, err := session.NewManager(session.NewMemoryStore(), session.ManagerOptions{
		MaxLifetime: sessionLifetime,
		IdleTimeout: 30 * time.Minute,
		Cookie:      session.CookieConfig{SameSite: http.SameSiteLaxMode},
	})
	if err != nil {
		return nil, fmt.Errorf("session manager: %w", err)
	}
	smw, err := session.NewMiddleware(mgr, session.MiddlewareOptions{})
	if err != nil {
		return nil, fmt.Errorf("session middleware: %w", err)
	}
	s := &Server{
		cfg:      d.Config,
		ca:       d.CA,
		tokens:   d.Tokens,
		acme:     d.ACME,
		oidcKeys: d.OIDCClient,
		sso:      d.SSO,
		sessions: smw,
	}
	if s.sso == nil {
		if s.sso, err = s.newSSO(ctx); err != nil {
			return nil, err
		}
	}
	s.sso.SessionStore = oidcStore{}
	s.sso.BaseURL = d.Config.BaseURL
	s.sso.AuthCodeOptions = append(s.sso.AuthCodeOptions,
		oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(recentAuth.Seconds()))))
	s.handler = s.routes()
	return s, nil
}

func (s *Server) newSSO(ctx context.Context) (*middleware.IDSSOHandler[*claims.VerifiedID], error) {
	h, err := middleware.NewIDSSOHandlerFromDiscovery(ctx, oidcStore{}, s.cfg.Issuer, s.cfg.ClientID, "", s.cfg.BaseURL+CallbackPath)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	base, ok := h.OAuth2Client.(*oauth2.Config)
	if !ok {
		return nil, fmt.Errorf("oidc: unexpected oauth2 client type %T", h.OAuth2Client)
	}
	h.OAuth2Client = &clientjwt.Config{Config: *base, Signer: s.oidcKeys.Signer, SigningAlgorithm: s.oidcKeys.Alg}
	h.ClientType = oauth2client.ConfidentialClient
	return h, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

func (s *Server) routes() http.Handler {
	ui := http.NewServeMux()
	ui.HandleFunc("GET /{$}", s.home)
	ui.HandleFunc("POST /enroll", s.enroll)
	ui.HandleFunc("GET /enroll/ready", s.ready)
	ui.HandleFunc("GET /enroll/profile", s.download)
	ui.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) { s.sso.ServeLogout(w, r, "/logged-out") })
	ui.HandleFunc("GET /reauth", func(w http.ResponseWriter, r *http.Request) { s.sso.ServeLogin(w, r, "/") })
	ui.HandleFunc("GET "+CallbackPath, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusSeeOther) })

	// The SSO handler sees every UI request (including the callback); only
	// signed-in users in the required group reach ui.
	authed := s.sessions.Wrap(s.sso.Wrap(s.requireGroup(ui)))
	csrf := http.NewCrossOriginProtection()

	mux := http.NewServeMux()
	mux.Handle(acme.PathPrefix, s.acme.Handler())
	mux.HandleFunc("GET /asset/{token}", s.asset)
	mux.HandleFunc("GET /ca.pem", s.caPEM)
	mux.HandleFunc("GET "+JWKSPath, s.jwks)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /logged-out", func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, http.StatusOK, "message", map[string]any{"Title": "Signed out", "Message": "You have been signed out.", "Link": "/", "LinkText": "Sign in again"})
	})
	mux.Handle("/", csrf.Handler(authed))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		// Asset URLs carry bearer tokens; never leak them via Referer.
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// ---- auth ----

// oidcStore keeps the OIDC middleware's state in the server-side session.
type oidcStore struct{}

func (oidcStore) GetOIDCSession(r *http.Request) (*middleware.SessionData, error) {
	d, _ := oidcKey.Get(session.FromContext(r.Context()))
	return &d, nil
}

func (oidcStore) SaveOIDCSession(w http.ResponseWriter, r *http.Request, d *middleware.SessionData) error {
	sess := session.FromContext(r.Context())
	prev, _ := oidcKey.Get(sess)
	if d == nil {
		oidcKey.Delete(sess)
		return sess.Save(r.Context(), w)
	}
	oidcKey.Set(sess, *d)
	if d.Token != nil && prev.Token == nil {
		// Signing in: rotate the session ID.
		return sess.Renew(r.Context(), w, session.WithFreshLifetime())
	}
	return sess.Save(r.Context(), w)
}

type user struct {
	Subject           string
	PreferredUsername string
	Display           string
	AuthTime          time.Time
}

func (s *Server) user(r *http.Request) (user, bool) {
	cl, ok := s.sso.IDClaimsFromContext(r.Context())
	if !ok {
		return user{}, false
	}
	sub, err := cl.Subject()
	if err != nil || sub == "" {
		return user{}, false
	}
	u := user{Subject: sub, Display: sub}
	if pun, err := cl.PreferredUsername(); err == nil && pun != "" && ca.ValidDisplayString(pun) {
		u.PreferredUsername, u.Display = pun, pun
	} else if email, err := cl.Email(); err == nil && email != "" {
		u.Display = email
	}
	if at, err := cl.AuthTime(); err == nil {
		u.AuthTime = at
	}
	return u, true
}

func (s *Server) requireGroup(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			next.ServeHTTP(w, r)
			return
		}
		cl, ok := s.sso.IDClaimsFromContext(r.Context())
		if !ok {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		if g := s.cfg.RequireGroup; g != "" {
			groups, _ := cl.ArrayOf[string]("groups")
			if !slices.Contains(groups, g) {
				sub, _ := cl.Subject()
				slog.WarnContext(r.Context(), "web: user not in required group", "sub", sub, "group", g)
				s.render(w, r, http.StatusForbidden, "message", map[string]any{"Title": "Not allowed", "Message": "Your account is not allowed to enroll devices."})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- UI ----

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data map[string]any) {
	if u, ok := s.user(r); ok {
		data["User"] = u.Display
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := templates[name].ExecuteTemplate(w, "layout", data); err != nil {
		slog.ErrorContext(r.Context(), "web: render", "template", name, "error", err)
	}
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	s.renderHome(w, r, http.StatusOK, "", "")
}

func (s *Server) renderHome(w http.ResponseWriter, r *http.Request, status int, deviceName, errMsg string) {
	s.render(w, r, status, "home", map[string]any{
		"Relays": s.cfg.Relays, "DeviceName": deviceName, "Error": errMsg,
		"Formats": profile.Formats, "DefaultFormat": s.cfg.ProfileFormat,
	})
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	u, ok := s.user(r)
	if !ok {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	if !ca.ValidUser(u.Subject) {
		slog.ErrorContext(r.Context(), "web: subject unusable in device identity", "sub", u.Subject)
		s.render(w, r, http.StatusForbidden, "message", map[string]any{"Title": "Account not supported", "Message": "Your account identifier can't be used in a device certificate. Ask an administrator."})
		return
	}
	if u.AuthTime.IsZero() || time.Since(u.AuthTime) > recentAuth {
		// Too long since the user actually authenticated: make them do it
		// again (logins send max_age, so the IdP re-prompts).
		s.render(w, r, http.StatusOK, "message", map[string]any{"Title": "Confirm it's you", "Message": "Creating a device profile needs a recent sign-in.", "Link": "/reauth", "LinkText": "Sign in again"})
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("device_name"))
	if !ca.ValidDisplayString(name) {
		s.renderHome(w, r, http.StatusBadRequest, name, "Enter a device name of up to 64 characters.")
		return
	}
	var relayIDs []string
	for _, rl := range s.cfg.Relays {
		if slices.Contains(r.PostForm["relay"], rl.ID) {
			relayIDs = append(relayIDs, rl.ID)
		}
	}
	if len(relayIDs) == 0 {
		s.renderHome(w, r, http.StatusBadRequest, name, "Select at least one relay.")
		return
	}
	format := profile.Format(s.cfg.ProfileFormat)
	if f := r.PostForm.Get("profile_format"); f != "" {
		format = profile.Format(f)
	}
	if !format.Valid() {
		s.renderHome(w, r, http.StatusBadRequest, name, "Choose a valid profile format.")
		return
	}

	pid := profile.ProfileID(u.Subject, name)
	tok, c, err := s.tokens.Mint(r.Context(), enrolltoken.Claims{
		User: u.Subject, DeviceName: name, PreferredUsername: u.PreferredUsername, ProfileID: pid,
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "web: mint enroll token", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sess := session.FromContext(r.Context())
	pendingKey.Set(sess, pending{Token: tok, DeviceName: name, ProfileID: pid, RelayIDs: relayIDs, Format: format, Expires: c.ExpiresAt})
	if err := sess.Save(r.Context(), w); err != nil {
		slog.ErrorContext(r.Context(), "web: save session", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	slog.InfoContext(r.Context(), "web: enroll token minted", "jti", c.ID, "user", u.Subject, "device_name", name, "relays", relayIDs, "format", format)
	http.Redirect(w, r, "/enroll/ready", http.StatusSeeOther)
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	p, ok := pendingKey.Get(session.FromContext(r.Context()))
	if !ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "ready", map[string]any{"DeviceName": p.DeviceName, "Expires": p.Expires.Local().Format("15:04 MST")})
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	sess := session.FromContext(r.Context())
	p, ok := pendingKey.Take(sess)
	if !ok {
		s.render(w, r, http.StatusGone, "message", map[string]any{"Title": "Link used or expired", "Message": "Create a new profile to try again.", "Link": "/", "LinkText": "Start over"})
		return
	}
	if err := sess.Save(r.Context(), w); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var relays []config.Relay
	for _, rl := range s.cfg.Relays {
		if slices.Contains(p.RelayIDs, rl.ID) {
			relays = append(relays, rl)
		}
	}
	b, err := profile.Build(profile.Request{
		Format:       p.Format,
		BaseURL:      s.cfg.BaseURL,
		DirectoryURL: s.acme.DirectoryURL(),
		Token:        p.Token,
		AssetURL:     s.cfg.BaseURL + "/asset/" + p.Token,
		ProfileID:    p.ProfileID,
		DeviceName:   p.DeviceName,
		Relays:       relays,
	})
	if err != nil {
		slog.ErrorContext(r.Context(), "web: build profile", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", profile.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="device-access.mobileconfig"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

// ---- unauthenticated ----

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	c, err := s.tokens.Verify(r.PathValue("token"))
	if err != nil {
		level := slog.LevelInfo
		if errors.Is(err, enrolltoken.ErrUsed) {
			level = slog.LevelWarn
		}
		slog.Log(r.Context(), level, "web: credential asset refused", "error", err)
		http.NotFound(w, r)
		return
	}
	b, err := profile.CredentialAsset(s.acme.DirectoryURL(), r.PathValue("token"), c.DeviceName)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	slog.InfoContext(r.Context(), "web: credential asset served", "jti", c.ID, "user", c.User, "user_agent", r.UserAgent())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) caPEM(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(trustbundle.EncodePEM(s.ca.Bundle()))
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	b, err := s.oidcKeys.Keys.JWKS()
	if err != nil {
		slog.ErrorContext(r.Context(), "web: marshal jwks", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(b)
}
