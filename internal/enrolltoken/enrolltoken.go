// Package enrolltoken mints and redeems the single-use bearer tokens that tie
// an installed profile's ACME order back to the signed-in user.
//
// A token is <key id>.<base64url(nonce || AES-256-GCM(JSON claims))>, with
// the key id authenticated as additional data. Only this process mints and
// opens tokens, so no JOSE is needed; encryption keeps the identity claims
// out of logs that capture the token-bearing asset URL. It appears in the credential-asset URL and as the ACME
// ClientIdentifier, both fetched unauthenticated by the device, so it is a
// bearer secret: short-lived, and burned when device attestation succeeds.
package enrolltoken

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// TTL is how long a minted token is valid. The device only uses it when the
// profile is installed, after a manual step in Settings.
const TTL = 20 * time.Minute

// aadContext is bound into every token's additional data, with the key id.
const aadContext = "lds.li/networkrelayprovisioner/enroll-token/v1"

var (
	// ErrInvalid is returned for tokens that fail verification.
	ErrInvalid = errors.New("invalid enroll token")
	// ErrUsed is returned when redeeming an already-burned token.
	ErrUsed = errors.New("enroll token already used")
)

// Claims are the enroll token's application claims.
type Claims struct {
	// User is the OIDC subject.
	User string `json:"sub"`
	// DeviceName is the user-chosen device name, the cert's CN.
	DeviceName string `json:"dev"`
	// PreferredUsername is optional, the cert's subject UID.
	PreferredUsername string `json:"pun,omitempty"`
	// ProfileID is the stable profile PayloadIdentifier suffix.
	ProfileID string `json:"pid"`
	// ID is the unique token ID.
	ID string `json:"jti"`
	// ExpiresAt is when the token stops being valid.
	ExpiresAt time.Time `json:"-"`
}

type wireClaims struct {
	Claims
	IssuedAt int64 `json:"iat"`
	Expiry   int64 `json:"exp"`
}

// Keys supplies AES-256 keys by id (see keys.SecretKeys).
type Keys interface {
	// Primary returns the key id and secret to mint with.
	Primary() (id string, key []byte)
	// Key returns the secret for a usable key id.
	Key(id string) ([]byte, bool)
}

// Service mints and redeems tokens. Redemption state is in memory, so one
// replica must serve all ACME traffic.
type Service struct {
	keys Keys
	now  func() time.Time

	mu   sync.Mutex
	used map[string]time.Time // jti -> expiry
}

// New creates a Service.
func New(keys Keys) (*Service, error) {
	if keys == nil {
		return nil, errors.New("enroll token: keys are required")
	}
	return &Service{keys: keys, now: time.Now, used: map[string]time.Time{}}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("enroll token: key is %d bytes, want 32", len(key))
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func aad(kid string) []byte { return []byte(aadContext + "." + kid) }

// Mint creates a token. ID and ExpiresAt in c are ignored and set.
func (s *Service) Mint(_ context.Context, c Claims) (string, Claims, error) {
	if c.User == "" || c.DeviceName == "" || c.ProfileID == "" {
		return "", Claims{}, errors.New("enroll token: user, device name and profile ID are required")
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", Claims{}, err
	}
	now := s.now()
	c.ID = base64.RawURLEncoding.EncodeToString(b)
	c.ExpiresAt = now.Add(TTL).Truncate(time.Second)
	body, err := json.Marshal(wireClaims{Claims: c, IssuedAt: now.Unix(), Expiry: c.ExpiresAt.Unix()})
	if err != nil {
		return "", Claims{}, fmt.Errorf("encoding enroll token: %w", err)
	}
	kid, key := s.keys.Primary()
	gcm, err := newGCM(key)
	if err != nil {
		return "", Claims{}, err
	}
	// Random 96-bit nonces: keys rotate daily and volume is tiny, far below
	// the collision bound.
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", Claims{}, err
	}
	sealed := gcm.Seal(nonce, nonce, body, aad(kid))
	return kid + "." + base64.RawURLEncoding.EncodeToString(sealed), c, nil
}

// Verify checks a token without burning it (the credential-asset fetch).
func (s *Service) Verify(tok string) (Claims, error) {
	kid, payload, ok := strings.Cut(tok, ".")
	if !ok || strings.Contains(payload, ".") {
		return Claims{}, fmt.Errorf("%w: malformed", ErrInvalid)
	}
	key, ok := s.keys.Key(kid)
	if !ok {
		return Claims{}, fmt.Errorf("%w: unknown key", ErrInvalid)
	}
	gcm, err := newGCM(key)
	if err != nil {
		return Claims{}, err
	}
	sealed, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return Claims{}, fmt.Errorf("%w: malformed", ErrInvalid)
	}
	ns := gcm.NonceSize()
	body, err := gcm.Open(nil, sealed[:ns], sealed[ns:], aad(kid))
	if err != nil {
		return Claims{}, fmt.Errorf("%w: decryption failed", ErrInvalid)
	}
	var w wireClaims
	if err := json.Unmarshal(body, &w); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !s.now().Before(time.Unix(w.Expiry, 0)) {
		return Claims{}, fmt.Errorf("%w: expired", ErrInvalid)
	}
	if w.ID == "" || w.User == "" || w.DeviceName == "" || w.ProfileID == "" {
		return Claims{}, fmt.Errorf("%w: missing claims", ErrInvalid)
	}
	c := w.Claims
	c.ExpiresAt = time.Unix(w.Expiry, 0)
	if s.isUsed(c.ID) {
		return Claims{}, ErrUsed
	}
	return c, nil
}

// Redeem verifies and burns a token (successful device attestation).
func (s *Service) Redeem(tok string) (Claims, error) {
	c, err := s.Verify(tok)
	if err != nil {
		return Claims{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.used[c.ID]; ok {
		return Claims{}, ErrUsed
	}
	now := s.now()
	for id, exp := range s.used {
		if now.After(exp.Add(time.Minute)) {
			delete(s.used, id)
		}
	}
	s.used[c.ID] = c.ExpiresAt
	return c, nil
}

func (s *Service) isUsed(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.used[id]
	return ok
}
