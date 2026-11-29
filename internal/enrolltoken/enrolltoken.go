// Package enrolltoken mints and redeems the single-use bearer tokens that tie
// an installed profile's ACME order back to the signed-in user.
//
// A token is a JWT. It appears in the credential-asset URL and as the ACME
// ClientIdentifier, both fetched unauthenticated by the device, so it is a
// bearer secret: short-lived, and burned when device attestation succeeds.
package enrolltoken

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"lds.li/oauth2ext/jwt"
)

// TokenType is the JWT typ header for enroll tokens.
const TokenType = "enroll+jwt"

// TTL is how long a minted token is valid. The device only uses it when the
// profile is installed, after a manual step in Settings.
const TTL = 20 * time.Minute

var (
	// ErrInvalid is returned for tokens that fail verification.
	ErrInvalid = errors.New("invalid enroll token")
	// ErrUsed is returned when redeeming an already-burned token.
	ErrUsed = errors.New("enroll token already used")
)

// Claims are the enroll token's application claims.
type Claims struct {
	// User is the OIDC subject (JWT sub).
	User string `json:"sub"`
	// DeviceName is the user-chosen device name, the cert's CN.
	DeviceName string `json:"dev"`
	// PreferredUsername is optional, the cert's subject UID.
	PreferredUsername string `json:"pun,omitempty"`
	// ProfileID is the stable profile PayloadIdentifier suffix.
	ProfileID string `json:"pid"`
	// ID is the unique token ID (JWT jti).
	ID string `json:"jti"`
	// ExpiresAt is when the token stops being valid.
	ExpiresAt time.Time `json:"-"`
}

type wireClaims struct {
	Claims
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
}

// Service mints and redeems tokens. Redemption state is in memory, so one
// replica must serve all ACME traffic.
type Service struct {
	issuer   string
	signer   jwt.Signer
	verifier *jwt.Verifier
	now      func() time.Time

	mu   sync.Mutex
	used map[string]time.Time // jti -> expiry
}

// New creates a Service. issuer is the app's base URL, used as iss and aud.
func New(issuer string, signer jwt.Signer, keys *jwt.VerificationKeySet) (*Service, error) {
	v, err := jwt.NewVerifier(keys, jwt.ValidationPolicy{
		ExpectedIssuer:    issuer,
		ExpectedAudiences: []string{issuer},
		AllowedAlgorithms: []jwt.Algorithm{jwt.ES256},
		Type:              jwt.TypeExact,
		ExpectedType:      TokenType,
		ClockSkew:         30 * time.Second,
		RequireIssuedAt:   true,
	})
	if err != nil {
		return nil, err
	}
	return &Service{issuer: issuer, signer: signer, verifier: v, now: time.Now, used: map[string]time.Time{}}, nil
}

// Mint creates a token. ID and ExpiresAt in c are ignored and set.
func (s *Service) Mint(ctx context.Context, c Claims) (string, Claims, error) {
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
	tok, err := s.signer.Sign(ctx, wireClaims{
		Claims:   c,
		Issuer:   s.issuer,
		Audience: s.issuer,
		IssuedAt: now.Unix(),
		Expiry:   c.ExpiresAt.Unix(),
	}, jwt.SignOptions{Type: TokenType})
	if err != nil {
		return "", Claims{}, fmt.Errorf("signing enroll token: %w", err)
	}
	return tok, c, nil
}

// Verify checks a token without burning it (the credential-asset fetch).
func (s *Service) Verify(tok string) (Claims, error) {
	vj, err := s.verifier.Verify(tok)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var w wireClaims
	if err := vj.DecodeClaims(&w); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrInvalid, err)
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
