// Package keys provisions, rotates and loads the app's own keys (enroll-token
// AES-256-GCM keys, OIDC client assertion signing keys) via lds.li/keyset.
package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"lds.li/keyset"
	"lds.li/oauth2ext/jwt"
)

const (
	// EnrollToken holds AES-256-GCM keys for enroll tokens. Only this process
	// mints and opens them. (Was the "enroll-token-es256" JWT keyset.)
	EnrollToken = "enroll-token-aes256gcm"
	// OIDCClient signs private_key_jwt client assertions; its public keys
	// are served for the IdP. (Was "oidc-client-es256"; a new name gives a
	// fresh keyset rather than mixing algorithms in one.)
	OIDCClient = "oidc-client-es384"

	// oidcAlg is the OIDC client assertion algorithm; keys are P-384.
	oidcAlg = jwt.ES384

	// secretKeySize is the enroll-token key length in bytes (AES-256).
	secretKeySize = 32

	rotateInterval  = 10 * time.Minute
	refreshInterval = time.Minute
)

// Keyset types. Propagate must exceed refreshInterval (and, for the OIDC
// client, the IdP's JWKS cache); PhaseOut must exceed the lifetime of
// anything signed.
var types = map[string]keyset.Type{
	// Tokens live ~20 minutes and are verified in-process.
	EnrollToken: {
		Policy: keyset.Policy{Primary: 24 * time.Hour, Propagate: 5 * time.Minute, PhaseOut: 2 * time.Hour, Retention: 24 * time.Hour},
		New:    newSecret,
	},
	// Matches ingress: assertions live minutes, the IdP caches JWKS.
	OIDCClient: {
		Policy: keyset.Policy{Primary: 24 * time.Hour, Propagate: 6 * time.Hour, PhaseOut: 6 * time.Hour, Retention: 24 * time.Hour},
		New:    newP384,
	},
}

func newSecret(context.Context) (keyset.Material, error) {
	k := make([]byte, secretKeySize)
	if _, err := rand.Read(k); err != nil {
		return keyset.Material{}, err
	}
	return keyset.Material{Private: k}, nil
}

func newP384(context.Context) (keyset.Material, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return keyset.Material{}, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return keyset.Material{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return keyset.Material{}, err
	}
	return keyset.Material{Private: priv, Public: pub}, nil
}

// JWT is a live signer plus the usable verification keys. Both are swapped
// in place on refresh.
type JWT struct {
	// Alg is the keyset's signing algorithm.
	Alg    jwt.Algorithm
	Signer *jwt.SigningKeySet
	Keys   *jwt.VerificationKeySet
}

// SecretKeys is a live set of symmetric keys, swapped in place on refresh.
type SecretKeys struct {
	cur atomic.Pointer[secretKeys]
}

type secretKeys struct {
	primaryID string
	keys      map[string][]byte // usable (pending, primary, phasing out)
}

// Primary returns the key id and secret to mint with.
func (h *SecretKeys) Primary() (string, []byte) {
	c := h.cur.Load()
	return c.primaryID, c.keys[c.primaryID]
}

// Key returns the secret for a usable key id.
func (h *SecretKeys) Key(id string) ([]byte, bool) {
	k, ok := h.cur.Load().keys[id]
	return k, ok
}

// Set holds all of the app's keysets.
type Set struct {
	EnrollToken *SecretKeys
	OIDCClient  *JWT
}

// Start provisions and rotates the keysets in store, loads them, and keeps
// them fresh until ctx is done.
func Start(ctx context.Context, logger *slog.Logger, store keyset.AdminStore) (*Set, error) {
	ensure := map[string]string{}
	for name := range types {
		ensure[name] = name
	}
	registry, err := keyset.NewRegistry(types)
	if err != nil {
		return nil, fmt.Errorf("keys: registry: %w", err)
	}
	rotator, err := keyset.NewRotator(store, registry,
		keyset.WithInterval(rotateInterval),
		keyset.WithEnsure(ensure),
		keyset.WithLogger(logger),
	)
	if err != nil {
		return nil, fmt.Errorf("keys: rotator: %w", err)
	}
	if err := rotator.Once(ctx); err != nil {
		return nil, fmt.Errorf("keys: provision: %w", err)
	}
	if err := rotator.Run(ctx); err != nil {
		return nil, fmt.Errorf("keys: start rotator: %w", err)
	}

	s := &Set{EnrollToken: &SecretKeys{}}
	if err := s.EnrollToken.refresh(ctx, store); err != nil {
		rotator.Stop()
		return nil, err
	}
	if s.OIDCClient, err = loadJWT(ctx, store, OIDCClient, oidcAlg); err != nil {
		rotator.Stop()
		return nil, err
	}

	go func() {
		t := time.NewTicker(refreshInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := s.EnrollToken.refresh(ctx, store); err != nil {
					logger.ErrorContext(ctx, "keys: refresh failed", "keyset", EnrollToken, "error", err)
				}
				if err := s.OIDCClient.refresh(ctx, store, OIDCClient); err != nil {
					logger.ErrorContext(ctx, "keys: refresh failed", "keyset", OIDCClient, "error", err)
				}
			}
		}
	}()
	return s, nil
}

func (h *SecretKeys) refresh(ctx context.Context, store keyset.Store) error {
	ks, err := store.Get(ctx, EnrollToken)
	if err != nil {
		return fmt.Errorf("keys: load %s: %w", EnrollToken, err)
	}
	primary, ok := ks.Primary()
	if !ok {
		return fmt.Errorf("keys: %s has no primary key", EnrollToken)
	}
	next := &secretKeys{primaryID: primary.ID, keys: map[string][]byte{}}
	for _, k := range ks.Keys() {
		if !k.State.IsUsable() {
			continue
		}
		if len(k.Private) != secretKeySize {
			return fmt.Errorf("keys: %s: key %s has %d bytes, want %d", EnrollToken, k.ID, len(k.Private), secretKeySize)
		}
		next.keys[k.ID] = k.Private
	}
	if _, ok := next.keys[primary.ID]; !ok {
		return fmt.Errorf("keys: %s: primary %s is not usable", EnrollToken, primary.ID)
	}
	h.cur.Store(next)
	return nil
}

func loadJWT(ctx context.Context, store keyset.Store, name string, alg jwt.Algorithm) (*JWT, error) {
	ks, err := store.Get(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("keys: load %s: %w", name, err)
	}
	primary, ok := ks.Primary()
	if !ok {
		return nil, fmt.Errorf("keys: %s has no primary key", name)
	}
	priv, err := x509.ParsePKCS8PrivateKey(primary.Private)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: parse primary %s: %w", name, primary.ID, err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("keys: %s: primary %s is %T, not a signer", name, primary.ID, priv)
	}
	id, err := jwt.NewSigningIdentity(signer, alg, primary.ID)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: signing identity: %w", name, err)
	}
	sks, err := jwt.NewSigningKeySet(id)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: signing key set: %w", name, err)
	}
	// Pending keys are included so they're published/trusted before signing.
	var vks []jwt.VerificationKey
	for _, pk := range ks.Public().Keys {
		if !pk.State.IsUsable() {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(pk.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("keys: %s: parse public %s: %w", name, pk.ID, err)
		}
		vk, err := jwt.NewVerificationKey(pub, alg, pk.ID)
		if err != nil {
			return nil, fmt.Errorf("keys: %s: verification key %s: %w", name, pk.ID, err)
		}
		vks = append(vks, vk)
	}
	vset, err := jwt.NewVerificationKeySet(vks...)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: verification key set: %w", name, err)
	}
	return &JWT{Alg: alg, Signer: sks, Keys: vset}, nil
}

// refresh reloads and swaps; verification keys first, so a new kid is never
// used before it is trusted/published.
func (k *JWT) refresh(ctx context.Context, store keyset.Store, name string) error {
	next, err := loadJWT(ctx, store, name, k.Alg)
	if err != nil {
		return err
	}
	if err := k.Keys.Replace(next.Keys); err != nil {
		return fmt.Errorf("keys: %s: replace verification keys: %w", name, err)
	}
	if err := k.Signer.Replace(next.Signer); err != nil {
		return fmt.Errorf("keys: %s: replace signer: %w", name, err)
	}
	return nil
}
