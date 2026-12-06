// Package keys provisions, rotates and loads the app's own signing keys
// (enroll tokens, OIDC client assertions) via lds.li/keyset.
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
	"time"

	"lds.li/keyset"
	"lds.li/oauth2ext/jwt"
)

const (
	// EnrollToken signs enroll tokens. Only this process verifies them.
	EnrollToken = "enroll-token-es256"
	// OIDCClient signs private_key_jwt client assertions; its public keys
	// are served for the IdP. (Was "oidc-client-es256"; a new name gives a
	// fresh keyset rather than mixing algorithms in one.)
	OIDCClient = "oidc-client-es384"

	rotateInterval  = 10 * time.Minute
	refreshInterval = time.Minute
)

// spec is one keyset's rotation policy and algorithm.
type spec struct {
	policy keyset.Policy
	alg    jwt.Algorithm
	curve  elliptic.Curve
}

// Keysets. Propagate must exceed refreshInterval (and, for the OIDC client,
// the IdP's JWKS cache); PhaseOut must exceed the lifetime of anything signed.
var specs = map[string]spec{
	// Tokens live ~20 minutes and are verified in-process.
	EnrollToken: {
		policy: keyset.Policy{Primary: 24 * time.Hour, Propagate: 5 * time.Minute, PhaseOut: 2 * time.Hour, Retention: 24 * time.Hour},
		alg:    jwt.ES256, curve: elliptic.P256(),
	},
	// Matches ingress: assertions live minutes, the IdP caches JWKS.
	OIDCClient: {
		policy: keyset.Policy{Primary: 24 * time.Hour, Propagate: 6 * time.Hour, PhaseOut: 6 * time.Hour, Retention: 24 * time.Hour},
		alg:    jwt.ES384, curve: elliptic.P384(),
	},
}

func newECDSA(curve elliptic.Curve) func(context.Context) (keyset.Material, error) {
	return func(context.Context) (keyset.Material, error) {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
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
}

// JWT is a live signer plus the usable verification keys. Both are swapped
// in place on refresh.
type JWT struct {
	// Alg is the keyset's signing algorithm.
	Alg    jwt.Algorithm
	Signer *jwt.SigningKeySet
	Keys   *jwt.VerificationKeySet
}

// Set holds all of the app's keysets.
type Set struct {
	EnrollToken *JWT
	OIDCClient  *JWT
}

// Start provisions and rotates the keysets in store, loads them, and keeps
// them fresh until ctx is done.
func Start(ctx context.Context, logger *slog.Logger, store keyset.AdminStore) (*Set, error) {
	types := map[string]keyset.Type{}
	ensure := map[string]string{}
	for name, sp := range specs {
		types[name] = keyset.Type{Policy: sp.policy, New: newECDSA(sp.curve)}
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

	s := &Set{}
	if s.EnrollToken, err = loadJWT(ctx, store, EnrollToken); err != nil {
		rotator.Stop()
		return nil, err
	}
	if s.OIDCClient, err = loadJWT(ctx, store, OIDCClient); err != nil {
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
				for name, k := range map[string]*JWT{EnrollToken: s.EnrollToken, OIDCClient: s.OIDCClient} {
					if err := k.refresh(ctx, store, name); err != nil {
						logger.ErrorContext(ctx, "keys: refresh failed", "keyset", name, "error", err)
					}
				}
			}
		}
	}()
	return s, nil
}

func loadJWT(ctx context.Context, store keyset.Store, name string) (*JWT, error) {
	alg := specs[name].alg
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
	next, err := loadJWT(ctx, store, name)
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
