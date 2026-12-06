package enrolltoken

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"lds.li/keyset/insecurecleartext"
	"lds.li/keyset/memstore"
	"lds.li/networkrelayprovisioner/internal/keys"
)

func newService(t *testing.T, issuer string) *Service {
	t.Helper()
	ks, err := keys.Start(t.Context(), slog.Default(), memstore.New(insecurecleartext.Keeper))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(ks.EnrollToken)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMintRedeem(t *testing.T) {
	ctx := t.Context()
	s := newService(t, "https://enroll.example.com")
	tok, minted, err := s.Mint(ctx, Claims{User: "u1", DeviceName: "Mac", ProfileID: "p1", PreferredUsername: "me"})
	if err != nil {
		t.Fatal(err)
	}
	// Asset fetch: idempotent.
	for range 2 {
		c, err := s.Verify(tok)
		if err != nil {
			t.Fatal(err)
		}
		if c.User != "u1" || c.DeviceName != "Mac" || c.ProfileID != "p1" || c.PreferredUsername != "me" || c.ID != minted.ID {
			t.Fatalf("claims mismatch: %+v", c)
		}
	}
	if _, err := s.Redeem(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(tok); !errors.Is(err, ErrUsed) {
		t.Fatalf("second redeem: want ErrUsed, got %v", err)
	}
	if _, err := s.Verify(tok); !errors.Is(err, ErrUsed) {
		t.Fatalf("verify after redeem: want ErrUsed, got %v", err)
	}
}

func TestRejects(t *testing.T) {
	ctx := t.Context()
	s := newService(t, "https://enroll.example.com")
	tok, _, err := s.Mint(ctx, Claims{User: "u1", DeviceName: "Mac", ProfileID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	// Different keys / issuer.
	other := newService(t, "https://other.example.com")
	if _, err := other.Verify(tok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign token: want ErrInvalid, got %v", err)
	}
	// Tampered ciphertext, swapped key id, malformed.
	kid, payload, _ := strings.Cut(tok, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		flipped := bytes.Clone(raw)
		flipped[i] ^= 1
		if _, err := s.Verify(kid + "." + base64.RawURLEncoding.EncodeToString(flipped)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("flipped byte %d: want ErrInvalid, got %v", i, err)
		}
	}
	for name, bad := range map[string]string{
		"unknown kid":  "nope." + payload,
		"extra part":   tok + ".x",
		"no separator": payload,
		"short":        kid + ".AAAA",
		"empty":        "",
	} {
		if _, err := s.Verify(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	// Claims are not readable from the token.
	if strings.Contains(string(raw), "u1") || strings.Contains(string(raw), "Mac") {
		t.Error("token payload leaks claims in cleartext")
	}
	if _, _, err := s.Mint(ctx, Claims{User: "u1"}); err == nil {
		t.Fatal("expected error for missing claims")
	}
}

func TestExpired(t *testing.T) {
	s := newService(t, "https://enroll.example.com")
	tok, _, err := s.Mint(t.Context(), Claims{User: "u1", DeviceName: "Mac", ProfileID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Now().Add(TTL + time.Second) }
	if _, err := s.Verify(tok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired: want ErrInvalid, got %v", err)
	}
	if _, err := s.Redeem(tok); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired redeem: want ErrInvalid, got %v", err)
	}
}
