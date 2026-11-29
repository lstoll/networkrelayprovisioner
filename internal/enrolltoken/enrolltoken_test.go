package enrolltoken

import (
	"errors"
	"log/slog"
	"strings"
	"testing"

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
	s, err := New(issuer, ks.EnrollToken.Signer, ks.EnrollToken.Keys)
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
	// Tampered.
	parts := strings.Split(tok, ".")
	parts[1] = parts[1][:len(parts[1])-2] + "AA"
	if _, err := s.Verify(strings.Join(parts, ".")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered: want ErrInvalid, got %v", err)
	}
	if _, _, err := s.Mint(ctx, Claims{User: "u1"}); err == nil {
		t.Fatal("expected error for missing claims")
	}
}
