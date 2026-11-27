// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package authn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func TestStaticTokens(t *testing.T) {
	s := StaticTokens{Hashes: map[string]string{hashOf("alice-token"): "alice"}}
	ctx := context.Background()

	id, err := s.Authenticate(ctx, "alice-token")
	if err != nil || id.User != "alice" || id.Provider != "token" || id.Subject != "alice" {
		t.Errorf("alice-token: %+v, %v", id, err)
	}
	for _, token := range []string{"", "bob-token", hashOf("alice-token")} {
		if _, err := s.Authenticate(ctx, token); !errors.Is(err, ErrNotMine) {
			t.Errorf("%q: %v, want ErrNotMine", token, err)
		}
	}
}

// fake recognises tokens starting with its prefix.
type fake struct {
	name, prefix string
	err          error
}

func (f fake) Name() string { return f.name }

func (f fake) Authenticate(_ context.Context, token string) (*Identity, error) {
	if len(token) < len(f.prefix) || token[:len(f.prefix)] != f.prefix {
		return nil, ErrNotMine
	}
	if f.err != nil {
		return nil, f.err
	}
	return &Identity{Provider: f.name, User: token[len(f.prefix):]}, nil
}

func TestChain(t *testing.T) {
	unreachable := errors.New("identity provider unreachable")
	chain := Chain{
		fake{name: "a", prefix: "a:"},
		fake{name: "broken", prefix: "b:", err: unreachable},
		fake{name: "expired", prefix: "x:", err: ErrInvalid},
		fake{name: "a-too", prefix: "a:"},
	}
	ctx := context.Background()

	id, err := chain.Authenticate(ctx, "a:alice")
	if err != nil || id.Provider != "a" || id.User != "alice" {
		t.Errorf("first match should decide: %+v, %v", id, err)
	}
	if _, err := chain.Authenticate(ctx, "b:bob"); !errors.Is(err, unreachable) {
		t.Errorf("a provider's failure should come through: %v", err)
	}
	if _, err := chain.Authenticate(ctx, "x:old"); !errors.Is(err, ErrInvalid) {
		t.Errorf("recognised but invalid: %v", err)
	}
	if _, err := chain.Authenticate(ctx, "z:nobody"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown to all: %v", err)
	}
	if _, err := (Chain{}).Authenticate(ctx, "a:alice"); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty chain: %v", err)
	}
}

func TestFromConfig(t *testing.T) {
	a, p, err := FromConfig(config.Config{})
	if a != nil || p != nil || err != nil {
		t.Errorf("no authenticators: %v, %v, %v", a, p, err)
	}

	cfg := config.Config{
		Authenticators: []config.Authenticator{{Name: "token", Type: config.AuthTypeToken}},
		Tokens:         map[string]string{hashOf("t"): "alice"},
	}
	a, p, err = FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := a.Authenticate(context.Background(), "t"); err != nil || id.Name() != "token:alice" {
		t.Errorf("%+v, %v", id, err)
	}
	if len(p) != 0 {
		t.Errorf("policy %v: static tokens need no rule", p)
	}
}
