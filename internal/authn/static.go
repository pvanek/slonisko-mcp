// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package authn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// StaticTokens knows tokens by their SHA-256, which is all the configuration
// holds. Looking the hash up in a map leaks no timing worth having: an
// attacker learns about hashes of their own guesses, not about any token.
type StaticTokens struct {
	// Hashes maps the hex SHA-256 of a token to its user.
	Hashes map[string]string
}

func (s StaticTokens) Name() string { return "token" }

// Authenticate returns ErrNotMine for an unknown token: a token of another
// authenticator is unknown here too, and only the Chain can tell that
// nobody knows it.
func (s StaticTokens) Authenticate(_ context.Context, token string) (*Identity, error) {
	sum := sha256.Sum256([]byte(token))
	user, ok := s.Hashes[hex.EncodeToString(sum[:])]
	if !ok {
		return nil, ErrNotMine
	}
	return &Identity{Provider: s.Name(), Subject: user, User: user}, nil
}
