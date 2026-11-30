// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package httpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/pvanek/slonisko-mcp/internal/authn"
)

// IdentityKey is where TokenInfo.Extra holds the caller's *authn.Identity.
const IdentityKey = "identity"

type identityKey struct{}

// requireIdentity lets through only requests whose bearer token an
// authenticator knows and whose identity the policy allows. It answers the
// rest itself: 401 for no token or a bad one, 403 for a token without a
// required scope and for a known caller who is not allowed, 503 when an
// identity provider cannot be asked. The SDK's own
// middleware, which only knows 401, then just picks up the identity.
func requireIdentity(a authn.Authenticator, p authn.Policy, meta *resourceMetadata,
	log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := bearerToken(r)
			if !ok {
				// RFC 6750: no error code when no credentials were sent.
				w.Header().Set("WWW-Authenticate", meta.challenge(""))
				http.Error(w, "a bearer token is required", http.StatusUnauthorized)
				return
			}

			id, err := a.Authenticate(r.Context(), token)
			switch {
			case errors.Is(err, authn.ErrInvalid) || errors.Is(err, authn.ErrNotMine):
				w.Header().Set("WWW-Authenticate", meta.challenge("invalid_token"))
				http.Error(w, "the token is not valid", http.StatusUnauthorized)
				return
			case errors.Is(err, authn.ErrInsufficientScope):
				// RFC 6750: 403, with the scope to sign in for again.
				w.Header().Set("WWW-Authenticate", meta.challenge("insufficient_scope"))
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			case err != nil:
				log.WarnContext(r.Context(), "authentication failed", "error", err)
				http.Error(w, "the token could not be checked; try again later", http.StatusServiceUnavailable)
				return
			}

			if err := p.Allow(id); err != nil {
				log.InfoContext(r.Context(), "access refused", "user", id.Name(), "reason", err.Error())
				http.Error(w, fmt.Sprintf("%s may not use this server", id.Name()), http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
		})
	}
}

// identityVerifier hands the SDK the identity requireIdentity established,
// so the token is not checked twice.
func identityVerifier(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
	id, ok := ctx.Value(identityKey{}).(*authn.Identity)
	if !ok {
		return nil, fmt.Errorf("%w: not authenticated", auth.ErrInvalidToken)
	}
	return &auth.TokenInfo{
		UserID:     id.Name(),
		Expiration: id.Expires,
		Extra:      map[string]any{IdentityKey: id},
	}, nil
}

func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	token = strings.TrimSpace(token)
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}
