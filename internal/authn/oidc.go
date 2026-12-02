// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

const (
	// clockSkew is how far apart the provider's clock and ours may be.
	clockSkew = 30 * time.Second
	// discoveryRetry is how long a failed discovery is remembered, so an
	// unreachable provider is not asked again on every request.
	discoveryRetry = 30 * time.Second
	// httpTimeout bounds each request to the provider.
	httpTimeout = 10 * time.Second
)

// OIDC knows the JWT access tokens of one OpenID Connect provider. Its keys
// are found by discovery, on first use rather than at start, so that a
// provider that is down makes requests fail, not the server.
type OIDC struct {
	name string
	cfg  config.OIDC
	now  func() time.Time

	mu         sync.Mutex
	verifier   *oidc.IDTokenVerifier
	failedAt   time.Time
	failure    error
	httpClient *http.Client
}

// NewOIDC prepares an authenticator for the provider cfg describes, without
// contacting it.
func NewOIDC(name string, cfg config.OIDC) *OIDC {
	return &OIDC{name: name, cfg: cfg, now: time.Now, httpClient: &http.Client{Timeout: httpTimeout}}
}

func (o *OIDC) Name() string { return o.name }

// Issuer is the provider's issuer URL.
func (o *OIDC) Issuer() string { return o.cfg.Issuer }

// Scopes are what clients should ask the provider for.
func (o *OIDC) Scopes() []string { return o.cfg.Scopes }

func (o *OIDC) Authenticate(ctx context.Context, token string) (*Identity, error) {
	// Only a JWT naming this issuer is ours; reading iss before verifying
	// sends each token to the one authenticator that can check it.
	iss, ok := unverifiedIssuer(token)
	if !ok || iss != o.cfg.Issuer {
		return nil, ErrNotMine
	}

	verifier, err := o.getVerifier()
	if err != nil {
		return nil, err
	}
	t, err := verifier.Verify(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}

	var claims map[string]any
	if err := t.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}

	// go-oidc takes one client ID; a server may be known by several
	// identifiers, its application ID and its URI. Some providers name
	// the audience elsewhere: Cognito's access tokens have client_id.
	audiences := t.Audience
	if o.cfg.AudienceClaim != "aud" {
		audiences = stringsClaim(claimAt(claims, o.cfg.AudienceClaim))
	}
	if !slices.ContainsFunc(audiences, func(aud string) bool { return slices.Contains(o.cfg.Audiences, aud) }) {
		return nil, fmt.Errorf("%w: issued for %v, not for this server", ErrInvalid, audiences)
	}

	// Providers name the claim scp (Entra, Okta) or scope (RFC 9068,
	// Keycloak, Auth0), as a string of names or a list.
	scopes := append(stringsClaim(claims["scp"]), stringsClaim(claims["scope"])...)
	for _, required := range o.cfg.RequiredScopes {
		if !slices.Contains(scopes, required) {
			return nil, fmt.Errorf("%w: the token lacks the scope %s", ErrInsufficientScope, required)
		}
	}
	id := &Identity{
		Provider: o.name,
		Subject:  t.Subject,
		Expires:  t.Expiry,
		Groups:   stringsClaim(claimAt(claims, o.cfg.GroupsClaim)),
		Scopes:   scopes,
	}
	id.Email, _ = claims["email"].(string)
	id.User, _ = claimAt(claims, o.cfg.UserClaim).(string)
	if id.User == "" {
		// The subject is stable but says little to a person; a rule naming
		// users will not match it, which fails closed.
		id.User = t.Subject
	}
	return id, nil
}

// getVerifier discovers the provider once, and again only a while after a
// failure.
func (o *OIDC) getVerifier() (*oidc.IDTokenVerifier, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.verifier != nil {
		return o.verifier, nil
	}
	if o.failure != nil && o.now().Sub(o.failedAt) < discoveryRetry {
		return nil, o.failure
	}

	// The key set fetches with this context for as long as the provider
	// lives, so it must not be one that ends with a request.
	ctx := oidc.ClientContext(context.Background(), o.httpClient)
	provider, err := oidc.NewProvider(ctx, o.cfg.Issuer)
	if err != nil {
		o.failure, o.failedAt = fmt.Errorf("discovering %s: %w", o.cfg.Issuer, err), o.now()
		return nil, o.failure
	}
	o.verifier = provider.Verifier(&oidc.Config{
		SkipClientIDCheck:    true, // checked against all the audiences above
		SupportedSigningAlgs: o.cfg.Algorithms,
		// A token is taken as valid for clockSkew past its exp. go-oidc
		// gives nbf five minutes' leeway of its own from this time, so a
		// token dated up to 4½ minutes ahead is taken too.
		Now: func() time.Time { return o.now().Add(-clockSkew) },
	})
	o.failure = nil
	return o.verifier, nil
}

// unverifiedIssuer reads iss from a JWT without checking anything, only to
// tell whose token it is.
func unverifiedIssuer(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Iss == "" {
		return "", false
	}
	return claims.Iss, true
}

// claimAt finds a claim by its name, or else by a path of names separated by
// dots, into nested objects: Keycloak's realm roles are realm_access.roles.
// The name comes first, as some claims have dots in theirs: Auth0's custom
// claims are named by URLs.
func claimAt(claims map[string]any, name string) any {
	if v, ok := claims[name]; ok {
		return v
	}
	var v any = claims
	for _, part := range strings.Split(name, ".") {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[part]
	}
	return v
}

// stringsClaim reads a claim that lists names: a JSON array of strings, one
// string of names separated by spaces, as scp is, or an object whose keys are
// the names, as Zitadel gives roles, each mapped to where it was granted.
func stringsClaim(v any) []string {
	switch v := v.(type) {
	case string:
		return strings.Fields(v)
	case map[string]any:
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
