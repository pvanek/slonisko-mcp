// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package authn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

// fakeIdP is an OpenID Connect provider as far as a resource server sees one:
// a discovery document and a key set, and tokens signed with its key.
type fakeIdP struct {
	*httptest.Server
	mu          sync.Mutex
	key         *rsa.PrivateKey
	kid         string
	down        bool
	discoveries atomic.Int32
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	idp := &fakeIdP{key: newKey(t), kid: "key-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		idp.discoveries.Add(1)
		if idp.isDown() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idp.URL,
			"jwks_uri":               idp.URL + "/keys",
			"authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint":         idp.URL + "/token",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		defer idp.mu.Unlock()
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &idp.key.PublicKey, KeyID: idp.kid, Algorithm: "RS256", Use: "sig"},
		}})
	})
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	return idp
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (idp *fakeIdP) isDown() bool {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	return idp.down
}

func (idp *fakeIdP) setDown(down bool) {
	idp.mu.Lock()
	idp.down = down
	idp.mu.Unlock()
}

// rotate replaces the provider's key, as providers do from time to time.
func (idp *fakeIdP) rotate(t *testing.T) {
	idp.mu.Lock()
	idp.key, idp.kid = newKey(t), "key-2"
	idp.mu.Unlock()
}

// claims are those of a good token for alice; changes override them.
func (idp *fakeIdP) claims(changes map[string]any) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss":                idp.URL,
		"aud":                "api://slonisko-mcp",
		"sub":                "alice-subject",
		"preferred_username": "alice@corp.example",
		"email":              "alice@corp.example",
		"roles":              []string{"mcp.user", "staff"},
		"iat":                now.Unix(),
		"nbf":                now.Unix(),
		"exp":                now.Add(time.Hour).Unix(),
	}
	for k, v := range changes {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (idp *fakeIdP) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	idp.mu.Lock()
	key, kid := idp.key, idp.kid
	idp.mu.Unlock()
	return signWith(t, key, kid, claims)
}

func signWith(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// unsigned builds a token with alg none, or any header, by hand.
func unsigned(header, claims map[string]any, signature string) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + "." + signature
}

func newTestOIDC(idp *fakeIdP) *OIDC {
	return NewOIDC("corp", config.OIDC{
		Issuer:        idp.URL,
		Audiences:     []string{"api://slonisko-mcp", "1f0e7e3a-app-id"},
		AudienceClaim: "aud",
		UserClaim:     "preferred_username",
		GroupsClaim:   "roles",
		Algorithms:    []string{"RS256"},
	})
}

func TestOIDCValidToken(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)

	id, err := o.Authenticate(context.Background(), idp.sign(t, idp.claims(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != "corp" || id.User != "alice@corp.example" || id.Subject != "alice-subject" ||
		id.Email != "alice@corp.example" || !slices.Equal(id.Groups, []string{"mcp.user", "staff"}) ||
		time.Until(id.Expires) < 59*time.Minute {
		t.Errorf("identity %+v", id)
	}

	// The other audience, an aud list, and scp as a string of names.
	id, err = o.Authenticate(context.Background(), idp.sign(t, idp.claims(map[string]any{
		"aud": []string{"something-else", "1f0e7e3a-app-id"}, "roles": "mcp.user other",
	})))
	if err != nil || !slices.Equal(id.Groups, []string{"mcp.user", "other"}) {
		t.Errorf("%+v, %v", id, err)
	}

	// No user claim: the subject stands in.
	id, err = o.Authenticate(context.Background(), idp.sign(t, idp.claims(map[string]any{"preferred_username": nil})))
	if err != nil || id.User != "alice-subject" {
		t.Errorf("%+v, %v", id, err)
	}

	if n := idp.discoveries.Load(); n != 1 {
		t.Errorf("discovered %d times, want once", n)
	}
}

func TestOIDCInvalidTokens(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	now := time.Now()
	good := idp.sign(t, idp.claims(nil))
	parts := strings.Split(good, ".")

	tampered := idp.claims(map[string]any{"preferred_username": "boss@corp.example"})
	tamperedPayload, _ := json.Marshal(tampered)

	cases := map[string]string{
		"expired":           idp.sign(t, idp.claims(map[string]any{"exp": now.Add(-2 * time.Minute).Unix()})),
		"not valid yet":     idp.sign(t, idp.claims(map[string]any{"nbf": now.Add(5 * time.Minute).Unix()})),
		"for another app":   idp.sign(t, idp.claims(map[string]any{"aud": "api://someone-else"})),
		"another key":       signWith(t, newKey(t), "key-1", idp.claims(nil)),
		"an unknown key id": signWith(t, newKey(t), "key-x", idp.claims(nil)),
		"tampered":          parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedPayload) + "." + parts[2],
		"alg none":          unsigned(map[string]any{"alg": "none", "typ": "JWT"}, idp.claims(nil), ""),
		"HS256":             unsigned(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "key-1"}, idp.claims(nil), parts[2]),
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			if id, err := o.Authenticate(context.Background(), token); !errors.Is(err, ErrInvalid) {
				t.Errorf("%+v, %v; want ErrInvalid", id, err)
			}
		})
	}
}

func TestOIDCClockSkew(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	now := time.Now()
	token := idp.sign(t, idp.claims(map[string]any{
		"exp": now.Add(-10 * time.Second).Unix(),
		"nbf": now.Add(10 * time.Second).Unix(),
	}))
	if _, err := o.Authenticate(context.Background(), token); err != nil {
		t.Errorf("seconds either way should be tolerated: %v", err)
	}
}

func TestOIDCOnlyItsOwnTokens(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	for name, token := range map[string]string{
		"static token":   "alice-secret-token",
		"other issuer":   idp.sign(t, idp.claims(map[string]any{"iss": "https://elsewhere.example"})),
		"issuer + slash": idp.sign(t, idp.claims(map[string]any{"iss": idp.URL + "/"})),
		"two parts":      "a.b",
		"garbage":        "x.y.z",
	} {
		if _, err := o.Authenticate(context.Background(), token); !errors.Is(err, ErrNotMine) {
			t.Errorf("%s: %v, want ErrNotMine", name, err)
		}
	}
	if n := idp.discoveries.Load(); n != 0 {
		t.Errorf("tokens of others made it ask the provider %d times", n)
	}
}

func TestOIDCKeyRotation(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	if _, err := o.Authenticate(context.Background(), idp.sign(t, idp.claims(nil))); err != nil {
		t.Fatal(err)
	}
	idp.rotate(t)
	if _, err := o.Authenticate(context.Background(), idp.sign(t, idp.claims(nil))); err != nil {
		t.Errorf("a token signed with the new key: %v", err)
	}
}

// A provider that is down fails requests, not the server, and is asked again
// only after a while.
func TestOIDCProviderDown(t *testing.T) {
	idp := newFakeIdP(t)
	idp.setDown(true)
	o := newTestOIDC(idp)
	now := time.Now()
	o.now = func() time.Time { return now }
	token := idp.sign(t, idp.claims(nil))

	_, err := o.Authenticate(context.Background(), token)
	if err == nil || errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotMine) {
		t.Fatalf("provider down: %v, want an error that is neither", err)
	}
	o.Authenticate(context.Background(), token)
	if n := idp.discoveries.Load(); n != 1 {
		t.Errorf("asked %d times within the retry interval", n)
	}

	idp.setDown(false)
	now = now.Add(discoveryRetry + time.Second)
	if _, err := o.Authenticate(context.Background(), token); err != nil {
		t.Errorf("after the provider came back: %v", err)
	}
}

// Static tokens and a provider in one chain, behind a policy, as a
// deployment configures them.
func TestChainWithOIDCAndPolicy(t *testing.T) {
	idp := newFakeIdP(t)
	cfg := config.Config{
		Authenticators: []config.Authenticator{
			{Name: "token", Type: config.AuthTypeToken},
			{Name: "corp", Type: config.AuthTypeOIDC, OIDC: newTestOIDC(idp).cfg,
				Allow: config.Allow{Groups: []string{"mcp.user"}}},
		},
		Tokens: map[string]string{hashOf("bob-token"): "bob"},
	}
	chain, policy, err := FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for token, want := range map[string]string{
		"bob-token":                  "token:bob",
		idp.sign(t, idp.claims(nil)): "corp:alice@corp.example",
	} {
		id, err := chain.Authenticate(ctx, token)
		if err != nil || id.Name() != want || policy.Allow(id) != nil {
			t.Errorf("%s: %+v, %v", want, id, err)
		}
	}

	intern, err := chain.Authenticate(ctx, idp.sign(t, idp.claims(map[string]any{
		"preferred_username": "intern@corp.example", "roles": []string{"staff"},
	})))
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Allow(intern); !errors.Is(err, ErrForbidden) {
		t.Errorf("intern without mcp.user: %v", err)
	}
	if _, err := chain.Authenticate(ctx, "nobody-token"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown token: %v", err)
	}
}

func TestOIDCRequiredScope(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	o.cfg.RequiredScopes = []string{"mcp.access"}
	ctx := context.Background()

	for name, changes := range map[string]map[string]any{
		"scp as a string (Entra)":      {"scp": "User.Read mcp.access"},
		"scp as a list (Okta)":         {"scp": []string{"openid", "mcp.access"}},
		"scope as a string (RFC 9068)": {"scope": "openid profile mcp.access"},
	} {
		id, err := o.Authenticate(ctx, idp.sign(t, idp.claims(changes)))
		if err != nil || !slices.Contains(id.Scopes, "mcp.access") {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
	}

	for name, changes := range map[string]map[string]any{
		// Same issuer, same audience, signed by the same key: only the
		// missing scope gives an ID token away.
		"an ID token":          {"nonce": "n-0S6_WzA2Mj", "auth_time": time.Now().Unix()},
		"another scope":        {"scp": "User.Read"},
		"a scope that is near": {"scp": "mcp.accessible"},
	} {
		_, err := o.Authenticate(ctx, idp.sign(t, idp.claims(changes)))
		if !errors.Is(err, ErrInsufficientScope) || errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInsufficientScope", name, err)
		}
	}

	o.cfg.RequiredScopes = []string{"mcp.access", "mcp.query"}
	if _, err := o.Authenticate(ctx, idp.sign(t, idp.claims(map[string]any{"scp": "mcp.access"}))); !errors.Is(err, ErrInsufficientScope) {
		t.Errorf("one of two required scopes: %v", err)
	}
	if _, err := o.Authenticate(ctx, idp.sign(t, idp.claims(map[string]any{"scp": "mcp.query mcp.access"}))); err != nil {
		t.Errorf("both required scopes: %v", err)
	}
}

func TestOIDCClaimPaths(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	ctx := context.Background()
	token := func(changes map[string]any) string { return idp.sign(t, idp.claims(changes)) }

	// Keycloak's realm and client roles, nested.
	o.cfg.GroupsClaim = "realm_access.roles"
	id, err := o.Authenticate(ctx, token(map[string]any{
		"realm_access": map[string]any{"roles": []string{"mcp.user", "offline_access"}},
	}))
	if err != nil || !slices.Equal(id.Groups, []string{"mcp.user", "offline_access"}) {
		t.Errorf("realm_access.roles: %+v, %v", id, err)
	}
	o.cfg.GroupsClaim = "resource_access.slonisko-mcp.roles"
	id, err = o.Authenticate(ctx, token(map[string]any{
		"resource_access": map[string]any{"slonisko-mcp": map[string]any{"roles": []string{"reader"}}},
	}))
	if err != nil || !slices.Equal(id.Groups, []string{"reader"}) {
		t.Errorf("resource_access: %+v, %v", id, err)
	}

	// A claim named by a URL, dots and all, is found by its name.
	o.cfg.GroupsClaim = "https://corp.example/roles"
	o.cfg.UserClaim = "https://corp.example/email"
	id, err = o.Authenticate(ctx, token(map[string]any{
		"https://corp.example/roles": []string{"mcp.user"},
		"https://corp.example/email": "alice@corp.example",
	}))
	if err != nil || !slices.Equal(id.Groups, []string{"mcp.user"}) || id.User != "alice@corp.example" {
		t.Errorf("URL-named claims: %+v, %v", id, err)
	}

	// A path that leads nowhere, or through something that is not an
	// object, gives nothing, and the user falls back to the subject.
	o.cfg.GroupsClaim = "realm_access.roles.extra"
	o.cfg.UserClaim = "profile.name"
	id, err = o.Authenticate(ctx, token(map[string]any{
		"realm_access": map[string]any{"roles": []string{"x"}}, "profile": "not an object",
	}))
	if err != nil || len(id.Groups) != 0 || id.User != "alice-subject" {
		t.Errorf("dead ends: %+v, %v", id, err)
	}
}

func TestOIDCRolesAsAnObject(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	o.cfg.GroupsClaim = "urn:zitadel:iam:org:project:roles"
	id, err := o.Authenticate(context.Background(), idp.sign(t, idp.claims(map[string]any{
		"urn:zitadel:iam:org:project:roles": map[string]any{
			"mcp.user": map[string]any{"2591224": "corp.zitadel.cloud"},
			"admin":    map[string]any{"2591224": "corp.zitadel.cloud"},
		},
	})))
	if err != nil || !slices.Equal(id.Groups, []string{"admin", "mcp.user"}) {
		t.Errorf("%+v, %v", id, err)
	}
}

func TestOIDCAudienceClaim(t *testing.T) {
	idp := newFakeIdP(t)
	o := newTestOIDC(idp)
	o.cfg.AudienceClaim = "client_id"
	o.cfg.Audiences = []string{"5gq9cognitoclientid"}
	ctx := context.Background()

	// Cognito: no aud, the client in client_id, groups in cognito:groups.
	o.cfg.GroupsClaim = "cognito:groups"
	id, err := o.Authenticate(ctx, idp.sign(t, idp.claims(map[string]any{
		"aud": nil, "client_id": "5gq9cognitoclientid", "cognito:groups": []string{"mcp-users"},
	})))
	if err != nil || !slices.Equal(id.Groups, []string{"mcp-users"}) {
		t.Errorf("%+v, %v", id, err)
	}

	for name, changes := range map[string]map[string]any{
		"another client": {"aud": nil, "client_id": "someone-else"},
		"no client_id":   {"aud": "5gq9cognitoclientid"},
	} {
		if _, err := o.Authenticate(ctx, idp.sign(t, idp.claims(changes))); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}
