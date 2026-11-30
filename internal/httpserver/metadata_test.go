// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/pvanek/slonisko-mcp/internal/authn"
)

// fakeAS stands for an OIDC authenticator: it has an authorization server,
// and knows only the token "as-token".
type fakeAS struct{ fixedAuth }

func (fakeAS) Authenticate(_ context.Context, token string) (*authn.Identity, error) {
	if token != "as-token" {
		return nil, authn.ErrNotMine
	}
	return &authn.Identity{Provider: "corp", User: "carol"}, nil
}

func (fakeAS) Issuer() string   { return "https://login.example.com/tenant/v2.0" }
func (fakeAS) Scopes() []string { return []string{"api://slonisko-mcp/mcp.access"} }

func oauthServer(t *testing.T, publicURL string) *httptest.Server {
	t.Helper()
	chain := authn.Chain{authn.StaticTokens{Hashes: map[string]string{hashOf(aliceToken): "alice"}}, fakeAS{}}
	ts := httptest.NewServer(mustHandler(Options{
		Authenticator: chain, PublicURL: publicURL, Log: discard(), SDKLog: discard(),
	}))
	t.Cleanup(ts.Close)
	return ts
}

func getMetadata(t *testing.T, url string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	json.NewDecoder(resp.Body).Decode(&doc)
	return resp.StatusCode, doc
}

func TestProtectedResourceMetadata(t *testing.T) {
	ts := oauthServer(t, "https://mcp.example.com/")

	for _, path := range []string{metadataPath + "/mcp", metadataPath} {
		code, doc := getMetadata(t, ts.URL+path)
		if code != http.StatusOK {
			t.Fatalf("%s: %d", path, code)
		}
		if doc["resource"] != "https://mcp.example.com/mcp" {
			t.Errorf("%s: resource %v", path, doc["resource"])
		}
		servers, _ := doc["authorization_servers"].([]any)
		if len(servers) != 1 || servers[0] != "https://login.example.com/tenant/v2.0" {
			t.Errorf("%s: authorization_servers %v", path, doc["authorization_servers"])
		}
		scopes, _ := doc["scopes_supported"].([]any)
		if len(scopes) != 1 || scopes[0] != "api://slonisko-mcp/mcp.access" {
			t.Errorf("%s: scopes_supported %v", path, doc["scopes_supported"])
		}
	}
}

func TestChallengePointsToTheMetadata(t *testing.T) {
	ts := oauthServer(t, "https://mcp.example.com")
	want := `resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", ` +
		`scope="api://slonisko-mcp/mcp.access"`

	for token, wantPrefix := range map[string]string{
		"":      "Bearer ",
		"wrong": `Bearer error="invalid_token", `,
	} {
		req, _ := http.NewRequest("POST", ts.URL+MCPPath, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 || got != wantPrefix+want {
			t.Errorf("token %q: %d %q", token, resp.StatusCode, got)
		}
	}

	// Static tokens still work alongside, and the provider's.
	for _, token := range []string{aliceToken, "as-token"} {
		if code, _ := status(t, ts.URL+MCPPath, token); code != http.StatusOK {
			t.Errorf("token %q: %d", token, code)
		}
	}
}

// Behind a proxy that serves it under a path, the resource and the metadata
// URL both carry the path.
func TestMetadataUnderAPathPrefix(t *testing.T) {
	ts := oauthServer(t, "https://tools.example.com/db/")
	code, doc := getMetadata(t, ts.URL+metadataPath+"/db/mcp")
	if code != http.StatusOK || doc["resource"] != "https://tools.example.com/db/mcp" {
		t.Errorf("%d %v", code, doc)
	}

	req, _ := http.NewRequest("POST", ts.URL+MCPPath, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("WWW-Authenticate"); !strings.Contains(got,
		`resource_metadata="https://tools.example.com/.well-known/oauth-protected-resource/db/mcp"`) {
		t.Errorf("WWW-Authenticate %q", got)
	}
}

func TestNoMetadataWithoutAnAuthorizationServer(t *testing.T) {
	ts := httptest.NewServer(handlerFor(tokenConfig(), discard()))
	defer ts.Close()
	for _, path := range []string{metadataPath, metadataPath + "/mcp"} {
		if code, _ := getMetadata(t, ts.URL+path); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, code)
		}
	}
}

func TestBadPublicURL(t *testing.T) {
	for _, u := range []string{"", "mcp.example.com", "/mcp"} {
		_, err := Handler(testServer(), Options{Authenticator: fakeAS{}, PublicURL: u, Log: discard(), SDKLog: discard()})
		if err == nil {
			t.Errorf("public URL %q accepted", u)
		}
	}
}

func TestFirstAuthorizationServerIsAdvertised(t *testing.T) {
	as, ok := authn.FirstAuthorizationServer(authn.Chain{fixedAuth{}, fakeAS{}, otherAS{}})
	if !ok || as.Issuer() != "https://login.example.com/tenant/v2.0" {
		t.Errorf("%v, %v", as, ok)
	}
	if _, ok := authn.FirstAuthorizationServer(authn.Chain{fixedAuth{}}); ok {
		t.Error("found one in a chain without")
	}
	if !slices.Equal(fakeAS{}.Scopes(), []string{"api://slonisko-mcp/mcp.access"}) {
		t.Error("scopes")
	}
}

type otherAS struct{ fixedAuth }

func (otherAS) Issuer() string   { return "https://other.example.com" }
func (otherAS) Scopes() []string { return nil }

func TestInsufficientScopeIs403(t *testing.T) {
	ts := httptest.NewServer(mustHandler(Options{
		Authenticator: authn.Chain{scopeless{}}, PublicURL: "https://mcp.example.com", Log: discard(), SDKLog: discard(),
	}))
	defer ts.Close()
	req, _ := http.NewRequest("POST", ts.URL+MCPPath, nil)
	req.Header.Set("Authorization", "Bearer id-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	want := `Bearer error="insufficient_scope", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="api://slonisko-mcp/mcp.access"`
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("WWW-Authenticate") != want {
		t.Errorf("%d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// scopeless is an authorization server whose token lacks the scope.
type scopeless struct{ fakeAS }

func (scopeless) Authenticate(context.Context, string) (*authn.Identity, error) {
	return nil, fmt.Errorf("%w: the token lacks the scope mcp.access", authn.ErrInsufficientScope)
}
