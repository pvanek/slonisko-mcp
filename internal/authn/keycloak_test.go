// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build keycloak

// The OIDC authenticator against a real provider: Keycloak in a container,
// set up as a deployment would be. It takes a minute and a large image, so it
// runs only with -tags keycloak (make test-keycloak).

package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

const keycloakImage = "quay.io/keycloak/keycloak:26.8"

// keycloak is a running Keycloak, reached at base.
type keycloak struct {
	t     *testing.T
	base  string
	admin string // an admin's access token
}

func startKeycloak(t *testing.T) *keycloak {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.Run(ctx, keycloakImage,
		testcontainers.WithEnv(map[string]string{
			"KC_BOOTSTRAP_ADMIN_USERNAME": "admin",
			"KC_BOOTSTRAP_ADMIN_PASSWORD": "admin",
		}),
		testcontainers.WithCmd("start-dev"),
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForHTTP("/realms/master").WithPort("8080/tcp").WithStartupTimeout(3*time.Minute)),
	)
	if err != nil {
		t.Fatalf("starting %s: %v", keycloakImage, err)
	}
	t.Cleanup(func() { testcontainers.TerminateContainer(c) })

	base, err := c.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	kc := &keycloak{t: t, base: base}
	kc.admin = kc.token("master", "admin-cli", "admin", "admin", "")["access_token"].(string)
	return kc
}

// token gets tokens by the password grant, which a real client would not
// use, but which needs no browser.
func (kc *keycloak) token(realm, client, user, password, scope string) map[string]any {
	kc.t.Helper()
	form := url.Values{"grant_type": {"password"}, "client_id": {client}, "username": {user}, "password": {password}}
	if scope != "" {
		form.Set("scope", scope)
	}
	resp, err := http.PostForm(kc.base+"/realms/"+realm+"/protocol/openid-connect/token", form)
	if err != nil {
		kc.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &out) != nil {
		kc.t.Fatalf("token for %s: %d %s", user, resp.StatusCode, body)
	}
	return out
}

// api calls the admin REST API and decodes the answer, if any, into out.
func (kc *keycloak) api(method, path string, in, out any) {
	kc.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, kc.base+"/admin/realms"+path, body)
	req.Header.Set("Authorization", "Bearer "+kc.admin)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		kc.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		kc.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			kc.t.Fatalf("%s %s: %v", method, path, err)
		}
	}
}

// id finds the id of the object at path whose field is value.
func (kc *keycloak) id(path, field, value string) string {
	kc.t.Helper()
	var list []map[string]any
	kc.api("GET", path, nil, &list)
	for _, item := range list {
		if item[field] == value {
			return item["id"].(string)
		}
	}
	kc.t.Fatalf("%s: no %s %q", path, field, value)
	return ""
}

// setUpCorp makes the realm a deployment would: a public client for Claude
// Code, an mcp.access scope that puts this server in the audience, a realm
// role mcp.user, alice who has it and bob who has not.
func (kc *keycloak) setUpCorp() {
	kc.api("POST", "", map[string]any{"realm": "corp", "enabled": true}, nil)
	kc.api("POST", "/corp/client-scopes", map[string]any{
		"name": "mcp.access", "protocol": "openid-connect",
		"attributes": map[string]string{"include.in.token.scope": "true", "display.on.consent.screen": "false"},
		"protocolMappers": []map[string]any{{
			"name": "slonisko-mcp audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
			"config": map[string]string{
				"included.custom.audience": "slonisko-mcp",
				"access.token.claim":       "true",
				"id.token.claim":           "false",
			},
		}},
	}, nil)
	kc.api("POST", "/corp/clients", map[string]any{
		"clientId": "claude-code", "publicClient": true,
		"standardFlowEnabled": true, "directAccessGrantsEnabled": true,
		"redirectUris": []string{"http://localhost:8765/callback"},
		"attributes":   map[string]string{"pkce.code.challenge.method": "S256"},
	}, nil)
	client := kc.id("/corp/clients", "clientId", "claude-code")
	scope := kc.id("/corp/client-scopes", "name", "mcp.access")
	kc.api("PUT", "/corp/clients/"+client+"/optional-client-scopes/"+scope, nil, nil)

	kc.api("POST", "/corp/roles", map[string]any{"name": "mcp.user"}, nil)
	var role map[string]any
	kc.api("GET", "/corp/roles/mcp.user", nil, &role)
	for _, name := range []string{"alice", "bob"} {
		kc.api("POST", "/corp/users", map[string]any{
			"username": name, "email": name + "@corp.example", "firstName": name, "lastName": "Example",
			"emailVerified": true, "enabled": true,
			"credentials": []map[string]any{{"type": "password", "value": name + "-pw", "temporary": false}},
		}, nil)
	}
	alice := kc.id("/corp/users?username=alice&exact=true", "username", "alice")
	kc.api("POST", "/corp/users/"+alice+"/role-mappings/realm", []any{role}, nil)
}

func TestKeycloak(t *testing.T) {
	kc := startKeycloak(t)
	kc.setUpCorp()
	issuer := kc.base + "/realms/corp"
	ctx := context.Background()

	o := NewOIDC("corp", config.OIDC{
		Issuer:         issuer,
		Audiences:      []string{"slonisko-mcp"},
		AudienceClaim:  "aud",
		UserClaim:      "preferred_username",
		GroupsClaim:    "realm_access.roles",
		Algorithms:     []string{"RS256"},
		RequiredScopes: []string{"mcp.access"},
	})
	policy := Policy{"corp": {Groups: []string{"mcp.user"}}}

	alice := kc.token("corp", "claude-code", "alice", "alice-pw", "openid mcp.access")
	id, err := o.Authenticate(ctx, alice["access_token"].(string))
	if err != nil {
		t.Fatalf("alice's access token: %v", err)
	}
	if id.Name() != "corp:alice" || id.Email != "alice@corp.example" || !slices.Contains(id.Groups, "mcp.user") ||
		!slices.Contains(id.Scopes, "mcp.access") || time.Until(id.Expires) <= 0 {
		t.Errorf("identity %+v", id)
	}
	if err := policy.Allow(id); err != nil {
		t.Errorf("alice: %v", err)
	}

	// Same issuer, valid signature, but an ID token: issued for the
	// client, and without the scope.
	if _, err := o.Authenticate(ctx, alice["id_token"].(string)); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrInsufficientScope) {
		t.Errorf("alice's ID token: %v", err)
	}

	// Signed in without the scope, the token is not for this server.
	plain := kc.token("corp", "claude-code", "alice", "alice-pw", "openid")
	if _, err := o.Authenticate(ctx, plain["access_token"].(string)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a token without mcp.access: %v", err)
	}

	// bob is who he says, but has not the role.
	bob := kc.token("corp", "claude-code", "bob", "bob-pw", "openid mcp.access")
	id, err = o.Authenticate(ctx, bob["access_token"].(string))
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	if err := policy.Allow(id); !errors.Is(err, ErrForbidden) {
		t.Errorf("bob without mcp.user: %v", err)
	}

	// A token of another realm is another issuer's.
	master := kc.token("master", "admin-cli", "admin", "admin", "")
	if _, err := o.Authenticate(ctx, master["access_token"].(string)); !errors.Is(err, ErrNotMine) {
		t.Errorf("a master realm token: %v", err)
	}
}

// What Claude Code will find: it looks for RFC 8414 metadata before
// OpenID Connect discovery. Logged rather than asserted, as it is
// Keycloak's to change; the README says what to do either way.
func TestKeycloakMetadataDiscovery(t *testing.T) {
	kc := startKeycloak(t)
	kc.setUpCorp()
	u, _ := url.Parse(kc.base)
	for _, path := range []string{
		"/.well-known/oauth-authorization-server/realms/corp", // RFC 8414, issuer path appended
		"/realms/corp/.well-known/oauth-authorization-server",
		"/realms/corp/.well-known/openid-configuration",
	} {
		resp, err := http.Get(u.Scheme + "://" + u.Host + path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		json.NewDecoder(resp.Body).Decode(&doc)
		resp.Body.Close()
		t.Logf("%-55s %d issuer=%v registration_endpoint=%v", path, resp.StatusCode, doc["issuer"],
			strings.TrimPrefix(fmt.Sprint(doc["registration_endpoint"]), kc.base))
	}
}
