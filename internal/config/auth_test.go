// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"slices"
	"strings"
	"testing"
)

// corp is an OIDC authenticator as a deployment on Entra would set it up.
var corp = []string{
	"SLONISKO_MCP_DB_URL=" + dbURL,
	"SLONISKO_MCP_TRANSPORT=http",
	"SLONISKO_MCP_PUBLIC_URL=https://mcp.example.com/",
	"SLONISKO_MCP_AUTH=token,corp",
	"SLONISKO_MCP_TOKENS=alice:" + aliceHash,
	"SLONISKO_MCP_AUTH_CORP_TYPE=oidc",
	"SLONISKO_MCP_AUTH_CORP_ISSUER=https://login.microsoftonline.com/tenant-id/v2.0",
	"SLONISKO_MCP_AUTH_CORP_AUDIENCE=api://slonisko-mcp, 1f0e7e3a-app-id",
	"SLONISKO_MCP_AUTH_CORP_GROUPS_CLAIM=roles",
	"SLONISKO_MCP_AUTH_CORP_ALLOW_GROUPS=mcp.user",
	"SLONISKO_MCP_AUTH_CORP_SCOPES=api://slonisko-mcp/mcp.access",
	"SLONISKO_MCP_AUTH_CORP_REQUIRE_SCOPE=mcp.access",
}

func with(base []string, changes ...string) []string {
	out := slices.Clone(base)
	for _, c := range changes {
		key, _, _ := strings.Cut(c, "=")
		out = slices.DeleteFunc(out, func(kv string) bool { return strings.HasPrefix(kv, key+"=") })
		if strings.Contains(c, "=") {
			out = append(out, c)
		}
	}
	return out
}

func TestOIDCAuthenticator(t *testing.T) {
	cfg := mustLoad(t, corp...)

	if len(cfg.Authenticators) != 2 || cfg.Authenticators[0].Name != "token" || cfg.Authenticators[1].Name != "corp" {
		t.Fatalf("Authenticators = %+v", cfg.Authenticators)
	}
	a := cfg.Authenticators[1]
	want := OIDC{
		Issuer:        "https://login.microsoftonline.com/tenant-id/v2.0",
		Audiences:     []string{"api://slonisko-mcp", "1f0e7e3a-app-id"},
		AudienceClaim: "aud",
		UserClaim:     "preferred_username",
		GroupsClaim:   "roles",
		Algorithms:    []string{"RS256"},
		Scopes:        []string{"api://slonisko-mcp/mcp.access"},
	}
	if a.Type != AuthTypeOIDC || a.OIDC.Issuer != want.Issuer || !slices.Equal(a.OIDC.Audiences, want.Audiences) ||
		a.OIDC.AudienceClaim != want.AudienceClaim ||
		a.OIDC.UserClaim != want.UserClaim || a.OIDC.GroupsClaim != want.GroupsClaim ||
		!slices.Equal(a.OIDC.Algorithms, want.Algorithms) || !slices.Equal(a.OIDC.Scopes, want.Scopes) {
		t.Errorf("OIDC = %+v, want %+v", a.OIDC, want)
	}
	if !slices.Equal(a.OIDC.RequiredScopes, []string{"mcp.access"}) {
		t.Errorf("RequiredScopes = %v", a.OIDC.RequiredScopes)
	}
	if !slices.Equal(a.Allow.Groups, []string{"mcp.user"}) || a.Allow.Everyone {
		t.Errorf("Allow = %+v", a.Allow)
	}
	if cfg.PublicURL != "https://mcp.example.com" || cfg.Tokens[aliceHash] != "alice" {
		t.Errorf("PublicURL %q, Tokens %v", cfg.PublicURL, cfg.Tokens)
	}

	// Only the OIDC one, no tokens.
	only := mustLoad(t, with(corp, "SLONISKO_MCP_AUTH=corp", "SLONISKO_MCP_TOKENS")...)
	if len(only.Authenticators) != 1 || only.Authenticators[0].Name != "corp" {
		t.Errorf("Authenticators = %+v", only.Authenticators)
	}

	// For development, http to a loopback issuer.
	mustLoad(t, with(corp, "SLONISKO_MCP_AUTH_CORP_ISSUER=http://127.0.0.1:9000/realms/dev",
		"SLONISKO_MCP_PUBLIC_URL=http://localhost:8080")...)
}

func TestOIDCAuthenticatorMistakes(t *testing.T) {
	cases := map[string][]string{
		"SLONISKO_MCP_AUTH_CORP_TYPE: required":                               with(corp, "SLONISKO_MCP_AUTH_CORP_TYPE"),
		`"saml" is not a type`:                                                with(corp, "SLONISKO_MCP_AUTH_CORP_TYPE=saml"),
		"SLONISKO_MCP_AUTH_CORP_ISSUER: required":                             with(corp, "SLONISKO_MCP_AUTH_CORP_ISSUER"),
		"must be https":                                                       with(corp, "SLONISKO_MCP_AUTH_CORP_ISSUER=http://idp.example.com"),
		"SLONISKO_MCP_AUTH_CORP_AUDIENCE: required":                           with(corp, "SLONISKO_MCP_AUTH_CORP_AUDIENCE"),
		`"HS256" is not allowed`:                                              with(corp, "SLONISKO_MCP_AUTH_CORP_ALGORITHMS=RS256,HS256"),
		`"none" is not allowed`:                                               with(corp, "SLONISKO_MCP_AUTH_CORP_ALGORITHMS=none"),
		"name who may use the server":                                         with(corp, "SLONISKO_MCP_AUTH_CORP_ALLOW_GROUPS"),
		"users or groups are named as well":                                   with(corp, "SLONISKO_MCP_AUTH_CORP_ALLOW_ALL=true"),
		`"yes" is neither true nor false`:                                     with(corp, "SLONISKO_MCP_AUTH_CORP_ALLOW_ALL=yes"),
		"SLONISKO_MCP_AUTH_CORP_AUDIANCE: unknown setting":                    with(corp, "SLONISKO_MCP_AUTH_CORP_AUDIANCE=x"),
		`SLONISKO_MCP_AUTH does not name "other"`:                             with(corp, "SLONISKO_MCP_AUTH_OTHER_TYPE=oidc"),
		`SLONISKO_MCP_AUTH does not name "token"`:                             with(corp, "SLONISKO_MCP_AUTH=corp"),
		"configured by SLONISKO_MCP_TOKENS":                                   with(corp, "SLONISKO_MCP_AUTH_TOKEN_TYPE=oidc"),
		`"corp" is named twice`:                                               with(corp, "SLONISKO_MCP_AUTH=corp,token,corp"),
		`"Corp" is not an authenticator name`:                                 with(corp, "SLONISKO_MCP_AUTH=token,Corp"),
		"SLONISKO_MCP_PUBLIC_URL: required":                                   with(corp, "SLONISKO_MCP_PUBLIC_URL"),
		"SLONISKO_MCP_PUBLIC_URL: \"mcp.example.com\" is not an absolute URL": with(corp, "SLONISKO_MCP_PUBLIC_URL=mcp.example.com"),
		"but authentication is configured":                                    with(corp, "SLONISKO_MCP_AUTH=none", "SLONISKO_MCP_LISTEN=127.0.0.1:8080", "SLONISKO_MCP_TOKENS"),
		"the stdio transport takes no authentication":                         with(corp, "SLONISKO_MCP_TRANSPORT=stdio", "SLONISKO_MCP_AUTH", "SLONISKO_MCP_TOKENS"),
	}
	for want, env := range cases {
		t.Run(want, func(t *testing.T) {
			mustFail(t, want, env...)
		})
	}
}
