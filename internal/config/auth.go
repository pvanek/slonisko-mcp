// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// AuthType is a kind of authenticator.
type AuthType string

const (
	// AuthTypeToken is static bearer tokens, from SLONISKO_MCP_TOKENS and
	// SLONISKO_MCP_TOKENS_FILE. It is always named "token".
	AuthTypeToken AuthType = "token"
	// AuthTypeOIDC is JWT access tokens of an OpenID Connect provider:
	// Microsoft Entra ID, Keycloak, Okta, Auth0 and the like.
	AuthTypeOIDC AuthType = "oidc"
)

// AuthNone as SLONISKO_MCP_AUTH switches authentication off.
const AuthNone = "none"

// Authenticator is one way of telling who an HTTP caller is. Each but the
// token one is configured by SLONISKO_MCP_AUTH_<NAME>_* variables.
type Authenticator struct {
	Name  string
	Type  AuthType
	OIDC  OIDC
	Allow Allow
}

// OIDC configures an AuthTypeOIDC authenticator.
type OIDC struct {
	// Issuer is the provider's issuer URL; its discovery document is at
	// Issuer/.well-known/openid-configuration.
	Issuer string
	// Audiences are the values a token's audience claim may have: this
	// server's identifiers at the provider. One must match.
	Audiences []string
	// AudienceClaim names the audience claim: aud, but client_id for
	// providers whose access tokens have none, as Cognito's.
	AudienceClaim string
	// UserClaim names the claim with the user's name for logs and rules,
	// GroupsClaim the one with the user's groups or roles. Either may be a
	// path into nested claims, as realm_access.roles.
	UserClaim   string
	GroupsClaim string
	// Algorithms are the signature algorithms accepted.
	Algorithms []string
	// Scopes are what clients are told to ask for, in the server's OAuth
	// metadata.
	Scopes []string
	// RequiredScopes must all be in a token's scp or scope claim. Access
	// tokens carry their scopes; ID tokens, which may share an audience
	// with them, carry none, so this is what tells the two apart. The
	// values are as tokens have them, which need not be as clients ask
	// for them: Entra issues mcp.access for api://…/mcp.access.
	RequiredScopes []string
}

// Allow is who of those an authenticator vouches for may use the server.
type Allow struct {
	Users    []string
	Groups   []string
	Everyone bool
}

const (
	authVarPrefix = Prefix + "AUTH_"
	tokenName     = "token"
)

var (
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	// No HS*: a shared secret has no place in checking a provider's tokens,
	// and accepting it is how a public key ends up used as one.
	asymmetricAlgorithms = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}
)

// oidcSettings are the SLONISKO_MCP_AUTH_<NAME>_ settings an OIDC
// authenticator takes.
var oidcSettings = map[string]bool{
	"TYPE": true, "ISSUER": true, "AUDIENCE": true, "AUDIENCE_CLAIM": true,
	"USER_CLAIM": true, "GROUPS_CLAIM": true,
	"ALGORITHMS": true, "SCOPES": true, "REQUIRE_SCOPE": true,
	"ALLOW_USERS": true, "ALLOW_GROUPS": true, "ALLOW_ALL": true,
}

// loadAuth reads SLONISKO_MCP_AUTH, the token variables, and the variables
// of each authenticator named. vars holds the latter, by upper-case name and
// setting.
func loadAuth(cfg *Config, env map[string]string, vars map[string]map[string]string,
	readFile func(string) ([]byte, error)) []error {
	var errs []error

	var tokenSpecs []string
	if s := env[envTokens]; s != "" {
		tokenSpecs = append(tokenSpecs, strings.Split(s, ",")...)
	}
	if path := env[envTokensFile]; path != "" {
		lines, err := readTokensFile(path, readFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envTokensFile, err))
		}
		tokenSpecs = append(tokenSpecs, lines...)
	}
	cfg.PublicURL = strings.TrimSuffix(env[envPublicURL], "/")

	if cfg.Transport == TransportStdio {
		// Whoever can start the process already has everything it would
		// protect, so authentication there is a misunderstanding.
		if (env[envAuth] != "" && env[envAuth] != AuthNone) || len(tokenSpecs) > 0 || len(vars) > 0 {
			errs = append(errs, fmt.Errorf("%s: the stdio transport takes no authentication", envAuth))
		}
		return errs
	}

	setting := orDefault(env[envAuth], tokenName)
	if setting == AuthNone {
		if !isLoopback(cfg.Listen) {
			errs = append(errs, fmt.Errorf("%s=%s is only allowed when %s is a loopback address, not %q",
				envAuth, AuthNone, envListen, cfg.Listen))
		}
		if len(tokenSpecs) > 0 || len(vars) > 0 {
			errs = append(errs, fmt.Errorf("%s=%s, but authentication is configured", envAuth, AuthNone))
		}
		return errs
	}

	var names []string
	for _, n := range strings.Split(setting, ",") {
		n = strings.TrimSpace(n)
		switch {
		case !namePattern.MatchString(n):
			errs = append(errs, fmt.Errorf("%s: %q is not an authenticator name (lower-case letters and digits)", envAuth, n))
		case slices.Contains(names, n):
			errs = append(errs, fmt.Errorf("%s: %q is named twice", envAuth, n))
		default:
			names = append(names, n)
		}
	}

	for _, name := range names {
		upper := strings.ToUpper(name)
		if name == tokenName {
			if len(vars[upper]) > 0 {
				errs = append(errs, fmt.Errorf("%s%s_*: the token authenticator is configured by %s and %s",
					authVarPrefix, upper, envTokens, envTokensFile))
			}
			cfg.Authenticators = append(cfg.Authenticators, Authenticator{Name: name, Type: AuthTypeToken})
			errs = append(errs, loadTokens(cfg, tokenSpecs)...)
			continue
		}
		a, aerrs := loadAuthenticator(name, vars[upper])
		errs = append(errs, aerrs...)
		cfg.Authenticators = append(cfg.Authenticators, a)
	}

	for upper, settings := range vars {
		if !slices.Contains(names, strings.ToLower(upper)) {
			for s := range settings {
				errs = append(errs, fmt.Errorf("%s%s_%s: %s does not name %q",
					authVarPrefix, upper, s, envAuth, strings.ToLower(upper)))
			}
		}
	}
	if len(tokenSpecs) > 0 && !slices.Contains(names, tokenName) {
		errs = append(errs, fmt.Errorf("tokens are configured, but %s does not name %q", envAuth, tokenName))
	}

	if slices.ContainsFunc(cfg.Authenticators, func(a Authenticator) bool { return a.Type == AuthTypeOIDC }) {
		if err := checkURL(cfg.PublicURL); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w; it is required with an OIDC authenticator, "+
				"as the address clients reach the server by", envPublicURL, err))
		}
	}
	return errs
}

func loadTokens(cfg *Config, specs []string) []error {
	var errs []error
	cfg.Tokens = map[string]string{}
	for _, spec := range specs {
		user, hash, err := parseToken(spec)
		if err != nil {
			errs = append(errs, fmt.Errorf("token %q: %w", redactToken(spec), err))
			continue
		}
		if other, dup := cfg.Tokens[hash]; dup {
			errs = append(errs, fmt.Errorf("token of %q: same hash as %q's", user, other))
			continue
		}
		cfg.Tokens[hash] = user
	}
	if len(cfg.Tokens) == 0 && len(errs) == 0 {
		errs = append(errs, fmt.Errorf("the token authenticator needs %s or %s", envTokens, envTokensFile))
	}
	return errs
}

func loadAuthenticator(name string, settings map[string]string) (Authenticator, []error) {
	a := Authenticator{Name: name, Type: AuthType(settings["TYPE"])}
	v := func(s string) string { return authVarPrefix + strings.ToUpper(name) + "_" + s }
	var errs []error

	switch a.Type {
	case AuthTypeOIDC:
	case "":
		return a, []error{fmt.Errorf("%s: required", v("TYPE"))}
	default:
		return a, []error{fmt.Errorf("%s: %q is not a type of authenticator (%s)", v("TYPE"), a.Type, AuthTypeOIDC)}
	}

	for s := range settings {
		if !oidcSettings[s] {
			errs = append(errs, fmt.Errorf("%s: unknown setting", v(s)))
		}
	}

	o := &a.OIDC
	// Exactly as given: issuers are compared as strings, and some, Auth0's
	// among them, end in a slash.
	o.Issuer = settings["ISSUER"]
	if err := checkURL(o.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", v("ISSUER"), err))
	}
	o.Audiences = list(settings["AUDIENCE"])
	if len(o.Audiences) == 0 {
		errs = append(errs, fmt.Errorf("%s: required: the token's aud must name this server, "+
			"or a token issued for any other application would do", v("AUDIENCE")))
	}
	o.AudienceClaim = orDefault(settings["AUDIENCE_CLAIM"], "aud")
	o.UserClaim = orDefault(settings["USER_CLAIM"], "preferred_username")
	o.GroupsClaim = orDefault(settings["GROUPS_CLAIM"], "groups")
	o.Algorithms = list(orDefault(settings["ALGORITHMS"], "RS256"))
	for _, alg := range o.Algorithms {
		if !slices.Contains(asymmetricAlgorithms, alg) {
			errs = append(errs, fmt.Errorf("%s: %q is not allowed; use one of %s",
				v("ALGORITHMS"), alg, strings.Join(asymmetricAlgorithms, ", ")))
		}
	}
	o.Scopes = strings.Fields(strings.ReplaceAll(settings["SCOPES"], ",", " "))
	o.RequiredScopes = strings.Fields(strings.ReplaceAll(settings["REQUIRE_SCOPE"], ",", " "))

	a.Allow.Users = list(settings["ALLOW_USERS"])
	a.Allow.Groups = list(settings["ALLOW_GROUPS"])
	switch settings["ALLOW_ALL"] {
	case "", "false":
	case "true":
		a.Allow.Everyone = true
	default:
		errs = append(errs, fmt.Errorf("%s: %q is neither true nor false", v("ALLOW_ALL"), settings["ALLOW_ALL"]))
	}
	switch {
	case a.Allow.Everyone && (len(a.Allow.Users) > 0 || len(a.Allow.Groups) > 0):
		errs = append(errs, fmt.Errorf("%s=true, but users or groups are named as well", v("ALLOW_ALL")))
	case !a.Allow.Everyone && len(a.Allow.Users) == 0 && len(a.Allow.Groups) == 0:
		// A provider vouches for a whole organisation; letting all of it in
		// must be said, not happen by omission.
		errs = append(errs, fmt.Errorf("%s: name who may use the server with %s or %s, or set %s=true",
			name, v("ALLOW_USERS"), v("ALLOW_GROUPS"), v("ALLOW_ALL")))
	}
	return a, errs
}

// checkURL accepts an absolute https URL, or http to a loopback host, which
// is for development and tests.
func checkURL(s string) error {
	if s == "" {
		return fmt.Errorf("required")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", s)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(hostPort(u)):
	default:
		return fmt.Errorf("%q must be https", s)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q must have no query or fragment", s)
	}
	return nil
}

func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	return u.Host + ":80"
}

func list(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
