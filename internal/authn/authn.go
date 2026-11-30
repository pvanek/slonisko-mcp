// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package authn tells who is calling, from a bearer token. Each way of
// knowing, static tokens or an identity provider, is an Authenticator; a
// Chain asks them in turn. What a caller may then do is decided elsewhere,
// the same way whoever vouched for them.
package authn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

// Identity is who a token belongs to.
type Identity struct {
	// Provider is the name of the authenticator that knew the token.
	Provider string
	// Subject is the provider's stable identifier for the user.
	Subject string
	// User is the name to show and log.
	User  string
	Email string
	// Groups are the groups or roles the provider says the user has.
	Groups []string
	// Scopes are those the token was issued with.
	Scopes []string
	// Expires is when the token stops being valid; zero for never.
	Expires time.Time
}

var (
	// ErrNotMine is what an Authenticator returns for a token it does not
	// recognise at all, so that the next one in a Chain may try.
	ErrNotMine = errors.New("not a token of this authenticator")
	// ErrInvalid is a token that is recognised but not valid: expired,
	// badly signed, or nobody's.
	ErrInvalid = errors.New("invalid token")
	// ErrInsufficientScope is a valid token without a scope this server
	// requires: an ID token, or an access token got for something else.
	ErrInsufficientScope = errors.New("insufficient scope")
)

// Authenticator knows tokens of one kind.
type Authenticator interface {
	Name() string
	// Authenticate returns the token's identity, ErrNotMine for a token
	// of another kind, an error wrapping ErrInvalid for one that is not
	// valid, or another error when it could not tell, e.g. because its
	// identity provider is unreachable.
	Authenticate(ctx context.Context, token string) (*Identity, error)
}

// Chain asks its authenticators in order; the first that recognises a
// token decides.
type Chain []Authenticator

func (c Chain) Name() string { return "chain" }

func (c Chain) Authenticate(ctx context.Context, token string) (*Identity, error) {
	for _, a := range c {
		id, err := a.Authenticate(ctx, token)
		if errors.Is(err, ErrNotMine) {
			continue
		}
		return id, err
	}
	return nil, ErrInvalid
}

// FromConfig builds the chain and the policy cfg asks for: no Authenticator
// when authentication is off.
func FromConfig(cfg config.Config) (Authenticator, Policy, error) {
	if len(cfg.Authenticators) == 0 {
		return nil, nil, nil
	}
	var chain Chain
	policy := Policy{}
	for _, a := range cfg.Authenticators {
		switch a.Type {
		case config.AuthTypeToken:
			chain = append(chain, StaticTokens{Hashes: cfg.Tokens})
		case config.AuthTypeOIDC:
			chain = append(chain, NewOIDC(a.Name, a.OIDC))
		default:
			return nil, nil, fmt.Errorf("authenticator %s: type %s is not implemented yet", a.Name, a.Type)
		}
		if !a.Allow.Everyone && (len(a.Allow.Users) > 0 || len(a.Allow.Groups) > 0) {
			policy[a.Name] = Rule{Users: a.Allow.Users, Groups: a.Allow.Groups}
		}
	}
	return chain, policy, nil
}

// AuthorizationServer is an authenticator whose users sign in at an OAuth
// authorization server, one that clients can be sent to for a token.
type AuthorizationServer interface {
	Authenticator
	Issuer() string
	Scopes() []string
}

// FirstAuthorizationServer finds the authorization server to advertise to
// clients: the first in a chain. Clients take one, so the others of a chain
// can only be used with tokens got some other way.
func FirstAuthorizationServer(a Authenticator) (AuthorizationServer, bool) {
	if chain, ok := a.(Chain); ok {
		for _, link := range chain {
			if as, ok := FirstAuthorizationServer(link); ok {
				return as, true
			}
		}
		return nil, false
	}
	as, ok := a.(AuthorizationServer)
	return as, ok
}
