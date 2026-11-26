// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package authn

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrForbidden is an identity that is known but not allowed in.
var ErrForbidden = errors.New("not allowed to use this server")

// Rule says who of those a provider vouches for may use the server: the
// users named, and the members of the groups named. A Rule naming nobody
// allows everyone the provider vouches for, which is right for static tokens,
// each configured for a person, and wrong for an identity provider with a
// whole company in it; the configuration insists on a rule there.
type Rule struct {
	Users  []string
	Groups []string
}

// Policy holds a Rule per provider, by the provider's name. A provider
// without a rule allows everyone it vouches for.
type Policy map[string]Rule

// Allow returns nil when id may use the server, or an error wrapping
// ErrForbidden that says why not.
func (p Policy) Allow(id *Identity) error {
	rule, ok := p[id.Provider]
	if !ok || (len(rule.Users) == 0 && len(rule.Groups) == 0) {
		return nil
	}
	// User names are often e-mail addresses, whose case means nothing.
	for _, u := range rule.Users {
		if strings.EqualFold(u, id.User) {
			return nil
		}
	}
	for _, g := range rule.Groups {
		if slices.Contains(id.Groups, g) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is neither a user nor in a group allowed here", ErrForbidden, id.Name())
}

// Name is the user qualified by the provider, e.g. token:alice: the same
// name from two providers is two people.
func (id *Identity) Name() string {
	return id.Provider + ":" + id.User
}
