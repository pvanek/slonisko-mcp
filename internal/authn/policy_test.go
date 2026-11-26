// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package authn

import (
	"errors"
	"testing"
)

func TestPolicy(t *testing.T) {
	p := Policy{
		"corp": {Users: []string{"Boss@Corp.example"}, Groups: []string{"mcp.user"}},
		"open": {},
	}
	cases := []struct {
		id    Identity
		allow bool
	}{
		{Identity{Provider: "corp", User: "boss@corp.example"}, true},
		{Identity{Provider: "corp", User: "dev@corp.example", Groups: []string{"staff", "mcp.user"}}, true},
		{Identity{Provider: "corp", User: "dev@corp.example", Groups: []string{"staff", "MCP.user"}}, false},
		{Identity{Provider: "corp", User: "intern@corp.example"}, false},
		{Identity{Provider: "open", User: "anyone"}, true},
		{Identity{Provider: "token", User: "alice"}, true},
	}
	for _, c := range cases {
		err := p.Allow(&c.id)
		if c.allow && err != nil {
			t.Errorf("%s %v: %v", c.id.Name(), c.id.Groups, err)
		}
		if !c.allow && !errors.Is(err, ErrForbidden) {
			t.Errorf("%s %v: %v, want ErrForbidden", c.id.Name(), c.id.Groups, err)
		}
	}
}

func TestIdentityName(t *testing.T) {
	if n := (&Identity{Provider: "token", User: "alice"}).Name(); n != "token:alice" {
		t.Errorf("Name = %q", n)
	}
}
