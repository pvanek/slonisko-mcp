// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/pvanek/slonisko-mcp/internal/config"
	"github.com/pvanek/slonisko-mcp/internal/policy"
)

func TestOpenRejectsBadURL(t *testing.T) {
	_, err := Open(config.Config{DatabaseURL: "postgres://u:hunter2@host:notaport/app", MaxConnections: 1})
	if err == nil {
		t.Fatal("Open succeeded")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error leaks the password: %v", err)
	}
}

func TestDatabasesListsOnlyReachableOnes(t *testing.T) {
	d := openTest(t, nil)
	got, err := d.Databases(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	// secret: no CONNECT; closed: no connections; template0/1: templates.
	want := []string{"app", "other", "postgres"}
	if !slices.Equal(got, want) {
		t.Errorf("Databases = %v, want %v", got, want)
	}
}

func TestResolve(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)

	for in, want := range map[string]string{"": "app", "app": "app", "other": "other"} {
		got, err := d.resolve(ctx, in)
		if err != nil || got != want {
			t.Errorf("resolve(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	for _, name := range []string{"secret", "closed", "template1", "nonexistent"} {
		_, err := d.resolve(ctx, name)
		var r *policy.Rejection
		if !errors.As(err, &r) || !strings.Contains(r.Hint, "list_databases") {
			t.Errorf("resolve(%q) = %v, want a rejection pointing at list_databases", name, err)
		}
	}
}

// The server names its connections unless the configuration does, through
// the URL or libpq's PGAPPNAME.
func TestApplicationName(t *testing.T) {
	for env, want := range map[string]string{"": applicationName, "nightly-report": "nightly-report"} {
		t.Run("PGAPPNAME="+env, func(t *testing.T) {
			t.Setenv("PGAPPNAME", env)
			d := openTest(t, nil)
			ctx := testContext(t)
			var name string
			err := d.withConn(ctx, "other", func(conn *pgx.Conn) error {
				return conn.QueryRow(ctx, "SELECT current_setting('application_name')").Scan(&name)
			})
			if err != nil {
				t.Fatal(err)
			}
			if name != want {
				t.Errorf("application_name = %q, want %q", name, want)
			}
		})
	}
}
