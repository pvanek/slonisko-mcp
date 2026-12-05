// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
)

const (
	dbURL     = "postgres://mcp@db/app"
	aliceHash = "2bd806c97f0e00af1a1fc3328fa763a9269723c8db8fac4f93af71db186d6e90"
	bobHash   = "81b637d8fcd2c6da6359e6963113a1170de795e4b725b84d1e0b4cfd9ec58ce9"
)

func noFiles(string) ([]byte, error) { return nil, fs.ErrNotExist }

func load(t *testing.T, env ...string) (Config, error) {
	t.Helper()
	return Load(env, noFiles)
}

func mustLoad(t *testing.T, env ...string) Config {
	t.Helper()
	cfg, err := load(t, env...)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

func mustFail(t *testing.T, want string, env ...string) {
	t.Helper()
	_, err := load(t, env...)
	if err == nil {
		t.Fatalf("Load succeeded, want an error containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("Load error %q does not contain %q", err, want)
	}
}

func TestDefaults(t *testing.T) {
	cfg := mustLoad(t, "SLONISKO_MCP_DB_URL="+dbURL, "HOME=/home/x", "PGHOST=elsewhere")

	if cfg.Transport != TransportStdio {
		t.Errorf("Transport = %q, want stdio", cfg.Transport)
	}
	if len(cfg.Authenticators) != 0 {
		t.Errorf("Authenticators = %v, want none", cfg.Authenticators)
	}
	if cfg.DatabaseURL != dbURL {
		t.Errorf("DatabaseURL = %q", cfg.DatabaseURL)
	}
	if cfg.MaxConnections != 5 {
		t.Errorf("MaxConnections = %d, want 5", cfg.MaxConnections)
	}
	if cfg.Limits != DefaultLimits {
		t.Errorf("Limits = %+v, want %+v", cfg.Limits, DefaultLimits)
	}
}

func TestDatabaseURLRequired(t *testing.T) {
	mustFail(t, "SLONISKO_MCP_DB_URL: required")
}

func TestUnknownVariableRejected(t *testing.T) {
	mustFail(t, "SLONISKO_MCP_MAX_ROW: unknown variable",
		"SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_MAX_ROW=10")
}

func TestAllErrorsReportedTogether(t *testing.T) {
	_, err := load(t, "SLONISKO_MCP_TRANSPORT=carrier-pigeon", "SLONISKO_MCP_MAX_ROWS=-1")
	for _, want := range []string{"TRANSPORT", "DB_URL", "MAX_ROWS"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not mention %s", err, want)
		}
	}
}

func TestStdioRejectsAuthentication(t *testing.T) {
	mustFail(t, "stdio transport takes no authentication",
		"SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_AUTH=token")
	mustFail(t, "stdio transport takes no authentication",
		"SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_TOKENS=alice:"+aliceHash)
}

func TestHTTPDefaultsToTokens(t *testing.T) {
	cfg := mustLoad(t,
		"SLONISKO_MCP_DB_URL="+dbURL,
		"SLONISKO_MCP_TRANSPORT=http",
		"SLONISKO_MCP_TOKENS=alice:"+aliceHash+", bob:"+strings.ToUpper(bobHash))

	if len(cfg.Authenticators) != 1 || cfg.Authenticators[0].Type != AuthTypeToken {
		t.Errorf("Authenticators = %v, want the token one", cfg.Authenticators)
	}
	if cfg.Listen != "127.0.0.1:8080" {
		t.Errorf("Listen = %q", cfg.Listen)
	}
	want := map[string]string{aliceHash: "alice", bobHash: "bob"}
	if len(cfg.Tokens) != len(want) {
		t.Fatalf("Tokens = %v, want %v", cfg.Tokens, want)
	}
	for h, u := range want {
		if cfg.Tokens[h] != u {
			t.Errorf("Tokens[%s] = %q, want %q", h, cfg.Tokens[h], u)
		}
	}
}

func TestHTTPTokenModeNeedsTokens(t *testing.T) {
	mustFail(t, "needs SLONISKO_MCP_TOKENS",
		"SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_TRANSPORT=http")
}

func TestNoAuthOnlyOnLoopback(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:8080", "localhost:9000", "[::1]:8080"} {
		mustLoad(t, "SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_TRANSPORT=http",
			"SLONISKO_MCP_AUTH=none", "SLONISKO_MCP_LISTEN="+listen)
	}
	for _, listen := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "10.0.0.5:8080", "nonsense"} {
		mustFail(t, "only allowed when SLONISKO_MCP_LISTEN is a loopback address",
			"SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_TRANSPORT=http",
			"SLONISKO_MCP_AUTH=none", "SLONISKO_MCP_LISTEN="+listen)
	}
}

func TestMalformedTokens(t *testing.T) {
	base := []string{"SLONISKO_MCP_DB_URL=" + dbURL, "SLONISKO_MCP_TRANSPORT=http"}
	cases := map[string]string{
		"no-colon":                 "expected user:sha256",
		"bad user!:" + aliceHash:   "only letters",
		"alice:short":              "not a hex SHA-256",
		"alice:s3cr3t-raw-token-x": "configure the hash",
	}
	for spec, want := range cases {
		t.Run(spec, func(t *testing.T) {
			_, err := load(t, append(base, "SLONISKO_MCP_TOKENS="+spec)...)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error %v, want %q", err, want)
			}
			if strings.Contains(spec, "raw-token") && strings.Contains(err.Error(), "raw-token") {
				t.Errorf("error leaks the token: %v", err)
			}
		})
	}
}

func TestDuplicateTokenHash(t *testing.T) {
	mustFail(t, "same hash",
		"SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_TRANSPORT=http",
		"SLONISKO_MCP_TOKENS=alice:"+aliceHash+",mallory:"+aliceHash)
}

func TestTokensFile(t *testing.T) {
	file := "# team tokens\n\nalice:" + aliceHash + "\n  bob:" + bobHash + "  \n"
	readFile := func(path string) ([]byte, error) {
		if path != "/run/secrets/tokens" {
			return nil, fs.ErrNotExist
		}
		return []byte(file), nil
	}
	cfg, err := Load([]string{
		"SLONISKO_MCP_DB_URL=" + dbURL,
		"SLONISKO_MCP_TRANSPORT=http",
		"SLONISKO_MCP_TOKENS_FILE=/run/secrets/tokens",
	}, readFile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tokens[aliceHash] != "alice" || cfg.Tokens[bobHash] != "bob" {
		t.Errorf("Tokens = %v", cfg.Tokens)
	}

	_, err = Load([]string{
		"SLONISKO_MCP_DB_URL=" + dbURL,
		"SLONISKO_MCP_TRANSPORT=http",
		"SLONISKO_MCP_TOKENS_FILE=/missing",
	}, readFile)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing tokens file: error %v", err)
	}
}

func TestLimits(t *testing.T) {
	cfg := mustLoad(t,
		"SLONISKO_MCP_DB_URL="+dbURL,
		"SLONISKO_MCP_STATEMENT_TIMEOUT=5s",
		"SLONISKO_MCP_MAX_ROWS=50",
		"SLONISKO_MCP_MAX_BYTES=512KiB",
		"SLONISKO_MCP_MAX_COST=2.5e4")
	want := Limits{StatementTimeout: 5 * time.Second, MaxRows: 50, MaxBytes: 512 << 10, MaxCost: 2.5e4}
	if cfg.Limits != want {
		t.Errorf("Limits = %+v, want %+v", cfg.Limits, want)
	}
}

func TestMaxConnections(t *testing.T) {
	cfg := mustLoad(t, "SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_MAX_CONNECTIONS=12")
	if cfg.MaxConnections != 12 {
		t.Errorf("MaxConnections = %d, want 12", cfg.MaxConnections)
	}
	mustFail(t, "must be positive", "SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_MAX_CONNECTIONS=0")
	mustFail(t, "not a whole number", "SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_MAX_CONNECTIONS=many")
}

func TestLimitsCannotBeDisabled(t *testing.T) {
	cases := map[string]string{
		"SLONISKO_MCP_STATEMENT_TIMEOUT=0":   "below 1ms",
		"SLONISKO_MCP_STATEMENT_TIMEOUT=-1s": "below 1ms",
		"SLONISKO_MCP_STATEMENT_TIMEOUT=10":  "missing unit",
		"SLONISKO_MCP_MAX_ROWS=0":            "must be positive",
		"SLONISKO_MCP_MAX_ROWS=lots":         "not a whole number",
		"SLONISKO_MCP_MAX_BYTES=0":           "must be positive",
		"SLONISKO_MCP_MAX_BYTES=1TB":         "not a byte count",
		"SLONISKO_MCP_MAX_BYTES=-5":          "not a byte count",
		"SLONISKO_MCP_MAX_COST=0":            "positive finite",
		"SLONISKO_MCP_MAX_COST=NaN":          "positive finite",
		"SLONISKO_MCP_MAX_COST=+Inf":         "positive finite",
	}
	for kv, want := range cases {
		t.Run(kv, func(t *testing.T) {
			mustFail(t, want, "SLONISKO_MCP_DB_URL="+dbURL, kv)
		})
	}
}

func TestParseBytes(t *testing.T) {
	cases := map[string]int64{
		"100": 100, "100B": 100, "2KB": 2000, "2KiB": 2048,
		"1MB": 1_000_000, "1MiB": 1 << 20, "3GiB": 3 << 30, "4 MiB": 4 << 20,
	}
	for in, want := range cases {
		got, err := parseBytes(in)
		if err != nil || got != want {
			t.Errorf("parseBytes(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := parseBytes("99999999999999999999GiB"); err == nil {
		t.Error("overflow not detected")
	}
}

func TestQueryComment(t *testing.T) {
	cfg := mustLoad(t, "SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_QUERY_COMMENT=product team agents")
	if cfg.QueryComment != "product team agents" {
		t.Errorf("QueryComment = %q", cfg.QueryComment)
	}
	if cfg := mustLoad(t, "SLONISKO_MCP_DB_URL="+dbURL); cfg.QueryComment != "" {
		t.Errorf("default QueryComment = %q, want empty for the application name", cfg.QueryComment)
	}
	for value, want := range map[string]string{
		"agents */ DROP TABLE orders; /*": "must not contain */ or /*",
		"nested /* comment":               "must not contain */ or /*",
		"two\nlines":                      "control characters",
		strings.Repeat("x", 201):          "longer than 200",
	} {
		mustFail(t, want, "SLONISKO_MCP_DB_URL="+dbURL, "SLONISKO_MCP_QUERY_COMMENT="+value)
	}
}
