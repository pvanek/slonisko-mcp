// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package config reads the server's configuration from SLONISKO_MCP_*
// environment variables and refuses any that would leave it unsafe.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Prefix is the prefix of every environment variable the server reads.
const Prefix = "SLONISKO_MCP_"

// Transport is how MCP clients talk to the server.
type Transport string

const (
	TransportStdio Transport = "stdio"
	TransportHTTP  Transport = "http"
)

// Config is the whole configuration of one server instance. It serves every
// database on one PostgreSQL server that its role may connect to.
type Config struct {
	Transport Transport
	// Listen is the host:port the HTTP transport listens on.
	Listen string
	// DatabaseURL is a libpq connection string or URL. Its database is the
	// one the server connects to first and the default for tools; other
	// databases are reached with the same settings and only the database
	// name changed. It holds a password, so it is never logged.
	DatabaseURL string
	// MaxConnections caps the connections open at once, to all databases
	// together, so that touching many databases cannot exhaust the server.
	MaxConnections int
	// QueryComment goes, as /* QueryComment */, before every statement the
	// server sends, so they can be told apart in pg_stat_activity, the
	// server's log and pg_stat_statements. Empty means the connection's
	// application_name.
	QueryComment string

	// Authenticators are asked in this order who an HTTP caller is; with
	// none, HTTP is open, which only a loopback address allows.
	Authenticators []Authenticator
	// Tokens maps the hex SHA-256 of a bearer token to the user it belongs
	// to, for the token authenticator. Only hashes are configured, so a
	// leaked configuration does not leak working tokens.
	Tokens map[string]string
	// PublicURL is the server's address as its clients see it, behind
	// whatever terminates TLS: what OAuth metadata names it by.
	PublicURL string

	Limits Limits
}

// Limits bound what a single query may cost the server. None of them can be
// switched off: a zero or negative value is a configuration error.
type Limits struct {
	StatementTimeout time.Duration
	MaxRows          int
	MaxBytes         int64
	// MaxCost is the highest planner total cost a query may have to be run.
	MaxCost float64
}

// DefaultLimits are what a query gets when the configuration says nothing.
var DefaultLimits = Limits{
	StatementTimeout: 30 * time.Second,
	MaxRows:          1000,
	MaxBytes:         1 << 20,
	MaxCost:          1e6,
}

const (
	defaultListen         = "127.0.0.1:8080"
	defaultMaxConnections = 5
)

const (
	envTransport        = Prefix + "TRANSPORT"
	envListen           = Prefix + "LISTEN"
	envDatabaseURL      = Prefix + "DB_URL"
	envMaxConnections   = Prefix + "MAX_CONNECTIONS"
	envAuth             = Prefix + "AUTH"
	envTokens           = Prefix + "TOKENS"
	envTokensFile       = Prefix + "TOKENS_FILE"
	envPublicURL        = Prefix + "PUBLIC_URL"
	envQueryComment     = Prefix + "QUERY_COMMENT"
	envStatementTimeout = Prefix + "STATEMENT_TIMEOUT"
	envMaxRows          = Prefix + "MAX_ROWS"
	envMaxBytes         = Prefix + "MAX_BYTES"
	envMaxCost          = Prefix + "MAX_COST"
)

var known = map[string]bool{
	envTransport: true, envListen: true, envDatabaseURL: true, envMaxConnections: true, envAuth: true,
	envTokens: true, envTokensFile: true, envPublicURL: true, envQueryComment: true, envStatementTimeout: true,
	envMaxRows: true, envMaxBytes: true, envMaxCost: true,
}

// FromEnvironment reads the configuration from the process environment.
func FromEnvironment() (Config, error) {
	return Load(os.Environ(), os.ReadFile)
}

// Load reads the configuration from environ, a list of KEY=value entries as
// os.Environ returns them; readFile reads SLONISKO_MCP_TOKENS_FILE. All
// problems are reported together, so a deployment is fixed in one go.
func Load(environ []string, readFile func(string) ([]byte, error)) (Config, error) {
	env := map[string]string{}
	authVars := map[string]map[string]string{}
	var errs []error
	for _, kv := range environ {
		key, value, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(key, Prefix) {
			continue
		}
		// An authenticator's own variables; which are known depends on
		// its type, so loadAuth checks them.
		if rest, ok := strings.CutPrefix(key, authVarPrefix); ok {
			name, setting, _ := strings.Cut(rest, "_")
			if authVars[name] == nil {
				authVars[name] = map[string]string{}
			}
			authVars[name][setting] = value
			continue
		}
		// A misspelt limit would otherwise be ignored and its default used
		// without anyone noticing.
		if !known[key] {
			errs = append(errs, fmt.Errorf("%s: unknown variable", key))
			continue
		}
		env[key] = value
	}

	cfg := Config{
		Transport:      Transport(orDefault(env[envTransport], string(TransportStdio))),
		Listen:         orDefault(env[envListen], defaultListen),
		DatabaseURL:    env[envDatabaseURL],
		MaxConnections: defaultMaxConnections,
		Limits:         DefaultLimits,
	}

	switch cfg.Transport {
	case TransportStdio, TransportHTTP:
	default:
		errs = append(errs, fmt.Errorf("%s: %q is neither %q nor %q",
			envTransport, cfg.Transport, TransportStdio, TransportHTTP))
	}

	if cfg.DatabaseURL == "" {
		errs = append(errs, fmt.Errorf("%s: required", envDatabaseURL))
	}

	if s := env[envMaxConnections]; s != "" {
		n, err := strconv.Atoi(s)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %q is not a whole number", envMaxConnections, s))
		case n <= 0:
			errs = append(errs, fmt.Errorf("%s: must be positive", envMaxConnections))
		default:
			cfg.MaxConnections = n
		}
	}

	if s := env[envQueryComment]; s != "" {
		if err := CheckQueryComment(s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envQueryComment, err))
		} else {
			cfg.QueryComment = s
		}
	}

	errs = append(errs, loadAuth(&cfg, env, authVars, readFile)...)
	errs = append(errs, loadLimits(&cfg.Limits, env)...)

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

var (
	userPattern = regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`)
	hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// parseToken parses "user:sha256hex".
func parseToken(spec string) (user, hash string, err error) {
	user, hash, ok := strings.Cut(strings.TrimSpace(spec), ":")
	if !ok {
		return "", "", errors.New("expected user:sha256")
	}
	if !userPattern.MatchString(user) {
		return "", "", fmt.Errorf("user %q: only letters, digits and _.@- are allowed", user)
	}
	hash = strings.ToLower(hash)
	if !hashPattern.MatchString(hash) {
		return "", "", errors.New("not a hex SHA-256 (64 hex digits); configure the hash, not the token")
	}
	return user, hash, nil
}

// redactToken keeps the user part of a malformed token entry for the error
// message: if someone pasted a raw token there, it must not end up in logs.
func redactToken(spec string) string {
	user, _, ok := strings.Cut(strings.TrimSpace(spec), ":")
	if !ok {
		return "…"
	}
	return user + ":…"
}

// readTokensFile reads one user:sha256 per line; blank lines and lines
// starting with # are skipped.
func readTokensFile(path string, readFile func(string) ([]byte, error)) ([]string, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	var specs []string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		specs = append(specs, line)
	}
	return specs, scanner.Err()
}

func loadLimits(l *Limits, env map[string]string) []error {
	var errs []error

	if s := env[envStatementTimeout]; s != "" {
		d, err := time.ParseDuration(s)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", envStatementTimeout, err))
		case d < time.Millisecond:
			// PostgreSQL counts in milliseconds and takes 0 as "no timeout".
			errs = append(errs, fmt.Errorf("%s: %s is below 1ms", envStatementTimeout, s))
		default:
			l.StatementTimeout = d
		}
	}

	if s := env[envMaxRows]; s != "" {
		n, err := strconv.Atoi(s)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %q is not a whole number", envMaxRows, s))
		case n <= 0:
			errs = append(errs, fmt.Errorf("%s: must be positive", envMaxRows))
		default:
			l.MaxRows = n
		}
	}

	if s := env[envMaxBytes]; s != "" {
		n, err := parseBytes(s)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", envMaxBytes, err))
		case n <= 0:
			errs = append(errs, fmt.Errorf("%s: must be positive", envMaxBytes))
		default:
			l.MaxBytes = n
		}
	}

	if s := env[envMaxCost]; s != "" {
		f, err := strconv.ParseFloat(s, 64)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %q is not a number", envMaxCost, s))
		case !(f > 0) || f > 1e300:
			errs = append(errs, fmt.Errorf("%s: must be a positive finite number", envMaxCost))
		default:
			l.MaxCost = f
		}
	}

	return errs
}

var byteUnits = map[string]int64{
	"": 1, "B": 1,
	"KB": 1000, "MB": 1000 * 1000, "GB": 1000 * 1000 * 1000,
	"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30,
}

// parseBytes parses a byte count like 1048576, 512KiB or 1MB.
func parseBytes(s string) (int64, error) {
	i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') })
	if i == -1 {
		i = len(s)
	}
	digits, unit := s[:i], strings.TrimSpace(s[i:])
	multiplier, ok := byteUnits[unit]
	if digits == "" || !ok {
		units := make([]string, 0, len(byteUnits))
		for u := range byteUnits {
			if u != "" {
				units = append(units, u)
			}
		}
		sort.Strings(units)
		return 0, fmt.Errorf("%q is not a byte count (a whole number, optionally with %s)",
			s, strings.Join(units, ", "))
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n > (1<<62)/multiplier {
		return 0, fmt.Errorf("%q is out of range", s)
	}
	return n * multiplier, nil
}

func isLoopback(hostPort string) bool {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// maxQueryComment bounds the comment: it goes with every statement.
const maxQueryComment = 200

// CheckQueryComment accepts text that can sit inside a /* … */ comment
// without ending it: no */, and no /* either, as PostgreSQL nests block
// comments and one more opening would swallow the statement after it. No
// control characters, so a statement stays one line in a log.
func CheckQueryComment(s string) error {
	switch {
	case strings.Contains(s, "*/") || strings.Contains(s, "/*"):
		return errors.New("must not contain */ or /*")
	case strings.ContainsFunc(s, unicode.IsControl):
		return errors.New("must not contain control characters")
	case len(s) > maxQueryComment:
		return fmt.Errorf("longer than %d bytes", maxQueryComment)
	}
	return nil
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
