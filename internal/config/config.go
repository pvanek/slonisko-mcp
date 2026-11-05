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
)

// Prefix is the prefix of every environment variable the server reads.
const Prefix = "SLONISKO_MCP_"

// Transport is how MCP clients talk to the server.
type Transport string

const (
	TransportStdio Transport = "stdio"
	TransportHTTP  Transport = "http"
)

// AuthMode is how HTTP clients prove who they are.
type AuthMode string

const (
	AuthNone  AuthMode = "none"
	AuthToken AuthMode = "token"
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

	Auth AuthMode
	// Tokens maps the hex SHA-256 of a bearer token to the user it belongs
	// to. Only hashes are configured, so a leaked configuration does not
	// leak working tokens.
	Tokens map[string]string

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
	envStatementTimeout = Prefix + "STATEMENT_TIMEOUT"
	envMaxRows          = Prefix + "MAX_ROWS"
	envMaxBytes         = Prefix + "MAX_BYTES"
	envMaxCost          = Prefix + "MAX_COST"
)

var known = map[string]bool{
	envTransport: true, envListen: true, envDatabaseURL: true, envMaxConnections: true, envAuth: true,
	envTokens: true, envTokensFile: true, envStatementTimeout: true,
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
	var errs []error
	for _, kv := range environ {
		key, value, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(key, Prefix) {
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

	errs = append(errs, loadAuth(&cfg, env, readFile)...)
	errs = append(errs, loadLimits(&cfg.Limits, env)...)

	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func loadAuth(cfg *Config, env map[string]string, readFile func(string) ([]byte, error)) []error {
	var errs []error

	defaultAuth := AuthNone
	if cfg.Transport == TransportHTTP {
		defaultAuth = AuthToken
	}
	cfg.Auth = AuthMode(orDefault(env[envAuth], string(defaultAuth)))

	switch cfg.Auth {
	case AuthNone, AuthToken:
	default:
		return append(errs, fmt.Errorf("%s: %q is neither %q nor %q",
			envAuth, cfg.Auth, AuthNone, AuthToken))
	}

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

	if cfg.Transport == TransportStdio {
		// Whoever can start the process already has everything it would
		// protect, so tokens there are a misunderstanding worth reporting.
		if cfg.Auth != AuthNone || len(tokenSpecs) > 0 {
			errs = append(errs, fmt.Errorf("%s: the stdio transport takes no authentication", envAuth))
		}
		return errs
	}

	if cfg.Auth == AuthNone {
		if !isLoopback(cfg.Listen) {
			errs = append(errs, fmt.Errorf("%s=%s is only allowed when %s is a loopback address, not %q",
				envAuth, AuthNone, envListen, cfg.Listen))
		}
		if len(tokenSpecs) > 0 {
			errs = append(errs, fmt.Errorf("%s=%s, but tokens are configured", envAuth, AuthNone))
		}
		return errs
	}

	cfg.Tokens = map[string]string{}
	for _, spec := range tokenSpecs {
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
		errs = append(errs, fmt.Errorf("%s=%s needs %s or %s", envAuth, AuthToken, envTokens, envTokensFile))
	}
	return errs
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

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
