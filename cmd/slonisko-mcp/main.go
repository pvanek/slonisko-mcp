// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Command slonisko-mcp is an MCP server for read-only access to PostgreSQL.
// It is configured by SLONISKO_MCP_* environment variables.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pvanek/slonisko-mcp/internal/authn"
	"github.com/pvanek/slonisko-mcp/internal/config"
	"github.com/pvanek/slonisko-mcp/internal/db"
	"github.com/pvanek/slonisko-mcp/internal/httpserver"
	"github.com/pvanek/slonisko-mcp/internal/tools"
	"github.com/pvanek/slonisko-mcp/internal/version"
)

func main() {
	os.Exit(run())
}

func run() int {
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("slonisko-mcp", version.String())
		return 0
	}

	log := newLogger(false, slog.LevelInfo)
	cfg, err := config.FromEnvironment()
	if err != nil {
		log.Error("configuration", "error", err)
		return 2
	}
	// A hosted server's logs are read by machines.
	jsonLogs := cfg.Transport == config.TransportHTTP
	log = newLogger(jsonLogs, slog.LevelInfo)
	// The SDK logs every connection at info, which on stateless HTTP is
	// every request, burying the one audit line each call is worth.
	sdkLog := newLogger(jsonLogs, slog.LevelWarn)

	database, err := db.Open(cfg)
	if err != nil {
		log.Error("configuration", "error", err)
		return 2
	}
	defer database.Close()

	server := mcp.NewServer(
		&mcp.Implementation{Name: "slonisko-mcp", Version: version.String()},
		&mcp.ServerOptions{Instructions: tools.Instructions, Logger: sdkLog},
	)
	tools.Register(server, database, cfg.Limits, log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("starting", "version", version.String(), "transport", cfg.Transport,
		"default_database", database.DefaultDatabase(), "auth", authNames(cfg))
	switch cfg.Transport {
	case config.TransportHTTP:
		var authenticator authn.Authenticator
		var policy authn.Policy
		authenticator, policy, err = authn.FromConfig(cfg)
		if err != nil {
			log.Error("configuration", "error", err)
			return 2
		}
		handler, herr := httpserver.Handler(server, httpserver.Options{
			Authenticator: authenticator, Policy: policy, PublicURL: cfg.PublicURL, Log: log, SDKLog: sdkLog,
		})
		if herr != nil {
			log.Error("configuration", "error", herr)
			return 2
		}
		err = httpserver.Serve(ctx, cfg, handler, log)
	default:
		err = server.Run(ctx, &mcp.StdioTransport{})
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("server", "error", err)
		return 1
	}
	log.Info("stopped")
	return 0
}

// newLogger logs to stderr, never stdout: on the stdio transport stdout
// carries the protocol.
func newLogger(json bool, level slog.Level) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	if json {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

// authNames lists the authenticators for the log, "none" when there are none.
func authNames(cfg config.Config) string {
	if len(cfg.Authenticators) == 0 {
		return config.AuthNone
	}
	var names []string
	for _, a := range cfg.Authenticators {
		names = append(names, a.Name)
	}
	return strings.Join(names, ",")
}
