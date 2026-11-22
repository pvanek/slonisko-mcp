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
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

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

	// Never stdout: on the stdio transport it carries the protocol.
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	cfg, err := config.FromEnvironment()
	if err != nil {
		log.Error("configuration", "error", err)
		return 2
	}
	if cfg.Transport == config.TransportHTTP {
		// A hosted server's logs are read by machines.
		log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}

	database, err := db.Open(cfg)
	if err != nil {
		log.Error("configuration", "error", err)
		return 2
	}
	defer database.Close()

	server := mcp.NewServer(
		&mcp.Implementation{Name: "slonisko-mcp", Version: version.String()},
		&mcp.ServerOptions{Instructions: tools.Instructions, Logger: log},
	)
	tools.Register(server, database, cfg.Limits, log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("starting", "version", version.String(), "transport", cfg.Transport,
		"default_database", database.DefaultDatabase(), "auth", cfg.Auth)
	switch cfg.Transport {
	case config.TransportHTTP:
		err = httpserver.Serve(ctx, cfg, httpserver.Handler(server, cfg, log), log)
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
