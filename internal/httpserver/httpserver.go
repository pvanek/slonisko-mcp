// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package httpserver serves MCP over plain HTTP, for a team. TLS is left to
// whatever stands in front: a load balancer, an ingress or a reverse proxy.
package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

const (
	// MCPPath is where MCP is served.
	MCPPath = "/mcp"
	// HealthPath answers 200 while the process runs. It does not touch the
	// database: a database that is down is no reason to restart the server.
	HealthPath = "/healthz"

	// maxBodyBytes bounds a request; an MCP call with a long query is a few
	// kilobytes.
	maxBodyBytes = 1 << 20

	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	shutdownTimeout   = 30 * time.Second
)

// Handler serves server's MCP at MCPPath, behind the authentication cfg asks
// for, and the health check at HealthPath. log is for the SDK's own logs.
func Handler(server *mcp.Server, cfg config.Config, log *slog.Logger) http.Handler {
	var handler http.Handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			// No session state: any instance can answer any request, so
			// the server scales out behind a load balancer as it is.
			Stateless: true,
			// Plain JSON rather than an event stream: no tool here
			// streams, and proxies handle JSON better.
			JSONResponse: true,
			Logger:       log,
		})

	if cfg.Auth == config.AuthToken {
		handler = auth.RequireBearerToken(tokenVerifier(cfg.Tokens), &auth.RequireBearerTokenOptions{
			// Static tokens have no expiry; revoking one is removing it
			// from the configuration.
			AllowMissingExpiration: true,
		})(handler)
	}

	mux := http.NewServeMux()
	mux.Handle(MCPPath, limitBody(handler))
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// tokenVerifier knows a token by its SHA-256, which is all the configuration
// holds. Looking the hash up in a map leaks no timing worth having: an
// attacker learns about hashes of their own guesses, not about any token.
func tokenVerifier(tokens map[string]string) auth.TokenVerifier {
	return func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		sum := sha256.Sum256([]byte(token))
		user, ok := tokens[hex.EncodeToString(sum[:])]
		if !ok {
			return nil, fmt.Errorf("%w: unknown token", auth.ErrInvalidToken)
		}
		return &auth.TokenInfo{UserID: user}, nil
	}
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// Serve listens on cfg.Listen and serves handler until ctx ends, then lets
// the requests in progress finish.
func Serve(ctx context.Context, cfg config.Config, handler http.Handler, log *slog.Logger) error {
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	return serve(ctx, listener, handler, log)
}

func serve(ctx context.Context, listener net.Listener, handler http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		// No write timeout: a query may take up to twice the statement
		// timeout, and the database layer already bounds it.
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	done := make(chan error, 1)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		done <- srv.Shutdown(shutdownCtx)
	}()

	log.Info("serving on http", "address", listener.Addr().String(), "path", MCPPath)
	if err := srv.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-done
}
