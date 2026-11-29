// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package httpserver serves MCP over plain HTTP, for a team. TLS is left to
// whatever stands in front: a load balancer, an ingress or a reverse proxy.
package httpserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pvanek/slonisko-mcp/internal/authn"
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

// Options are what Handler needs besides the MCP server.
type Options struct {
	// Authenticator, when there is one, must know every request's token,
	// and Policy allow its caller.
	Authenticator authn.Authenticator
	Policy        authn.Policy
	// PublicURL is the server's address as clients see it; with an
	// authenticator that has an authorization server, it is advertised as
	// an OAuth protected resource.
	PublicURL string
	// Log is for our logs, SDKLog for the SDK's.
	Log, SDKLog *slog.Logger
}

// Handler serves server's MCP at MCPPath, behind the authentication opts
// asks for, the health check at HealthPath and, when clients can be sent to
// sign in somewhere, the protected resource metadata that tells them where.
func Handler(server *mcp.Server, opts Options) (http.Handler, error) {
	var handler http.Handler = mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			// No session state: any instance can answer any request, so
			// the server scales out behind a load balancer as it is.
			Stateless: true,
			// Plain JSON rather than an event stream: no tool here
			// streams, and proxies handle JSON better.
			JSONResponse: true,
			Logger:       opts.SDKLog,
		})

	mux := http.NewServeMux()
	var meta *resourceMetadata
	if as, ok := authn.FirstAuthorizationServer(opts.Authenticator); ok {
		var err error
		if meta, err = newResourceMetadata(opts.PublicURL, as); err != nil {
			return nil, err
		}
		meta.register(mux)
	}

	if opts.Authenticator != nil {
		handler = auth.RequireBearerToken(identityVerifier, &auth.RequireBearerTokenOptions{
			// Static tokens have no expiry; revoking one is removing it
			// from the configuration. Tokens that expire say when.
			AllowMissingExpiration: true,
		})(handler)
		handler = requireIdentity(opts.Authenticator, opts.Policy, meta, opts.Log)(handler)
	}

	mux.Handle(MCPPath, limitBody(handler))
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux, nil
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
