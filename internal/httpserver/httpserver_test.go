// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pvanek/slonisko-mcp/internal/authn"
	"github.com/pvanek/slonisko-mcp/internal/config"
)

const aliceToken = "alice-secret-token"

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// testServer is an MCP server with one tool that tells who called it, which
// is what authentication has to get right.
func testServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	type out struct {
		User string `json:"user"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "whoami"},
		func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, out, error) {
			user := "nobody"
			if ti := req.Extra.TokenInfo; ti != nil {
				user = ti.UserID
			}
			return nil, out{User: user}, nil
		})
	return server
}

func tokenConfig() config.Config {
	return config.Config{
		Transport: config.TransportHTTP,
		Auth:      config.AuthToken,
		Tokens:    map[string]string{hashOf(aliceToken): "alice"},
	}
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// bearer adds a token to every request a client makes.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func connect(t *testing.T, url, token string) (*mcp.ClientSession, error) {
	t.Helper()
	httpClient := http.DefaultClient
	if token != "" {
		httpClient = &http.Client{Transport: bearer{token, http.DefaultTransport}}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: httpClient}, nil)
	if err == nil {
		t.Cleanup(func() { cs.Close() })
	}
	return cs, err
}

func whoami(t *testing.T, cs *mcp.ClientSession) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "whoami"})
	if err != nil || res.IsError {
		t.Fatalf("whoami: %v, %+v", err, res)
	}
	return res.StructuredContent.(map[string]any)["user"].(string)
}

func TestTokenIdentifiesTheUser(t *testing.T) {
	ts := httptest.NewServer(Handler(testServer(), authn.FromConfig(tokenConfig()), discard()))
	defer ts.Close()

	cs, err := connect(t, ts.URL+MCPPath, aliceToken)
	if err != nil {
		t.Fatal(err)
	}
	if user := whoami(t, cs); user != "alice" {
		t.Errorf("user %q, want alice", user)
	}
}

func TestRequestsWithoutAValidTokenAreRefused(t *testing.T) {
	ts := httptest.NewServer(Handler(testServer(), authn.FromConfig(tokenConfig()), discard()))
	defer ts.Close()

	for name, header := range map[string]string{
		"none":       "",
		"wrong":      "Bearer not-a-token",
		"the hash":   "Bearer " + hashOf(aliceToken),
		"not bearer": "Basic " + aliceToken,
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", ts.URL+MCPPath,
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status %d, want 401", resp.StatusCode)
			}
		})
	}

	if _, err := connect(t, ts.URL+MCPPath, "wrong"); err == nil {
		t.Error("an MCP client with a wrong token connected")
	}
}

func TestNoAuthentication(t *testing.T) {
	cfg := config.Config{Transport: config.TransportHTTP, Auth: config.AuthNone}
	ts := httptest.NewServer(Handler(testServer(), authn.FromConfig(cfg), discard()))
	defer ts.Close()

	cs, err := connect(t, ts.URL+MCPPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if user := whoami(t, cs); user != "nobody" {
		t.Errorf("user %q", user)
	}
}

func TestHealthNeedsNoToken(t *testing.T) {
	ts := httptest.NewServer(Handler(testServer(), authn.FromConfig(tokenConfig()), discard()))
	defer ts.Close()

	resp, err := http.Get(ts.URL + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

func TestLargeRequestsAreRefused(t *testing.T) {
	cfg := config.Config{Transport: config.TransportHTTP, Auth: config.AuthNone}
	ts := httptest.NewServer(Handler(testServer(), authn.FromConfig(cfg), discard()))
	defer ts.Close()

	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{"x":"` +
		strings.Repeat("x", maxBodyBytes) + `"}}}`
	req, _ := http.NewRequest("POST", ts.URL+MCPPath, strings.NewReader(big))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Errorf("status %d for a request over the limit", resp.StatusCode)
	}
}

// Serve stops when its context ends, after the requests in progress.
func TestServeShutsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, listener, Handler(testServer(), authn.FromConfig(tokenConfig()), log), log)
	}()

	url := "http://" + listener.Addr().String()
	var resp *http.Response
	for range 50 {
		if resp, err = http.Get(url + HealthPath); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop")
	}
	if !strings.Contains(logs.String(), "serving on http") {
		t.Errorf("log: %s", logs.String())
	}
}
