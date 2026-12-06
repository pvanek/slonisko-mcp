// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// buildBinary builds the command, so the tests run what a user runs.
func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "slonisko-mcp")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// environ is the test's environment without any SLONISKO_MCP_ variable of
// the developer's, plus env.
func environ(env ...string) []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SLONISKO_MCP_") {
			out = append(out, kv)
		}
	}
	return append(out, env...)
}

// The binary speaks MCP on stdio, and nothing else reaches stdout: a log
// line there would break the protocol. No database is needed, as nothing
// connects until a tool is called; one that cannot connect is a tool error.
func TestStdioEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.Command(bin)
	cmd.Env = environ("SLONISKO_MCP_DB_URL=postgres://nobody@127.0.0.1:1/app?connect_timeout=2")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect: %v\nstderr: %s", err, stderr.String())
	}
	defer cs.Close()

	if name := cs.InitializeResult().ServerInfo.Name; name != "slonisko-mcp" {
		t.Errorf("server name %q", name)
	}
	list, err := cs.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 5 {
		t.Fatalf("tools: %v, %v", list, err)
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "query", Arguments: map[string]any{"sql": "DELETE FROM t"}})
	if err != nil || !res.IsError {
		t.Errorf("DELETE: %v, %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_databases"})
	if err != nil || !res.IsError {
		t.Errorf("list_databases without a server: %v, %+v", err, res)
	}

	cs.Close()
	if !strings.Contains(stderr.String(), "transport=stdio") || !strings.Contains(stderr.String(), "tool call refused") {
		t.Errorf("stderr: %s", stderr.String())
	}
}

func TestBadConfigurationExits(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)
	for name, env := range map[string][]string{
		"no database":         nil,
		"typo":                {"SLONISKO_MCP_DB_URL=postgres://x/app", "SLONISKO_MCP_MAX_ROW=5"},
		"http without tokens": {"SLONISKO_MCP_DB_URL=postgres://x/app", "SLONISKO_MCP_TRANSPORT=http"},
		"http open to all":    {"SLONISKO_MCP_DB_URL=postgres://x/app", "SLONISKO_MCP_TRANSPORT=http", "SLONISKO_MCP_AUTH=none", "SLONISKO_MCP_LISTEN=0.0.0.0:8080"},
		"no database name":    {"SLONISKO_MCP_DB_URL=postgres://x"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(bin)
			cmd.Env = environ(env...)
			cmd.Env = append(cmd.Env, "PGDATABASE=")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 2 {
				t.Errorf("exit: %v; stderr: %s", err, stderr.String())
			}
			if stdout.Len() > 0 {
				t.Errorf("stdout: %s", stdout.String())
			}
		})
	}
}

// The binary on HTTP: tokens are required, the right one works, the user is
// logged, and SIGTERM stops it cleanly.
func TestHTTPEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)

	// A free port: listen, note it, let go.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	const token = "bob-secret-token"
	sum := sha256.Sum256([]byte(token))
	cmd := exec.Command(bin)
	cmd.Env = environ(
		"SLONISKO_MCP_DB_URL=postgres://nobody@127.0.0.1:1/app?connect_timeout=2",
		"SLONISKO_MCP_TRANSPORT=http",
		"SLONISKO_MCP_LISTEN="+addr,
		"SLONISKO_MCP_TOKENS=bob:"+hex.EncodeToString(sum[:]),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
		}
	}()

	base := "http://" + addr
	var resp *http.Response
	for range 100 {
		if resp, err = http.Get(base + "/healthz"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server did not come up: %v\n%s", err, stderr.String())
	}
	resp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	if _, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: base + "/mcp"}, nil); err == nil {
		t.Error("connected without a token")
	}

	httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultTransport.RoundTrip(r)
	})}
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: base + "/mcp", HTTPClient: httpClient}, nil)
	if err != nil {
		t.Fatalf("connect: %v\n%s", err, stderr.String())
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "query", Arguments: map[string]any{"sql": "DROP TABLE t"}})
	if err != nil || !res.IsError {
		t.Errorf("DROP: %v, %+v", err, res)
	}
	cs.Close()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("exit after SIGTERM: %v\n%s", err, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop on SIGTERM")
	}

	logs := stderr.String()
	for _, want := range []string{`"transport":"http"`, `"user":"token:bob"`, `"tool":"query"`, `"msg":"stopped"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %s:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "session connected") {
		t.Errorf("the SDK's per-request lines are logged:\n%s", logs)
	}
	if strings.Contains(logs, token) {
		t.Error("the token was logged")
	}
	if stdout.Len() > 0 {
		t.Errorf("stdout: %s", stdout.String())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// With an OIDC provider that cannot be reached, the server still starts,
// tells clients where to sign in, and answers the provider's tokens with 503
// rather than turning them away as invalid.
func TestOIDCProviderDownEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	const issuer = "http://127.0.0.1:1/tenant/v2.0"
	cmd := exec.Command(bin)
	cmd.Env = environ(
		"SLONISKO_MCP_DB_URL=postgres://nobody@127.0.0.1:1/app",
		"SLONISKO_MCP_TRANSPORT=http",
		"SLONISKO_MCP_LISTEN="+addr,
		"SLONISKO_MCP_PUBLIC_URL=https://mcp.example.com",
		"SLONISKO_MCP_AUTH=corp",
		"SLONISKO_MCP_AUTH_CORP_TYPE=oidc",
		"SLONISKO_MCP_AUTH_CORP_ISSUER="+issuer,
		"SLONISKO_MCP_AUTH_CORP_AUDIENCE=api://slonisko-mcp",
		"SLONISKO_MCP_AUTH_CORP_ALLOW_ALL=true",
	)
	var stderr syncBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
	}()

	base := "http://" + addr
	var resp *http.Response
	for range 100 {
		if resp, err = http.Get(base + "/.well-known/oauth-protected-resource/mcp"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server did not come up: %v\n%s", err, stderr.String())
	}
	var doc map[string]any
	json.NewDecoder(resp.Body).Decode(&doc)
	resp.Body.Close()
	if doc["resource"] != "https://mcp.example.com/mcp" {
		t.Errorf("metadata %v", doc)
	}

	part := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	token := part(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." +
		part(map[string]any{"iss": issuer, "aud": "api://slonisko-mcp"}) + ".c2lnbmF0dXJl"
	req, _ := http.NewRequest("POST", base+"/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503\n%s", resp.StatusCode, stderr.String())
	}
	if !stderr.waitFor(`"auth":"corp"`, "discovering") {
		t.Errorf("logs:\n%s", stderr.String())
	}
}

// syncBuffer is a bytes.Buffer that may be read while a process writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor reports whether the buffer comes to hold all of want within a few
// seconds. A process's output reaches the buffer through a goroutine os/exec
// runs, so a line the process wrote before answering a request may not be
// there yet when the answer arrives.
func (b *syncBuffer) waitFor(want ...string) bool {
	for deadline := time.Now().Add(5 * time.Second); ; {
		s := b.String()
		if !slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(s, w) }) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}
