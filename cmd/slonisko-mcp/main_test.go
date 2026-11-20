// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	if !strings.Contains(stderr.String(), "serving on stdio") || !strings.Contains(stderr.String(), "tool call refused") {
		t.Errorf("stderr: %s", stderr.String())
	}
}

func TestBadConfigurationExits(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)
	for name, env := range map[string][]string{
		"no database":      nil,
		"typo":             {"SLONISKO_MCP_DB_URL=postgres://x/app", "SLONISKO_MCP_MAX_ROW=5"},
		"http for now":     {"SLONISKO_MCP_DB_URL=postgres://x/app", "SLONISKO_MCP_TRANSPORT=http", "SLONISKO_MCP_AUTH=none"},
		"no database name": {"SLONISKO_MCP_DB_URL=postgres://x"},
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
