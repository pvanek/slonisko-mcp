// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Command slonisko-mcp is an MCP server for read-only access to PostgreSQL.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/pvanek/slonisko-mcp/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("slonisko-mcp", version.String())
		return
	}

	fmt.Fprintln(os.Stderr, "slonisko-mcp: no server yet")
	os.Exit(1)
}
