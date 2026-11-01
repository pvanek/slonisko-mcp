// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package version tells which build of slonisko-mcp is running.
package version

import "runtime/debug"

// Version is set at link time by release builds:
//
//	-ldflags "-X github.com/pvanek/slonisko-mcp/internal/version.Version=1.2.3"
var Version = ""

// String returns the release version, or for a build without one, the module
// version or VCS revision Go recorded, so that `go install` and local builds
// still say what they are.
func String() string {
	if Version != "" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	var revision string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return "devel"
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	if modified {
		revision += "-dirty"
	}
	return "devel-" + revision
}
