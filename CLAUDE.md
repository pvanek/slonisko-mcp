# Working on slonisko-mcp

An MCP server giving AI agents read-only, limited access to PostgreSQL.
Go, a single binary; GPL-3.0-or-later.

## Building and checking

```sh
make check   # gofmt, go vet, go test -race
make build   # bin/slonisko-mcp
```

## Conventions

- `gofmt` everything; `make check` fails otherwise.
- Every Go file starts with the SPDX header:
  `// SPDX-FileCopyrightText: 2026 Petr Vanek` and
  `// SPDX-License-Identifier: GPL-3.0-or-later`.
- All configuration comes from environment variables prefixed
  `SLONISKO_MCP_`. No other prefix, no unprefixed variables of our own
  (libpq's `PG*` are libpq's).
- Code lives in `internal/`; `cmd/slonisko-mcp` only wires it together.
- Comments explain why, not what.

## House rules

- Safety limits (read-only, statement check, timeouts, row and byte caps)
  are the point of the project. Never loosen one without a test showing
  the new behaviour, and never let a configuration value disable one
  silently.
- New behaviour comes with a test. Tests that need a server start a
  throwaway `postgres:18` container.
- Run `make check` before saying anything is done, and say what actually
  happened, failures included.
- Small, isolated commits. Do not commit unless asked to.
