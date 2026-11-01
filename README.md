# slonisko-mcp

An MCP server that lets AI agents query PostgreSQL without being able to hurt
it: read-only statements only, checked before they run, with every query
limited in time, rows and bytes.

It runs as a single binary, locally for one person or on the network for a
team, and as a single container image for hosting.

Work in progress; nothing usable yet.

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE).
