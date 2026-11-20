# slonisko-mcp

An MCP server that lets AI agents query PostgreSQL without being able to hurt
it: read-only statements only, checked before they run, with every query
limited in time, rows and bytes.

It runs as a single binary, locally for one person or on the network for a
team, and as a single container image for hosting. One server serves every
database on a PostgreSQL server that its role may connect to.

Work in progress: the stdio transport works; HTTP and authentication are next.

## Tools

| Tool | What it does |
|---|---|
| `list_databases` | The databases queries may use |
| `list_tables` | Tables and views the role may read, with row estimates and comments |
| `describe_table` | Columns, keys, foreign keys pointing at the table, indexes, view definition |
| `query` | Runs one `SELECT` and returns its rows |
| `explain` | The plan of a `SELECT`, and whether `query` would refuse it |

## What a query goes through

1. **The statement check.** It must be exactly one `SELECT`: no `SELECT INTO`,
   no row locks, no data-modifying `WITH`, and no functions that do harm
   even when read-only (`pg_sleep`, `pg_terminate_backend`, `set_config`,
   `dblink`, the server's files, advisory locks, …).
2. **The join check.** Tables that no condition joins, the classic forgotten
   join condition, are refused and named. `CROSS JOIN` says the product is
   meant.
3. **The cost gate.** The planner's estimate must stay below
   `SLONISKO_MCP_MAX_COST`; a refusal points at the likely cause.
4. **A read-only transaction** with statement, lock and idle timeouts, always
   rolled back.
5. **Row and byte caps** on the result.

Every refusal says what to change, so the agent can fix its query itself.

None of this replaces a proper role. Connect as one that can log in and
read what it should, and nothing more:

```sql
CREATE ROLE mcp_reader LOGIN PASSWORD '…' CONNECTION LIMIT 5;
GRANT pg_read_all_data TO mcp_reader;     -- or SELECT on chosen schemas
ALTER ROLE mcp_reader SET temp_file_limit = '1GB';  -- as a superuser
```

Better still, point it at a replica.

## Building

Go 1.26 and a C compiler (the SQL parser is PostgreSQL's own, through cgo):

```sh
make build     # bin/slonisko-mcp
make check     # tests; those needing a server start postgres:18 in Docker
```

## Using it with Claude Code

```sh
claude mcp add postgres \
  --env SLONISKO_MCP_DB_URL='postgres://mcp_reader@db.example.com/app' \
  -- /path/to/slonisko-mcp
```

Leave the password out of the URL, which would end up in Claude Code's
configuration: put it in `~/.pgpass`, which is read as libpq reads it, as
are the other `PG*` variables.

## Configuration

Everything is set by environment variables. Unknown `SLONISKO_MCP_`
variables are errors, so a misspelt limit is never silently ignored, and no
limit can be switched off.

| Variable | Default | |
|---|---|---|
| `SLONISKO_MCP_DB_URL` | required | libpq URL or connection string; its database is the default one |
| `SLONISKO_MCP_MAX_CONNECTIONS` | `5` | connections to all databases together |
| `SLONISKO_MCP_STATEMENT_TIMEOUT` | `30s` | per statement |
| `SLONISKO_MCP_MAX_ROWS` | `1000` | rows per result |
| `SLONISKO_MCP_MAX_BYTES` | `1MiB` | bytes per result; `KB`, `MB`, `KiB`, `MiB`, … |
| `SLONISKO_MCP_MAX_COST` | `1e6` | planner total cost |
| `SLONISKO_MCP_TRANSPORT` | `stdio` | `http` is not implemented yet |

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE).
