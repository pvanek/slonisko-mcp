# slonisko-mcp

An MCP server that lets AI agents query PostgreSQL without being able to hurt
it: read-only statements only, checked before they run, with every query
limited in time, rows and bytes.

It runs as a single binary, locally for one person or on the network for a
team, and as a single container image for hosting. One server serves every
database on a PostgreSQL server that its role may connect to.

Work in progress: stdio, HTTP and the container image work.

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

## Running it for a team

On HTTP the server listens for MCP at `/mcp`, and answers `/healthz` for
health checks without a token and without touching the database. It speaks
plain HTTP: TLS belongs to what stands in front of it, a load balancer, an
ingress or a reverse proxy. It keeps no sessions, so any number of
instances can answer behind one address.

Each colleague gets a token of their own. The server is given only the
tokens' SHA-256 hashes, so its configuration gives nobody access:

```sh
token=$(openssl rand -hex 32)                       # give this to alice
echo "alice:$(printf %s "$token" | sha256sum | cut -d' ' -f1)"   # configure this
```

```sh
SLONISKO_MCP_TRANSPORT=http \
SLONISKO_MCP_LISTEN=0.0.0.0:8080 \
SLONISKO_MCP_DB_URL='postgres://mcp_reader@db.example.com/app' \
SLONISKO_MCP_TOKENS_FILE=/run/secrets/mcp-tokens \
slonisko-mcp
```

and in Claude Code:

```sh
claude mcp add --transport http postgres https://mcp.example.com/mcp \
  --header "Authorization: Bearer $token"
```

Every tool call is logged, as JSON on HTTP, with the user whose token made
it, as `token:alice`. Revoking a token is removing its line and restarting.

### Signing in with an identity provider

Besides static tokens, the server takes the access tokens of an OpenID
Connect provider: Microsoft Entra ID, Keycloak, Okta, Auth0 and the like.
Authenticators are named in `SLONISKO_MCP_AUTH` and asked in that order;
`token` is the static tokens, any other name is configured by its own
variables:

```sh
SLONISKO_MCP_PUBLIC_URL=https://mcp.example.com
SLONISKO_MCP_AUTH=token,corp
SLONISKO_MCP_AUTH_CORP_TYPE=oidc
SLONISKO_MCP_AUTH_CORP_ISSUER=https://idp.example.com/realms/corp
SLONISKO_MCP_AUTH_CORP_AUDIENCE=slonisko-mcp
SLONISKO_MCP_AUTH_CORP_REQUIRE_SCOPE=mcp.access
SLONISKO_MCP_AUTH_CORP_ALLOW_GROUPS=mcp-users
```

A token is accepted when the provider signed it, it has not expired, its
`aud` names this server and it carries the required scopes; its user then
has to be allowed. Set `REQUIRE_SCOPE`: an ID token can have the same
issuer and audience as an access token, and only the scope, which ID
tokens lack, tells them apart. A token without it is answered 403
`insufficient_scope`, which tells the client to sign in for it. A provider
vouches for a whole organisation, so who may use the server must be said:
by `ALLOW_USERS`, `ALLOW_GROUPS`, or `ALLOW_ALL=true`. Users appear as
`corp:alice@example.com`.

The server then tells OAuth clients where to sign in: a 401 points them to
`/.well-known/oauth-protected-resource/mcp`, which names the first OIDC
provider of the chain. Claude Code follows it; with a provider that has no
dynamic client registration, give it the client ID registered there:

```sh
claude mcp add --transport http --client-id <client-id> --callback-port 8765 \
  postgres https://mcp.example.com/mcp
```

If the provider is unreachable, requests with its tokens get 503 and the
server keeps running; static tokens go on working.

#### Keycloak

Tested against Keycloak 26.8 (`make test-keycloak`). In the realm:

- a client scope `mcp.access`, included in the token scope, with an
  *Audience* mapper adding `slonisko-mcp` to access tokens;
- a public client for Claude Code, e.g. `claude-code`, with PKCE (S256),
  the redirect URI `http://localhost:8765/callback`, and `mcp.access` as an
  optional client scope;
- a realm role, e.g. `mcp.user`, for those who may use the server.

```sh
SLONISKO_MCP_AUTH_CORP_TYPE=oidc
SLONISKO_MCP_AUTH_CORP_ISSUER=https://keycloak.example.com/realms/corp
SLONISKO_MCP_AUTH_CORP_AUDIENCE=slonisko-mcp
SLONISKO_MCP_AUTH_CORP_SCOPES=mcp.access
SLONISKO_MCP_AUTH_CORP_REQUIRE_SCOPE=mcp.access
SLONISKO_MCP_AUTH_CORP_GROUPS_CLAIM=realm_access.roles
SLONISKO_MCP_AUTH_CORP_ALLOW_GROUPS=mcp.user
```

Keycloak publishes the OAuth metadata Claude Code looks for, so
`claude mcp add --transport http --client-id claude-code --callback-port 8765 …`
is all a colleague needs.

## The container image

Each release is published for amd64 and arm64 as
`ghcr.io/pvanek/slonisko-mcp:<version>`, also tagged `<major>.<minor>` and
`sha-<commit>`; there is no `latest`. To check that an image was built from
this repository by its release workflow:

```sh
gh attestation verify oci://ghcr.io/pvanek/slonisko-mcp:1.0.0 --owner pvanek
```

To build one yourself:

```sh
make docker VERSION=1.0.0     # slonisko-mcp:1.0.0
```

One static binary on an empty (`scratch`) image, running as a non-root
user. It serves HTTP on port 8080 (`SLONISKO_MCP_TRANSPORT=http` and
`SLONISKO_MCP_LISTEN=0.0.0.0:8080` are preset) and needs only the
configuration above:

```sh
docker run -p 8080:8080 \
  -e SLONISKO_MCP_DB_URL='postgres://mcp_reader:…@db.example.com/app' \
  -e SLONISKO_MCP_TOKENS='alice:…,bob:…' \
  slonisko-mcp:1.0.0
```

On a hosting platform such as Scaleway Serverless Containers:

- set the container port to 8080 and the health check to `GET /healthz`;
- give `SLONISKO_MCP_DB_URL` and `SLONISKO_MCP_TOKENS` as secrets;
- several instances are fine, as no state is kept between requests, but
  instances × `SLONISKO_MCP_MAX_CONNECTIONS` is what the database sees, so
  keep it within the role's `CONNECTION LIMIT`;
- connections are opened on first use and closed after five idle minutes,
  so an instance scaled to zero holds nothing open on the database.

The same image works on stdio, for a desktop without Go:

```sh
claude mcp add postgres -- docker run -i --rm \
  -e SLONISKO_MCP_TRANSPORT=stdio \
  -e SLONISKO_MCP_DB_URL='postgres://mcp_reader@host.docker.internal/app' \
  -e PGPASSWORD slonisko-mcp:1.0.0
```

## Configuration

Everything is set by environment variables. Unknown `SLONISKO_MCP_`
variables are errors, so a misspelt limit is never silently ignored, and no
limit can be switched off.

| Variable | Default | |
|---|---|---|
| `SLONISKO_MCP_DB_URL` | required | libpq URL or connection string; its database is the default one |
| `SLONISKO_MCP_MAX_CONNECTIONS` | `5` | connections to all databases together |
| `SLONISKO_MCP_QUERY_COMMENT` | the application name | goes as `/* … user=… */` before every statement, with the user it runs for, to tell them apart in `pg_stat_activity` and the server's log |
| `SLONISKO_MCP_STATEMENT_TIMEOUT` | `30s` | per statement |
| `SLONISKO_MCP_MAX_ROWS` | `1000` | rows per result |
| `SLONISKO_MCP_MAX_BYTES` | `1MiB` | bytes per result; `KB`, `MB`, `KiB`, `MiB`, … |
| `SLONISKO_MCP_MAX_COST` | `1e6` | planner total cost |
| `SLONISKO_MCP_TRANSPORT` | `stdio` | or `http` |
| `SLONISKO_MCP_LISTEN` | `127.0.0.1:8080` | where HTTP listens |
| `SLONISKO_MCP_AUTH` | `token` on HTTP | authenticators in order, or `none`, allowed only on a loopback address |
| `SLONISKO_MCP_TOKENS` | | `user:sha256,user:sha256,…` |
| `SLONISKO_MCP_TOKENS_FILE` | | one `user:sha256` per line, `#` for comments |
| `SLONISKO_MCP_PUBLIC_URL` | | the address clients use; required with an OIDC authenticator |

An OIDC authenticator named `corp` is configured by
`SLONISKO_MCP_AUTH_CORP_…`:

| Setting | Default | |
|---|---|---|
| `TYPE` | required | `oidc` |
| `ISSUER` | required | the provider's issuer URL, exactly as its tokens have it |
| `AUDIENCE` | required | this server's identifiers at the provider, comma-separated |
| `AUDIENCE_CLAIM` | `aud` | the claim `AUDIENCE` is checked against; `client_id` for Cognito |
| `USER_CLAIM` | `preferred_username` | the claim naming the user |
| `GROUPS_CLAIM` | `groups` | the claim with groups or roles, e.g. `roles`, or a path into nested ones, `realm_access.roles` |
| `ALGORITHMS` | `RS256` | accepted signature algorithms; asymmetric only |
| `SCOPES` | | scopes clients should ask for |
| `REQUIRE_SCOPE` | | scopes a token must carry in `scp` or `scope`, as tokens have them |
| `ALLOW_USERS`, `ALLOW_GROUPS` | | who may use the server |
| `ALLOW_ALL` | `false` | `true` lets everyone the provider vouches for in |

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE).
