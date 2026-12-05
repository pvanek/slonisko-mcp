// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package tools defines the MCP tools the server offers, over a Backend that
// does the work. Each tool is one function here; adding one is adding a
// function and a line in Register.
package tools

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pvanek/slonisko-mcp/internal/config"
	"github.com/pvanek/slonisko-mcp/internal/db"
)

// Backend is what the tools need of the database; *db.DB is one.
type Backend interface {
	DefaultDatabase() string
	Databases(ctx context.Context) ([]string, error)
	ListTables(ctx context.Context, database, schema string) (*db.TableList, error)
	DescribeTable(ctx context.Context, database, table string) (*db.TableDescription, error)
	Query(ctx context.Context, database, sql string) (*db.Result, error)
	Explain(ctx context.Context, database, sql string) (*db.Explanation, error)
}

// Instructions tell the agent how to use the tools together.
const Instructions = `Read-only access to the PostgreSQL databases this server may use.
Start with list_databases and list_tables, then describe_table for the tables you need:
it shows columns, keys, what refers to the table and which columns are indexed.
Every query is checked before it runs and limited in time, rows and bytes; when one is
refused, the reason says what to change. Prefer aggregates and filters on indexed
columns to reading whole tables, and join tables on explicit conditions.`

type tools struct {
	backend Backend
	limits  config.Limits
	log     *slog.Logger
}

// Register adds the tools to server. limits are described in the tools'
// descriptions, so an agent can write queries that fit them.
func Register(server *mcp.Server, backend Backend, limits config.Limits, log *slog.Logger) {
	t := &tools{backend: backend, limits: limits, log: log}
	readOnly := &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(bool)}

	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_databases",
		Description: "List the databases on the server that queries may use.",
		Annotations: readOnly,
	}, t.listDatabases)

	mcp.AddTool(server, &mcp.Tool{
		Name: "list_tables",
		Description: "List the tables, views and materialized views that may be read, with " +
			"estimated row counts and comments. System schemas are listed only when asked for by name.",
		Annotations: readOnly,
	}, t.listTables)

	mcp.AddTool(server, &mcp.Tool{
		Name: "describe_table",
		Description: "Describe a table or view: columns with types, keys and checks, the foreign " +
			"keys of other tables that refer to it, and its indexes. Use it before querying a " +
			"table, to join on the right columns and filter on indexed ones.",
		Annotations: readOnly,
	}, t.describeTable)

	mcp.AddTool(server, &mcp.Tool{
		Name: "query",
		Description: fmt.Sprintf("Run one read-only SELECT and return its rows, values as "+
			"PostgreSQL prints them, null for NULL. Limits: at most %d rows and %s per result, "+
			"%s per statement, and a planner cost of %g. Tables must be joined on conditions; "+
			"unjoined tables are refused. Aggregate or filter rather than reading whole tables.",
			limits.MaxRows, formatBytes(limits.MaxBytes), limits.StatementTimeout, limits.MaxCost),
		Annotations: readOnly,
	}, t.query)

	mcp.AddTool(server, &mcp.Tool{
		Name: "explain",
		Description: "Show the plan of a SELECT without running it, with its estimated cost and " +
			"rows, and whether query would refuse it as too expensive.",
		Annotations: readOnly,
	}, t.explain)
}

type databaseArg struct {
	Database string `json:"database,omitempty" jsonschema:"the database to use; the server's default when left out"`
}

// --- list_databases

type listDatabasesIn struct{}

type listDatabasesOut struct {
	Databases []string `json:"databases"`
	Default   string   `json:"default" jsonschema:"the database tools use when given none"`
}

func (t *tools) listDatabases(ctx context.Context, req *mcp.CallToolRequest, _ listDatabasesIn) (*mcp.CallToolResult, listDatabasesOut, error) {
	start := time.Now()
	ctx = db.WithUser(ctx, userOf(req))
	names, err := t.backend.Databases(ctx)
	t.audit(ctx, req, "list_databases", "", "", start, -1, err)
	if err != nil {
		return nil, listDatabasesOut{}, toolError(err)
	}
	return nil, listDatabasesOut{Databases: names, Default: t.backend.DefaultDatabase()}, nil
}

// --- list_tables

type listTablesIn struct {
	databaseArg
	Schema string `json:"schema,omitempty" jsonschema:"only this schema; every schema but the system ones when left out"`
}

func (t *tools) listTables(ctx context.Context, req *mcp.CallToolRequest, in listTablesIn) (*mcp.CallToolResult, *db.TableList, error) {
	start := time.Now()
	ctx = db.WithUser(ctx, userOf(req))
	list, err := t.backend.ListTables(ctx, in.Database, in.Schema)
	t.audit(ctx, req, "list_tables", in.Database, "", start, -1, err)
	if err != nil {
		return nil, nil, toolError(err)
	}
	return nil, list, nil
}

// --- describe_table

type describeTableIn struct {
	databaseArg
	Table string `json:"table" jsonschema:"the table or view, as name or schema.name"`
}

func (t *tools) describeTable(ctx context.Context, req *mcp.CallToolRequest, in describeTableIn) (*mcp.CallToolResult, *db.TableDescription, error) {
	start := time.Now()
	ctx = db.WithUser(ctx, userOf(req))
	desc, err := t.backend.DescribeTable(ctx, in.Database, in.Table)
	t.audit(ctx, req, "describe_table", in.Database, in.Table, start, -1, err)
	if err != nil {
		return nil, nil, toolError(err)
	}
	return nil, desc, nil
}

// --- query

type queryIn struct {
	databaseArg
	SQL string `json:"sql" jsonschema:"one SELECT statement"`
}

type queryOut struct {
	Database string        `json:"database"`
	Columns  []db.Column   `json:"columns"`
	Rows     [][]*string   `json:"rows"`
	RowCount int           `json:"row_count"`
	Cost     float64       `json:"estimated_cost"`
	Millis   int64         `json:"elapsed_ms"`
	Cut      db.Truncation `json:"truncated,omitempty" jsonschema:"why rows are missing: rows or bytes; absent when the result is complete"`
	Note     string        `json:"note,omitempty"`
}

func (t *tools) query(ctx context.Context, req *mcp.CallToolRequest, in queryIn) (*mcp.CallToolResult, *queryOut, error) {
	start := time.Now()
	ctx = db.WithUser(ctx, userOf(req))
	res, err := t.backend.Query(ctx, in.Database, in.SQL)
	rows := -1
	if res != nil {
		rows = len(res.Rows)
	}
	t.audit(ctx, req, "query", in.Database, in.SQL, start, rows, err)
	if err != nil {
		return nil, nil, toolError(err)
	}

	out := &queryOut{
		Database: res.Database,
		Columns:  res.Columns,
		Rows:     res.Rows,
		RowCount: len(res.Rows),
		Cost:     res.Plan.TotalCost,
		Millis:   res.Elapsed.Milliseconds(),
		Cut:      res.Truncated,
	}
	if out.Rows == nil {
		out.Rows = [][]*string{}
	}
	switch res.Truncated {
	case db.TruncatedByRows:
		out.Note = fmt.Sprintf("Only the first %d rows are shown; the query returns more. "+
			"Aggregate, filter, or ORDER BY … LIMIT to get the rows that matter.", t.limits.MaxRows)
	case db.TruncatedByBytes:
		out.Note = fmt.Sprintf("The result was cut at %s. Select fewer or shorter columns, "+
			"or fewer rows.", formatBytes(t.limits.MaxBytes))
	}
	return nil, out, nil
}

// --- explain

type explainIn struct {
	databaseArg
	SQL string `json:"sql" jsonschema:"one SELECT statement"`
}

type explainOut struct {
	Database string  `json:"database"`
	Plan     string  `json:"plan"`
	Cost     float64 `json:"estimated_cost"`
	Rows     float64 `json:"estimated_rows"`
	Refusal  string  `json:"refusal,omitempty" jsonschema:"why query would refuse to run it; absent when it would run"`
}

func (t *tools) explain(ctx context.Context, req *mcp.CallToolRequest, in explainIn) (*mcp.CallToolResult, *explainOut, error) {
	start := time.Now()
	ctx = db.WithUser(ctx, userOf(req))
	ex, err := t.backend.Explain(ctx, in.Database, in.SQL)
	t.audit(ctx, req, "explain", in.Database, in.SQL, start, -1, err)
	if err != nil {
		return nil, nil, toolError(err)
	}
	return nil, &explainOut{
		Database: ex.Database,
		Plan:     ex.Plan,
		Cost:     ex.Summary.TotalCost,
		Rows:     ex.Summary.Rows,
		Refusal:  ex.Refusal,
	}, nil
}

// audit logs one line per tool call: who asked what, of which database, how
// it ended and how long it took. rows is -1 when the tool returns no rows.
func (t *tools) audit(ctx context.Context, req *mcp.CallToolRequest, tool, database, subject string, start time.Time, rows int, err error) {
	if database == "" {
		database = t.backend.DefaultDatabase()
	}
	attrs := []any{
		slog.String("user", userOf(req)),
		slog.String("tool", tool),
		slog.String("database", database),
		slog.Int64("ms", time.Since(start).Milliseconds()),
	}
	if subject != "" {
		attrs = append(attrs, slog.String("subject", subject))
	}
	if rows >= 0 {
		attrs = append(attrs, slog.Int("rows", rows))
	}
	switch {
	case err == nil:
		t.log.InfoContext(ctx, "tool call", attrs...)
	case isRejection(err):
		t.log.InfoContext(ctx, "tool call refused", append(attrs, slog.String("reason", err.Error()))...)
	default:
		t.log.WarnContext(ctx, "tool call failed", append(attrs, slog.String("error", err.Error()))...)
	}
}

// userOf names who made a call: the owner of the HTTP bearer token, or
// "local" on stdio, where whoever started the process is the user.
func userOf(req *mcp.CallToolRequest) string {
	if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil && req.Extra.TokenInfo.UserID != "" {
		return req.Extra.TokenInfo.UserID
	}
	return "local"
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}
