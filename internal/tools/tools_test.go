// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/pvanek/slonisko-mcp/internal/config"
	"github.com/pvanek/slonisko-mcp/internal/db"
	"github.com/pvanek/slonisko-mcp/internal/policy"
)

// fakeBackend answers as the db package would; the db package's own tests
// cover the real thing.
type fakeBackend struct {
	queryResult *db.Result
	queryErr    error
	lastDB      string
	lastSQL     string
	lastUser    string
}

func (f *fakeBackend) DefaultDatabase() string { return "app" }

func (f *fakeBackend) Databases(context.Context) ([]string, error) {
	return []string{"app", "other"}, nil
}

func (f *fakeBackend) ListTables(_ context.Context, database, schema string) (*db.TableList, error) {
	rows := int64(42)
	return &db.TableList{Database: "app", Tables: []db.Table{{Schema: "public", Name: "orders", Kind: "table", Rows: &rows}}}, nil
}

func (f *fakeBackend) DescribeTable(_ context.Context, database, table string) (*db.TableDescription, error) {
	if table != "orders" {
		return nil, &policy.Rejection{Reason: "There is no table", Hint: "list_tables shows the ones there are"}
	}
	return &db.TableDescription{Database: "app", Table: db.Table{Schema: "public", Name: "orders", Kind: "table"},
		Columns:     []db.TableColumn{{Name: "id", Type: "integer", Readable: true}},
		Constraints: []db.Constraint{}, ReferencedBy: []db.Reference{}, Indexes: []string{}}, nil
}

func (f *fakeBackend) Query(ctx context.Context, database, sql string) (*db.Result, error) {
	f.lastDB, f.lastSQL, f.lastUser = database, sql, db.UserFrom(ctx)
	return f.queryResult, f.queryErr
}

func (f *fakeBackend) Explain(_ context.Context, database, sql string) (*db.Explanation, error) {
	return &db.Explanation{Database: "app", Plan: "Seq Scan on orders\n",
		Summary: policy.PlanSummary{TotalCost: 5e6, Rows: 1e5}, Refusal: "too expensive"}, nil
}

var testLimits = config.Limits{StatementTimeout: 30 * time.Second, MaxRows: 1000, MaxBytes: 1 << 20, MaxCost: 1e6}

// connect starts a server with the tools on backend and returns a client
// session talking to it in memory, and what the server logged.
func connect(t *testing.T, backend Backend) (*mcp.ClientSession, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	var logs bytes.Buffer
	server := mcp.NewServer(&mcp.Implementation{Name: "slonisko-mcp", Version: "test"},
		&mcp.ServerOptions{Instructions: Instructions})
	Register(server, backend, testLimits, slog.New(slog.NewJSONHandler(&logs, nil)))

	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil)
	cs, err := client.Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cs.Close()
		ss.Wait()
	})
	return cs, &logs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error %v", name, err)
	}
	return res
}

func text(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func TestToolsAreListedReadOnly(t *testing.T) {
	cs, _ := connect(t, &fakeBackend{})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not marked read-only", tool.Name)
		}
		if tool.Name == "query" && !strings.Contains(tool.Description, "at most 1000 rows and 1 MiB") {
			t.Errorf("query description does not state the limits: %s", tool.Description)
		}
	}
	if got := strings.Join(names, " "); got != "describe_table explain list_databases list_tables query" {
		t.Errorf("tools: %s", got)
	}
	if cs.InitializeResult().Instructions != Instructions {
		t.Error("instructions not sent")
	}
}

func TestQueryResult(t *testing.T) {
	one, null := "1", (*string)(nil)
	backend := &fakeBackend{queryResult: &db.Result{
		Database: "other",
		Columns:  []db.Column{{Name: "id", Type: "int4"}, {Name: "note", Type: "text"}},
		Rows:     [][]*string{{&one, null}},
		Plan:     policy.PlanSummary{TotalCost: 8.5},
		Elapsed:  12 * time.Millisecond,
	}}
	cs, logs := connect(t, backend)

	res := call(t, cs, "query", map[string]any{"database": "other", "sql": "SELECT id, note FROM orders"})
	if res.IsError {
		t.Fatalf("error: %s", text(res))
	}
	if backend.lastDB != "other" || backend.lastSQL != "SELECT id, note FROM orders" || backend.lastUser != "local" {
		t.Errorf("backend got %q, %q, for %q", backend.lastDB, backend.lastSQL, backend.lastUser)
	}

	var out queryOut
	raw, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.RowCount != 1 || *out.Rows[0][0] != "1" || out.Rows[0][1] != nil || out.Cut != "" || out.Note != "" {
		t.Errorf("structured output: %s", raw)
	}
	if !strings.Contains(text(res), `"rows":[["1",null]]`) {
		t.Errorf("text content: %s", text(res))
	}
	if !strings.Contains(logs.String(), `"tool":"query"`) || !strings.Contains(logs.String(), `"rows":1`) ||
		!strings.Contains(logs.String(), `"user":"local"`) {
		t.Errorf("audit log: %s", logs)
	}
}

func TestQueryTruncationIsExplained(t *testing.T) {
	cs, _ := connect(t, &fakeBackend{queryResult: &db.Result{Truncated: db.TruncatedByRows}})
	res := call(t, cs, "query", map[string]any{"sql": "SELECT * FROM orders"})
	if !strings.Contains(text(res), `"truncated":"rows"`) || !strings.Contains(text(res), "Only the first 1000 rows") {
		t.Errorf("result: %s", text(res))
	}
	if !strings.Contains(text(res), `"rows":[]`) {
		t.Errorf("no rows should be an empty list, not null: %s", text(res))
	}
}

func TestRefusalIsAToolError(t *testing.T) {
	cs, logs := connect(t, &fakeBackend{queryErr: &policy.Rejection{Reason: "Only SELECT is allowed, not DELETE", Hint: "rewrite it"}})
	res := call(t, cs, "query", map[string]any{"sql": "DELETE FROM orders"})
	if !res.IsError || text(res) != "Refused: Only SELECT is allowed, not DELETE. rewrite it" {
		t.Errorf("isError %v, %q", res.IsError, text(res))
	}
	if !strings.Contains(logs.String(), "tool call refused") {
		t.Errorf("audit log: %s", logs)
	}
}

func TestPostgresErrorGivesTheAgentEverything(t *testing.T) {
	cs, _ := connect(t, &fakeBackend{queryErr: &pgconn.PgError{
		Code: "42703", Message: `column "nme" does not exist`,
		Hint: `Perhaps you meant to reference the column "customers.name".`, Position: 8,
	}})
	res := call(t, cs, "query", map[string]any{"sql": "SELECT nme FROM customers"})
	want := "PostgreSQL error 42703: column \"nme\" does not exist\n" +
		"Hint: Perhaps you meant to reference the column \"customers.name\".\n" +
		"Position: character 8 of the query"
	if !res.IsError || text(res) != want {
		t.Errorf("isError %v, %q", res.IsError, text(res))
	}
}

func TestOtherErrors(t *testing.T) {
	cs, _ := connect(t, &fakeBackend{queryErr: errors.New("dial tcp: connection refused")})
	res := call(t, cs, "query", map[string]any{"sql": "SELECT 1"})
	if !res.IsError || !strings.HasPrefix(text(res), "The server could not do it: dial tcp") {
		t.Errorf("isError %v, %q", res.IsError, text(res))
	}
}

func TestSQLIsRequired(t *testing.T) {
	cs, _ := connect(t, &fakeBackend{})
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "query", Arguments: map[string]any{}})
	if err == nil && !res.IsError {
		t.Error("query without sql accepted")
	}
}

func TestOtherTools(t *testing.T) {
	cs, _ := connect(t, &fakeBackend{})

	res := call(t, cs, "list_databases", nil)
	if res.IsError || !strings.Contains(text(res), `"databases":["app","other"]`) || !strings.Contains(text(res), `"default":"app"`) {
		t.Errorf("list_databases: %s", text(res))
	}

	res = call(t, cs, "list_tables", map[string]any{"schema": "public"})
	if res.IsError || !strings.Contains(text(res), `"estimated_rows":42`) {
		t.Errorf("list_tables: %s", text(res))
	}

	res = call(t, cs, "describe_table", map[string]any{"table": "orders"})
	if res.IsError || !strings.Contains(text(res), `"name":"id"`) || !strings.Contains(text(res), `"type":"integer"`) ||
		!strings.Contains(text(res), `"indexes":[]`) {
		t.Errorf("describe_table: %s", text(res))
	}
	res = call(t, cs, "describe_table", map[string]any{"table": "nope"})
	if !res.IsError || !strings.Contains(text(res), "list_tables shows") {
		t.Errorf("describe_table nope: %s", text(res))
	}

	res = call(t, cs, "explain", map[string]any{"sql": "SELECT * FROM orders"})
	if res.IsError || !strings.Contains(text(res), `"refusal":"too expensive"`) || !strings.Contains(text(res), "Seq Scan") {
		t.Errorf("explain: %s", text(res))
	}
}

func TestUserOfComesFromTheToken(t *testing.T) {
	req := &mcp.CallToolRequest{Extra: &mcp.RequestExtra{TokenInfo: &auth.TokenInfo{UserID: "alice"}}}
	if u := userOf(req); u != "alice" {
		t.Errorf("userOf = %q", u)
	}
	if u := userOf(&mcp.CallToolRequest{}); u != "local" {
		t.Errorf("userOf without a token = %q", u)
	}
}
