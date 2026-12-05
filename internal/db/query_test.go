// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pvanek/slonisko-mcp/internal/config"
	"github.com/pvanek/slonisko-mcp/internal/policy"
)

func wantRejection(t *testing.T, err error, contains string) {
	t.Helper()
	var r *policy.Rejection
	if !errors.As(err, &r) {
		t.Fatalf("error %v, want a *policy.Rejection", err)
	}
	if !strings.Contains(r.Error(), contains) {
		t.Errorf("rejection %q does not contain %q", r, contains)
	}
}

func wantPgError(t *testing.T, err error, code string) *pgconn.PgError {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("error %v, want SQLSTATE %s", err, code)
	}
	return pgErr
}

func checkPoolClean(t *testing.T, d *DB) {
	t.Helper()
	if open, idle := d.pool.stats(); open != idle {
		t.Errorf("%d connections open, only %d idle: one leaked", open, idle)
	}
}

func TestQueryReturnsTextValues(t *testing.T) {
	d := openTest(t, nil)
	res, err := d.Query(testContext(t), "",
		"SELECT id, total, note, customer_id > 500 AS big FROM orders WHERE id IN (1, 2) ORDER BY id;")
	if err != nil {
		t.Fatal(err)
	}

	wantCols := []Column{{"id", "int4"}, {"total", "numeric"}, {"note", "text"}, {"big", "bool"}}
	if len(res.Columns) != len(wantCols) {
		t.Fatalf("columns %v, want %v", res.Columns, wantCols)
	}
	for i, c := range wantCols {
		if res.Columns[i] != c {
			t.Errorf("column %d = %v, want %v", i, res.Columns[i], c)
		}
	}

	str := func(p *string) string {
		if p == nil {
			return "NULL"
		}
		return *p
	}
	got := [][]string{}
	for _, row := range res.Rows {
		var r []string
		for _, v := range row {
			r = append(r, str(v))
		}
		got = append(got, r)
	}
	want := [][]string{{"1", "0.01", "NULL", "f"}, {"2", "0.02", "even", "f"}}
	if len(got) != 2 || strings.Join(got[0], ",") != strings.Join(want[0], ",") ||
		strings.Join(got[1], ",") != strings.Join(want[1], ",") {
		t.Errorf("rows %v, want %v", got, want)
	}
	if res.Database != "app" || res.Truncated != NotTruncated || res.Plan.TotalCost <= 0 {
		t.Errorf("database %q, truncated %q, plan %+v", res.Database, res.Truncated, res.Plan)
	}
	if open, idle := d.pool.stats(); open != 1 || idle != 1 {
		t.Errorf("open, idle = %d, %d; want the connection kept for reuse", open, idle)
	}
}

func TestQueryOtherDatabase(t *testing.T) {
	d := openTest(t, nil)
	res, err := d.Query(testContext(t), "other", "SELECT current_database()")
	if err != nil {
		t.Fatal(err)
	}
	if v := *res.Rows[0][0]; v != "other" {
		t.Errorf("current_database() = %q", v)
	}
	if _, err := d.Query(testContext(t), "secret", "SELECT 1"); err == nil {
		t.Error("query on a database without CONNECT succeeded")
	}
}

func TestQueryRowCap(t *testing.T) {
	d := openTest(t, func(c *config.Config) { c.Limits.MaxRows = 10 })
	ctx := testContext(t)

	res, err := d.Query(ctx, "", "SELECT * FROM orders")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 10 || res.Truncated != TruncatedByRows {
		t.Errorf("%d rows, truncated %q; want 10, rows", len(res.Rows), res.Truncated)
	}

	res, err = d.Query(ctx, "", "SELECT * FROM orders LIMIT 10")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 10 || res.Truncated != NotTruncated {
		t.Errorf("exactly the cap: %d rows, truncated %q", len(res.Rows), res.Truncated)
	}
	checkPoolClean(t, d)
}

func TestQueryByteCap(t *testing.T) {
	d := openTest(t, func(c *config.Config) { c.Limits.MaxBytes = 100 })
	res, err := d.Query(testContext(t), "", "SELECT repeat('x', 30) FROM orders")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 3 || res.Truncated != TruncatedByBytes {
		t.Errorf("%d rows, truncated %q; want 3, bytes", len(res.Rows), res.Truncated)
	}
	// Stopped halfway, the connection is either closed, when the cut-off
	// interrupted the server's rows, or rolled back clean and kept, when
	// they had all arrived already: which one is a race. Either way none
	// may be left in use.
	checkPoolClean(t, d)
	// And the next query is fine.
	if _, err := d.Query(testContext(t), "", "SELECT 1"); err != nil {
		t.Error(err)
	}
}

func TestQueryCostGateOnRealPlans(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)

	// Written as a comma join, the policy refuses it from the text, before
	// connecting; an explicit CROSS JOIN gets to the plan gate.
	_, err := d.Query(ctx, "", "SELECT * FROM orders a, orders b")
	wantRejection(t, err, "Nothing joins orders a and orders b")
	if open, _ := d.pool.stats(); open != 0 {
		t.Error("a query refused from its text opened a connection")
	}

	_, err = d.Query(ctx, "", "SELECT * FROM orders a CROSS JOIN orders b")
	wantRejection(t, err, "lack a condition")

	_, err = d.Query(ctx, "", "SELECT o.*, c.name FROM orders o JOIN customers c ON c.id = o.customer_id")
	if err != nil {
		t.Errorf("join on a condition: %v", err)
	}

	small := openTest(t, func(c *config.Config) { c.Limits.MaxCost = 100 })
	_, err = small.Query(ctx, "", "SELECT count(*) FROM orders")
	wantRejection(t, err, "reads all of orders")
	checkPoolClean(t, d)
	checkPoolClean(t, small)
}

func TestQueryStatementTimeout(t *testing.T) {
	d := openTest(t, func(c *config.Config) {
		c.Limits.StatementTimeout = 200 * time.Millisecond
		c.Limits.MaxCost = 1e12
	})
	ctx := testContext(t)
	start := time.Now()
	_, err := d.Query(ctx, "", "SELECT count(*) FROM orders a CROSS JOIN orders b")
	wantRejection(t, err, "longer than this server's limit of 200ms")
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("took %s to give up", elapsed)
	}
	checkPoolClean(t, d)
	if _, err := d.Query(ctx, "", "SELECT 1"); err != nil {
		t.Errorf("after a timeout: %v", err)
	}
}

// The policy cannot see inside functions; the read-only transaction is what
// stops this one, even though it runs with its owner's rights.
func TestQueryReadOnlyStopsWritesInsideFunctions(t *testing.T) {
	d := openTest(t, nil)
	_, err := d.Query(testContext(t), "", "SELECT write_hidden()")
	wantPgError(t, err, "25006") // read_only_sql_transaction
	checkPoolClean(t, d)
}

func TestQueryRespectsGrants(t *testing.T) {
	d := openTest(t, nil)
	_, err := d.Query(testContext(t), "", "SELECT * FROM hidden")
	wantPgError(t, err, "42501") // insufficient_privilege
}

func TestQueryErrorPositionIsInTheAgentsQuery(t *testing.T) {
	d := openTest(t, nil)
	_, err := d.Query(testContext(t), "", "SELECT nosuchcolumn FROM orders")
	pgErr := wantPgError(t, err, "42703") // undefined_column
	if pgErr.Position != 8 {
		t.Errorf("position %d, want 8", pgErr.Position)
	}
}

func TestQueryPolicyComesFirst(t *testing.T) {
	d := openTest(t, nil)
	_, err := d.Query(testContext(t), "", "DELETE FROM orders")
	wantRejection(t, err, "Only SELECT")
	if open, _ := d.pool.stats(); open != 0 {
		t.Error("a refused query opened a connection")
	}
}

func TestQueryUnknownDatabase(t *testing.T) {
	d := openTest(t, nil)
	_, err := d.Query(testContext(t), "template1", "SELECT 1")
	wantRejection(t, err, "list_databases")
}

func TestExplain(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)

	ex, err := d.Explain(ctx, "", "SELECT * FROM orders WHERE id = 7")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.Plan, "Index Scan using orders_pkey") || ex.Refusal != "" {
		t.Errorf("plan %q, refusal %q", ex.Plan, ex.Refusal)
	}

	ex, err = d.Explain(ctx, "", "SELECT * FROM orders a CROSS JOIN orders b")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.Plan, "Nested Loop") || !strings.Contains(ex.Refusal, "lack a condition") {
		t.Errorf("plan %q, refusal %q", ex.Plan, ex.Refusal)
	}

	_, err = d.Explain(ctx, "", "UPDATE orders SET total = 0")
	wantRejection(t, err, "Only SELECT")
	checkPoolClean(t, d)
}

// Every statement says where it comes from. current_query() is the
// statement running, which for a query is the FETCH from its cursor.
func TestStatementsCarryTheComment(t *testing.T) {
	for name, c := range map[string]struct {
		comment, pgappname, want string
	}{
		"the application name":              {"", "", "/* slonisko-mcp */ FETCH"},
		"configured":                        {"product team agents", "", "/* product team agents */ FETCH"},
		"from PGAPPNAME":                    {"", "nightly-report", "/* nightly-report */ FETCH"},
		"from a PGAPPNAME that would break": {"", "x */ DROP", "/* slonisko-mcp */ FETCH"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PGAPPNAME", c.pgappname)
			d := openTest(t, func(cfg *config.Config) { cfg.QueryComment = c.comment })
			res, err := d.Query(testContext(t), "", "SELECT current_query()")
			if err != nil {
				t.Fatal(err)
			}
			if got := *res.Rows[0][0]; !strings.HasPrefix(got, c.want) {
				t.Errorf("current_query() = %q, want it to start with %q", got, c.want)
			}
		})
	}
}

func TestStatementsNameTheUser(t *testing.T) {
	t.Setenv("PGAPPNAME", "") // the developer's would name the comment
	d := openTest(t, nil)
	for user, want := range map[string]string{
		"corp:alice@corp.example":   "/* slonisko-mcp user=corp:alice@corp.example */ FETCH",
		"token:Žofie":               "/* slonisko-mcp user=token:Žofie */ FETCH",
		"x*/ DROP TABLE orders; /*": "/* slonisko-mcp user=x_/ DROP TABLE orders; /_ */ FETCH",
		"two\nlines":                "/* slonisko-mcp user=twolines */ FETCH",
	} {
		ctx := WithUser(testContext(t), user)
		res, err := d.Query(ctx, "", "SELECT current_query()")
		if err != nil {
			t.Fatalf("%q: %v", user, err)
		}
		if got := *res.Rows[0][0]; !strings.HasPrefix(got, want) {
			t.Errorf("user %q: current_query() = %q, want it to start with %q", user, got, want)
		}
	}
	// orders is still there: the name ended no comment.
	if _, err := d.Query(testContext(t), "", "SELECT count(*) FROM orders"); err != nil {
		t.Error(err)
	}
}

func TestCommentSafe(t *testing.T) {
	long := strings.Repeat("é", 150)
	if got := commentSafe(long); len([]rune(got)) != maxCommentUser {
		t.Errorf("%d runes", len([]rune(got)))
	}
	for _, s := range []string{"a*/b", "a/*b", "**//**", "/\x00*"} {
		if got := commentSafe(s); strings.Contains(got, "*/") || strings.Contains(got, "/*") {
			t.Errorf("commentSafe(%q) = %q", s, got)
		}
	}
}
