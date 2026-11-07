// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckQueryAccepts(t *testing.T) {
	for _, sql := range []string{
		"SELECT 1",
		"select * from orders where id = 42;",
		"SELECT count(*) FROM orders o JOIN customers c ON c.id = o.customer_id",
		"WITH recent AS (SELECT * FROM orders WHERE created_at > now() - interval '1 day') SELECT * FROM recent",
		"SELECT a FROM t UNION ALL SELECT b FROM u",
		"VALUES (1, 'a'), (2, 'b')",
		"TABLE orders",
		"SELECT * FROM generate_series(1, 10)",
		"SELECT pg_size_pretty(pg_database_size(current_database()))",
		"SELECT * FROM pg_stat_activity",
		"SELECT 'pg_sleep(10)' AS not_a_call",
		"-- a comment\nSELECT 1",
	} {
		t.Run(sql, func(t *testing.T) {
			if _, err := CheckQuery(sql); err != nil {
				t.Errorf("CheckQuery(%q) = %v, want nil", sql, err)
			}
		})
	}
}

func TestCheckQueryRejects(t *testing.T) {
	cases := []struct{ sql, want string }{
		{"", "empty"},
		{"   \n ", "empty"},
		{"-- only a comment", "no statement"},
		{"SELEC 1", "does not parse"},
		{"SELECT 1; SELECT 2", "2 statements"},
		{"SELECT 1; DROP TABLE orders", "2 statements"},
		{"DELETE FROM orders", "not DELETE"},
		{"UPDATE orders SET total = 0", "not UPDATE"},
		{"INSERT INTO orders DEFAULT VALUES", "not INSERT"},
		{"DROP TABLE orders", "not DROP"},
		{"CREATE TABLE x AS SELECT 1", "not CREATE TABLE AS"},
		{"SET statement_timeout = 0", "not VARIABLE SET"},
		{"BEGIN", "not TRANSACTION"},
		{"COPY orders TO STDOUT", "not COPY"},
		{"EXPLAIN ANALYZE DELETE FROM orders", "not EXPLAIN"},
		{"CALL do_something()", "not CALL"},
		{"SELECT * INTO copy FROM orders", "SELECT INTO"},
		{"SELECT * FROM orders FOR UPDATE", "lock rows"},
		{"SELECT * FROM (SELECT * FROM orders FOR SHARE) s", "lock rows"},
		{"WITH gone AS (DELETE FROM orders RETURNING *) SELECT * FROM gone", "modifies data"},
		{"WITH x AS (SELECT 1), y AS (UPDATE t SET a = 1 RETURNING a) SELECT * FROM x", "modifies data"},
		{"SELECT pg_sleep(60)", "pg_sleep"},
		{"SELECT pg_catalog.pg_sleep_for('1 hour')", "pg_sleep_for"},
		{"SELECT 1 WHERE pg_terminate_backend(123)", "pg_terminate_backend"},
		{"SELECT set_config('statement_timeout', '0', false)", "set_config"},
		{"SELECT query_to_xml('DELETE FROM orders', true, false, '')", "query_to_xml"},
		{"SELECT table_to_xml('orders', true, false, '')", "table_to_xml"},
		{"SELECT * FROM dblink('host=x', 'DELETE FROM t') AS t(a int)", "dblink"},
		{"SELECT pg_read_file('/etc/passwd')", "pg_read_file"},
		{"SELECT lo_export(1, '/tmp/x')", "lo_export"},
		{"SELECT pg_advisory_lock(1)", "pg_advisory_lock"},
		{"SELECT * FROM orders WHERE id IN (SELECT pg_cancel_backend(pid) FROM pg_stat_activity)", "pg_cancel_backend"},
		{"SELECT CASE WHEN true THEN pg_reload_conf() END", "pg_reload_conf"},
		{"SELECT * FROM ROWS FROM (pg_ls_dir('.')) AS f(name)", "pg_ls_dir"},
		{"SELECT pg_stat_reset()", "pg_stat_reset"},
	}
	for _, c := range cases {
		t.Run(c.sql, func(t *testing.T) {
			text, err := CheckQuery(c.sql)
			if text != "" {
				t.Errorf("CheckQuery(%q) returned text %q with a rejection", c.sql, text)
			}
			var r *Rejection
			if !errors.As(err, &r) {
				t.Fatalf("CheckQuery(%q) = %v, want a *Rejection", c.sql, err)
			}
			if !strings.Contains(r.Error(), c.want) {
				t.Errorf("CheckQuery(%q) = %q, want it to contain %q", c.sql, r, c.want)
			}
			if r.Hint == "" {
				t.Errorf("CheckQuery(%q) gives the agent no hint", c.sql)
			}
		})
	}
}

func TestCheckQueryStatementText(t *testing.T) {
	cases := map[string]string{
		"SELECT 1":                         "SELECT 1\n",
		"  SELECT 1 ;  ":                   "SELECT 1\n",
		"select 1;\n-- trailing comment":   "select 1\n",
		"SELECT 1 -- why not":              "SELECT 1 -- why not\n",
		"/* lead */ SELECT 'a;b' AS x;":    "/* lead */ SELECT 'a;b' AS x\n",
		"SELECT 'žluťoučký kůň' AS horse;": "SELECT 'žluťoučký kůň' AS horse\n",
	}
	for in, want := range cases {
		got, err := CheckQuery(in)
		if err != nil {
			t.Errorf("CheckQuery(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("CheckQuery(%q) = %q, want %q", in, got, want)
		}
	}
}
