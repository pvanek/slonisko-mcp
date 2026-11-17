// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"errors"
	"strings"
	"testing"
)

func TestCartesianRefused(t *testing.T) {
	cases := []struct{ sql, want string }{
		{"SELECT * FROM orders, customers",
			"Nothing joins orders and customers"},
		{"SELECT * FROM orders o, customers c WHERE o.total > 5 AND c.name = 'x'",
			"Nothing joins orders o and customers c"},
		{"SELECT * FROM orders o JOIN customers c ON o.total > 5",
			"Nothing joins orders o and customers c"},
		{"SELECT * FROM orders o JOIN customers c ON 1 = 1",
			"Nothing joins orders o and customers c"},
		{"SELECT * FROM public.orders o, sales.customers c WHERE o.id = 1",
			"Nothing joins public.orders o and sales.customers c"},
		// Three tables, two of them joined.
		{"SELECT * FROM orders o JOIN items i ON i.order_id = o.id, customers c",
			"Nothing joins orders o + items i and customers c"},
		{"SELECT * FROM a, b, c WHERE a.id = b.id",
			"Nothing joins a + b and c"},
		// OR at the top does not split into conditions, but a condition
		// under OR that uses only one side still joins nothing.
		{"SELECT * FROM a, b WHERE a.x = 1 OR a.y = 2",
			"Nothing joins a and b"},
		// In a subquery, a CTE body, either side of a UNION.
		{"SELECT * FROM t WHERE t.id IN (SELECT a.id FROM a, b)",
			"Nothing joins a and b"},
		{"WITH x AS (SELECT * FROM a, b) SELECT * FROM x",
			"Nothing joins a and b"},
		{"SELECT 1 FROM t UNION SELECT 1 FROM a, b",
			"Nothing joins a and b"},
		{"SELECT (SELECT count(*) FROM a, b)",
			"Nothing joins a and b"},
		// An outer query's table in a subquery's condition joins nothing in
		// the subquery.
		{"SELECT * FROM t WHERE EXISTS (SELECT 1 FROM a, b WHERE a.id = t.id)",
			"Nothing joins a and b"},
	}
	for _, c := range cases {
		t.Run(c.sql, func(t *testing.T) {
			_, err := CheckQuery(c.sql)
			var r *Rejection
			if !errors.As(err, &r) {
				t.Fatalf("CheckQuery = %v, want a rejection", err)
			}
			if !strings.Contains(r.Reason, c.want) {
				t.Errorf("reason %q, want %q", r.Reason, c.want)
			}
			if !strings.Contains(r.Hint, "CROSS JOIN") {
				t.Errorf("hint %q does not say how to ask for the product on purpose", r.Hint)
			}
		})
	}
}

func TestCartesianAllowed(t *testing.T) {
	for _, sql := range []string{
		// Joined, every way there is.
		"SELECT * FROM orders o JOIN customers c ON c.id = o.customer_id",
		"SELECT * FROM orders o, customers c WHERE c.id = o.customer_id",
		"SELECT * FROM orders o, customers c WHERE o.total > 5 AND c.id = o.customer_id",
		"SELECT * FROM orders JOIN customers USING (customer_id)",
		"SELECT * FROM orders NATURAL JOIN customers",
		"SELECT * FROM orders o LEFT JOIN customers c ON c.id = o.customer_id AND c.active",
		"SELECT * FROM a, b, c WHERE a.id = b.id AND b.id = c.id",
		"SELECT * FROM a, b, c WHERE a.id = b.id + c.id",
		"SELECT * FROM a, b WHERE a.x = 1 OR a.y = b.y",
		"SELECT * FROM a, b WHERE EXISTS (SELECT 1 FROM z WHERE z.a = a.id AND z.b = b.id)",
		"SELECT * FROM public.orders, public.customers WHERE public.orders.cid = public.customers.id",
		"SELECT * FROM public.orders, public.customers WHERE orders.cid = customers.id",
		// Asked for on purpose.
		"SELECT * FROM orders CROSS JOIN customers",
		"SELECT * FROM orders JOIN customers ON true",
		// Not two tables.
		"SELECT * FROM orders",
		"SELECT * FROM orders o, generate_series(1, 12) m",
		"SELECT * FROM orders o, (VALUES (1), (2)) v(x)",
		"SELECT * FROM orders o, (SELECT max(total) AS top FROM orders) m",
		"WITH totals AS (SELECT sum(total) AS s FROM orders) SELECT o.total / t.s FROM orders o, totals t",
		"SELECT * FROM orders o, LATERAL (SELECT * FROM items i WHERE i.order_id = o.id) x",
		"SELECT * FROM orders o CROSS JOIN LATERAL jsonb_each(o.data) e",
		// Columns without a table name: no telling, so let through.
		"SELECT * FROM orders, customers WHERE customer_id = id",
		"SELECT * FROM orders o, customers c WHERE o.customer_id = id",
		"SELECT * FROM (a JOIN b ON a.id = b.id) j, c WHERE j.x = c.x",
	} {
		t.Run(sql, func(t *testing.T) {
			if _, err := CheckQuery(sql); err != nil {
				t.Errorf("CheckQuery(%q) = %v", sql, err)
			}
		})
	}
}

var shopCatalog = MapCatalog{
	{Name: "orders"}:                    {"id", "customer_id", "total", "note"},
	{Name: "customers"}:                 {"id", "name", "region_id"},
	{Name: "regions"}:                   {"region_id", "label"},
	{Name: "items"}:                     {"item_id", "order_id", "price"},
	{Schema: "sales", Name: "invoices"}: {"invoice_no", "order_ref"},
}

func TestCartesianWithCatalog(t *testing.T) {
	refused := []struct{ sql, want string }{
		// Two columns without table names, both of the same table: the
		// condition looks like a join but links nothing.
		{"SELECT * FROM orders, customers WHERE customer_id > total",
			"Nothing joins orders and customers"},
		{"SELECT * FROM orders o, customers c WHERE o.total > note",
			"Nothing joins orders o and customers c"},
		{"SELECT * FROM orders, sales.invoices WHERE invoice_no = order_ref",
			"Nothing joins orders and sales.invoices"},
		// A subquery's own column, unknown to this level's tables, joins
		// nothing here.
		{"SELECT * FROM orders o, customers c WHERE o.id IN (SELECT order_id FROM items)",
			"Nothing joins orders o and customers c"},
	}
	for _, c := range refused {
		t.Run(c.sql, func(t *testing.T) {
			q, err := Parse(c.sql)
			if err != nil {
				t.Fatalf("Parse already refused it: %v", err)
			}
			if !q.NeedsCatalog() {
				t.Fatal("NeedsCatalog is false")
			}
			err = q.CheckColumns(shopCatalog)
			var r *Rejection
			if !errors.As(err, &r) || !strings.Contains(r.Reason, c.want) {
				t.Errorf("CheckColumns = %v, want %q", err, c.want)
			}
		})
	}

	allowed := []string{
		"SELECT * FROM orders, customers WHERE customer_id = name",
		"SELECT * FROM orders o, customers c WHERE customer_id = c.id",
		"SELECT * FROM customers, regions WHERE customers.region_id = label",
		"SELECT * FROM orders, sales.invoices WHERE order_ref = total",
		// Both have id: ambiguous, which the server will refuse itself.
		"SELECT * FROM orders, customers WHERE id = customer_id",
		// A table the catalog does not know: no telling.
		"SELECT * FROM orders, mystery WHERE total = whatever",
		// A subquery whose columns are unknown could own the column.
		"SELECT * FROM orders, customers, (SELECT 1 AS k) s WHERE total = k AND name = 'x'",
	}
	for _, sql := range allowed {
		t.Run(sql, func(t *testing.T) {
			q, err := Parse(sql)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if err := q.CheckColumns(shopCatalog); err != nil {
				t.Errorf("CheckColumns = %v", err)
			}
		})
	}
}

func TestNeedsCatalogOnlyWhenUndecided(t *testing.T) {
	for sql, want := range map[string]bool{
		"SELECT * FROM orders": false,
		"SELECT * FROM orders o JOIN customers c ON c.id = o.customer_id": false,
		"SELECT * FROM orders WHERE total > 5":                            false,
		"SELECT * FROM orders, customers WHERE customer_id = id":          true,
		// Joined already; the condition with one column changes nothing.
		"SELECT * FROM orders o JOIN customers c USING (id) WHERE total > 5": false,
		"SELECT 1 FROM t WHERE t.id IN (SELECT 1 FROM a, b WHERE x = y)":     true,
	} {
		q, err := Parse(sql)
		if err != nil {
			t.Errorf("Parse(%q): %v", sql, err)
			continue
		}
		if q.NeedsCatalog() != want {
			t.Errorf("NeedsCatalog(%q) = %v, want %v", sql, q.NeedsCatalog(), want)
		}
	}
}

func TestTables(t *testing.T) {
	q, err := Parse(`WITH recent AS (SELECT * FROM orders WHERE total > 1)
		SELECT * FROM recent r JOIN sales.invoices i ON i.order_ref = r.id
		WHERE EXISTS (SELECT 1 FROM orders o2 WHERE o2.id = r.id)`)
	if err != nil {
		t.Fatal(err)
	}
	want := []TableName{{Name: "orders"}, {Schema: "sales", Name: "invoices"}}
	got := q.Tables()
	if len(got) != len(want) {
		t.Fatalf("Tables = %v, want %v", got, want)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || g == w
		}
		if !found {
			t.Errorf("Tables = %v, missing %v", got, w)
		}
	}
}
