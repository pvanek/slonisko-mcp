// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/pvanek/slonisko-mcp/internal/policy"
)

// Conditions on columns written without their tables' names: the policy
// needs the catalog to tell whether they join anything.
func TestQueryJoinCheckUsesCatalog(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)

	refused := map[string]string{
		"SELECT count(*) FROM orders, customers WHERE customer_id > total":         "Nothing joins orders and customers",
		"SELECT count(*) FROM orders, sales.invoices WHERE invoice_no = order_ref": "Nothing joins orders and sales.invoices",
	}
	for sql, want := range refused {
		_, err := d.Query(ctx, "", sql)
		wantRejection(t, err, want)
		_, err = d.Explain(ctx, "", sql)
		wantRejection(t, err, want)
	}

	for _, sql := range []string{
		"SELECT count(*) FROM orders, customers WHERE note = name",
		"SELECT count(*) FROM orders, sales.invoices WHERE customer_id = invoice_no",
	} {
		if _, err := d.Query(ctx, "", sql); err != nil {
			t.Errorf("%s: %v", sql, err)
		}
	}
	checkPoolClean(t, d)
}

func TestReadColumnsFollowsSearchPath(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)
	err := d.withConn(ctx, "app", func(conn *pgx.Conn) error {
		catalog, err := d.readColumns(ctx, conn, []policy.TableName{
			{Name: "orders"}, {Schema: "sales", Name: "invoices"},
			{Name: "invoices"}, {Name: "nonexistent"},
		})
		if err != nil {
			return err
		}
		if got := catalog[policy.TableName{Name: "orders"}]; len(got) != 4 || got[0] != "id" {
			t.Errorf("orders: %v", got)
		}
		if got := catalog[policy.TableName{Schema: "sales", Name: "invoices"}]; len(got) != 2 {
			t.Errorf("sales.invoices: %v", got)
		}
		// sales is not on the search path, and nonexistent does not exist.
		for _, tn := range []policy.TableName{{Name: "invoices"}, {Name: "nonexistent"}} {
			if _, ok := catalog[tn]; ok {
				t.Errorf("%v resolved", tn)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
