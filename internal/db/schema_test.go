// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"strings"
	"testing"
)

func TestListTables(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)

	list, err := d.ListTables(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tb := range list.Tables {
		names = append(names, tb.Schema+"."+tb.Name)
	}
	// hidden: no grant; system schemas: left out unless asked for.
	want := "public.customers public.orders sales.invoices"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("tables %q, want %q", got, want)
	}
	orders := list.Tables[1]
	if orders.Kind != "table" || orders.Rows == nil || *orders.Rows != ordersRows {
		t.Errorf("orders: %+v", orders)
	}

	list, err = d.ListTables(ctx, "", "sales")
	if err != nil || len(list.Tables) != 1 || list.Tables[0].Name != "invoices" {
		t.Errorf("schema sales: %+v, %v", list, err)
	}

	list, err = d.ListTables(ctx, "", "pg_catalog")
	if err != nil || len(list.Tables) < 50 {
		t.Errorf("pg_catalog: %d tables, %v", len(list.Tables), err)
	}

	list, err = d.ListTables(ctx, "other", "")
	if err != nil || list.Database != "other" || len(list.Tables) != 0 {
		t.Errorf("other: %+v, %v", list, err)
	}
	checkPoolClean(t, d)
}

func TestDescribeTable(t *testing.T) {
	d := openTest(t, nil)
	ctx := testContext(t)

	desc, err := d.DescribeTable(ctx, "", "orders")
	if err != nil {
		t.Fatal(err)
	}
	var cols []string
	for _, c := range desc.Columns {
		cols = append(cols, c.Name+" "+c.Type)
	}
	if got := strings.Join(cols, ", "); got != "id integer, customer_id integer, total numeric(10,2), note text" {
		t.Errorf("columns: %s", got)
	}
	if desc.Columns[0].Nullable || !desc.Columns[3].Nullable || !desc.Columns[0].Readable {
		t.Errorf("columns: %+v", desc.Columns)
	}
	var defs []string
	for _, c := range desc.Constraints {
		defs = append(defs, c.Definition)
	}
	if got := strings.Join(defs, "; "); got != "PRIMARY KEY (id); FOREIGN KEY (customer_id) REFERENCES customers(id)" {
		t.Errorf("constraints: %s", got)
	}
	if len(desc.Indexes) != 2 || !strings.Contains(desc.Indexes[1], "(customer_id)") {
		t.Errorf("indexes: %v", desc.Indexes)
	}

	desc, err = d.DescribeTable(ctx, "", "public.customers")
	if err != nil {
		t.Fatal(err)
	}
	if len(desc.ReferencedBy) != 1 || desc.ReferencedBy[0].Table != "orders" {
		t.Errorf("referenced by: %+v", desc.ReferencedBy)
	}

	if _, err := d.DescribeTable(ctx, "", "sales.invoices"); err != nil {
		t.Error(err)
	}

	for name, want := range map[string]string{
		"hidden":      "list_tables",
		"nonexistent": "list_tables",
		"invoices":    "schema.name", // not on the search path
		"a.b.c.d":     "not a table name",
	} {
		_, err := d.DescribeTable(ctx, "", name)
		wantRejection(t, err, want)
	}
	checkPoolClean(t, d)
}
