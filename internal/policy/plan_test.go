// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"errors"
	"strings"
	"testing"
)

// The plans below are written by hand in the shape of EXPLAIN (FORMAT JSON),
// with only the fields the gate reads. The db package checks the gate against
// plans from a real server.

const cheapPlan = `[{"Plan": {
	"Node Type": "Index Scan", "Relation Name": "orders", "Alias": "orders",
	"Startup Cost": 0.43, "Total Cost": 8.45, "Plan Rows": 1, "Plan Width": 48,
	"Index Cond": "(id = 42)"}}]`

const cartesianPlan = `[{"Plan": {
	"Node Type": "Nested Loop", "Join Type": "Inner",
	"Total Cost": 125002350.0, "Plan Rows": 10000000000,
	"Plans": [
		{"Node Type": "Seq Scan", "Relation Name": "orders", "Alias": "o",
		 "Total Cost": 1834.0, "Plan Rows": 100000},
		{"Node Type": "Materialize", "Total Cost": 2334.0, "Plan Rows": 100000,
		 "Plans": [{"Node Type": "Seq Scan", "Relation Name": "customers", "Alias": "customers",
		            "Total Cost": 1834.0, "Plan Rows": 100000}]}
	]}}]`

// A lookup join: the inner side's 50 rows are per outer row, so 1000 × 50 is
// the real result size, not a sign of a missing condition.
const indexLookupPlan = `[{"Plan": {
	"Node Type": "Nested Loop", "Total Cost": 5000000.0, "Plan Rows": 50000,
	"Plans": [
		{"Node Type": "Seq Scan", "Relation Name": "customers", "Alias": "c",
		 "Total Cost": 20.0, "Plan Rows": 1000},
		{"Node Type": "Index Scan", "Relation Name": "orders", "Alias": "o",
		 "Total Cost": 4.5, "Plan Rows": 50, "Index Cond": "(customer_id = c.id)"}
	]}}]`

const bigScanPlan = `[{"Plan": {
	"Node Type": "Hash Join", "Total Cost": 9000000.0, "Plan Rows": 50000000,
	"Hash Cond": "(o.customer_id = c.id)",
	"Plans": [
		{"Node Type": "Seq Scan", "Relation Name": "orders", "Alias": "o",
		 "Total Cost": 8000000.0, "Plan Rows": 50000000},
		{"Node Type": "Hash", "Total Cost": 20.0, "Plan Rows": 1000,
		 "Plans": [{"Node Type": "Seq Scan", "Relation Name": "customers", "Alias": "c",
		            "Total Cost": 20.0, "Plan Rows": 1000}]}
	]}}]`

const functionScanPlan = `[{"Plan": {
	"Node Type": "Function Scan", "Function Name": "generate_series",
	"Total Cost": 10000000.0, "Plan Rows": 1000000000}}]`

func TestCheckPlanAcceptsCheapQuery(t *testing.T) {
	s, err := CheckPlan([]byte(cheapPlan), 1e6)
	if err != nil {
		t.Fatal(err)
	}
	if s.TotalCost != 8.45 || s.Rows != 1 {
		t.Errorf("summary = %+v", s)
	}
}

func TestCheckPlanLimitIsInclusive(t *testing.T) {
	if _, err := CheckPlan([]byte(cheapPlan), 8.45); err != nil {
		t.Errorf("cost equal to the limit rejected: %v", err)
	}
	if _, err := CheckPlan([]byte(cheapPlan), 8.44); err == nil {
		t.Error("cost above the limit accepted")
	}
}

func TestCheckPlanRejections(t *testing.T) {
	cases := []struct {
		name, plan string
		want       []string
		notWant    string
	}{
		{"cartesian", cartesianPlan,
			[]string{"1.25e+08", "orders o and customers", "lack a condition", "1e+10 rows"}, ""},
		{"index lookup is no cartesian", indexLookupPlan,
			[]string{"reads all of customers c (~1000 rows)"}, "lack a condition"},
		{"big scans, largest first", bigScanPlan,
			[]string{"reads all of orders o (~5e+07 rows), customers c (~1000 rows)"}, ""},
		{"nothing to point at", functionScanPlan,
			[]string{"WHERE clause"}, "reads all"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := CheckPlan([]byte(c.plan), 1e6)
			var r *Rejection
			if !errors.As(err, &r) {
				t.Fatalf("CheckPlan = %v, want a *Rejection", err)
			}
			for _, w := range c.want {
				if !strings.Contains(r.Error(), w) {
					t.Errorf("%q does not contain %q", r, w)
				}
			}
			if c.notWant != "" && strings.Contains(r.Error(), c.notWant) {
				t.Errorf("%q contains %q", r, c.notWant)
			}
		})
	}
}

func TestCheckPlanUnreadable(t *testing.T) {
	for _, in := range []string{"", "{}", "[]", `[{"Plan": null}]`, `[{"Plan":{}},{"Plan":{}}]`} {
		_, err := CheckPlan([]byte(in), 1e6)
		var r *Rejection
		if err == nil || errors.As(err, &r) {
			t.Errorf("CheckPlan(%q) = %v, want a plain error", in, err)
		}
	}
}
