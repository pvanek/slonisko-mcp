// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// PlanSummary is what the planner expects of a query as a whole.
type PlanSummary struct {
	TotalCost float64
	Rows      float64
}

// planNode holds the few fields of an EXPLAIN (FORMAT JSON) node the gate
// uses; the rest of the plan is ignored.
type planNode struct {
	NodeType     string     `json:"Node Type"`
	RelationName string     `json:"Relation Name"`
	Alias        string     `json:"Alias"`
	TotalCost    float64    `json:"Total Cost"`
	PlanRows     float64    `json:"Plan Rows"`
	JoinFilter   string     `json:"Join Filter"`
	IndexCond    string     `json:"Index Cond"`
	Plans        []planNode `json:"Plans"`
}

// CheckPlan reads the output of EXPLAIN (FORMAT JSON) for a query and refuses
// the query when the planner's total cost is above maxCost. The cost is only
// an estimate, so this stops the obviously expensive query before it starts;
// the statement timeout stops the rest.
//
// An error that is not a *Rejection means the plan could not be read.
func CheckPlan(explainJSON []byte, maxCost float64) (PlanSummary, error) {
	var out []struct {
		Plan *planNode `json:"Plan"`
	}
	if err := json.Unmarshal(explainJSON, &out); err != nil {
		return PlanSummary{}, fmt.Errorf("reading the plan: %w", err)
	}
	if len(out) != 1 || out[0].Plan == nil {
		return PlanSummary{}, errors.New("reading the plan: expected exactly one plan")
	}
	root := out[0].Plan
	summary := PlanSummary{TotalCost: root.TotalCost, Rows: root.PlanRows}

	if root.TotalCost <= maxCost {
		return summary, nil
	}
	return summary, reject(
		fmt.Sprintf("The query is estimated to cost %s, above this server's limit of %s",
			formatNumber(root.TotalCost), formatNumber(maxCost)),
		hintFor(root))
}

// hintFor says what in the plan makes it expensive: a join without a
// condition first, as that is the commonest mistake, then whole tables read.
func hintFor(root *planNode) string {
	if j := findCartesian(root); j != nil {
		return fmt.Sprintf("The %s of %s and %s is estimated at %s rows, every combination "+
			"of the two: the join seems to lack a condition. Join on the related columns",
			strings.ToLower(j.NodeType), describe(&j.Plans[0]), describe(&j.Plans[1]),
			formatNumber(j.PlanRows))
	}

	var scans []*planNode
	visitPlan(root, func(n *planNode) {
		if n.NodeType == "Seq Scan" && n.RelationName != "" {
			scans = append(scans, n)
		}
	})
	if len(scans) > 0 {
		sort.SliceStable(scans, func(i, j int) bool { return scans[i].PlanRows > scans[j].PlanRows })
		if len(scans) > 3 {
			scans = scans[:3]
		}
		parts := make([]string, len(scans))
		for i, s := range scans {
			parts[i] = fmt.Sprintf("%s (~%s rows)", describe(s), formatNumber(s.PlanRows))
		}
		return "It reads all of " + strings.Join(parts, ", ") +
			". Filter on indexed columns, aggregate, or add a LIMIT"
	}

	return "Narrow it with a WHERE clause on indexed columns, aggregate, or add a LIMIT"
}

// findCartesian finds a nested loop that joins every row of one side with
// every row of the other. Hash and merge joins always have a condition. A
// nested loop with an index condition on its inner side is a lookup per
// outer row, and its inner row estimate is per lookup, so the product test
// would wrongly hold for it; those are skipped.
func findCartesian(root *planNode) *planNode {
	var found *planNode
	visitPlan(root, func(n *planNode) {
		if found != nil || n.NodeType != "Nested Loop" || n.JoinFilter != "" || len(n.Plans) != 2 {
			return
		}
		outer, inner := n.Plans[0].PlanRows, n.Plans[1].PlanRows
		if hasIndexCond(&n.Plans[1]) || outer < 2 || inner < 2 {
			return
		}
		if n.PlanRows >= 0.5*outer*inner && n.PlanRows >= 10*max(outer, inner) {
			found = n
		}
	})
	return found
}

func hasIndexCond(n *planNode) bool {
	found := false
	visitPlan(n, func(n *planNode) { found = found || n.IndexCond != "" })
	return found
}

func visitPlan(n *planNode, visit func(*planNode)) {
	visit(n)
	for i := range n.Plans {
		visitPlan(&n.Plans[i], visit)
	}
}

// describe names what a plan node reads, looking through Materialize and the
// like to the table underneath.
func describe(n *planNode) string {
	for n.RelationName == "" && len(n.Plans) == 1 {
		n = &n.Plans[0]
	}
	switch {
	case n.RelationName == "":
		return "a " + strings.ToLower(n.NodeType)
	case n.Alias != "" && n.Alias != n.RelationName:
		return n.RelationName + " " + n.Alias
	default:
		return n.RelationName
	}
}

// formatNumber writes plan figures readably: whole numbers up to a million,
// three significant digits above.
func formatNumber(f float64) string {
	if f < 1e6 {
		return strconv.FormatFloat(f, 'f', 0, 64)
	}
	return strconv.FormatFloat(f, 'g', 3, 64)
}
