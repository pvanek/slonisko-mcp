// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"fmt"
	"slices"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// A cartesian product between tables is the commonest way an agent's query
// goes wrong: a forgotten join condition multiplies two tables together. The
// plan gate catches the expensive ones when the statistics are right; this
// catches them from the text alone, statistics or not, and names the tables.
//
// Only tables and views count, as the text says nothing about how many rows
// anything else returns, and a product with a one-row subquery or a short
// VALUES list is ordinary. Explicit CROSS JOIN, or ON true, says the product
// is meant and is left to the plan gate. A condition on a column without a
// table name could belong to either side; without the catalog there is no
// telling, so such a query is let through rather than refused wrongly.

// fromItem is one entry of a FROM list, after joins are taken apart.
type fromItem struct {
	name  string // what columns are qualified with: the alias, else the name
	label string // how a rejection names it
	table bool   // a table or view, not a subquery, function, VALUES or CTE
	rel   TableName
	group int // union-find parent, an index into the items
}

type cartesianCheck struct {
	ctes    map[string]bool
	catalog Catalog // nil when there is none to ask
	items   []fromItem
	// joinAliases name joins, (a JOIN b ON …) AS j; a column qualified with
	// one could come from either side.
	joinAliases map[string]bool
	// unsure is set by a condition this check cannot attribute.
	unsure bool
}

// checkCartesian looks at one query level; Query.checkJoins reaches every
// level, subqueries and CTE bodies included. ctes are the names of the
// statement's CTEs, which are not tables even though they are written so.
// unsure says a condition could not be attributed, and the level was let
// through for that.
func checkCartesian(s *pg_query.SelectStmt, ctes map[string]bool, catalog Catalog) (r *Rejection, unsure bool) {
	if len(s.FromClause) == 0 {
		return nil, false
	}
	c := &cartesianCheck{ctes: ctes, catalog: catalog, joinAliases: map[string]bool{}}
	var conditions []*pg_query.Node
	for _, n := range s.FromClause {
		c.addFromItem(n, &conditions)
	}
	if c.countTables() < 2 {
		return nil, false
	}

	if s.WhereClause != nil {
		conditions = append(conditions, s.WhereClause)
	}
	for _, cond := range conditions {
		for _, conjunct := range conjuncts(cond) {
			c.link(conjunct)
		}
	}
	if c.unsure {
		return nil, true
	}

	groups := c.tableGroups()
	if len(groups) < 2 {
		return nil, false
	}
	parts := make([]string, len(groups))
	for i, g := range groups {
		parts[i] = strings.Join(g, " + ")
	}
	return reject(
		fmt.Sprintf("Nothing joins %s: the query would combine every row of one with every row "+
			"of the other", strings.Join(parts, " and ")),
		"Add the join condition, e.g. JOIN … ON a.id = b.a_id or a WHERE condition using "+
			"columns of both, qualified with their table names. If every combination is "+
			"really wanted, write CROSS JOIN"), false
}

// addFromItem adds n's items, returning the index of the first, and collects
// the join conditions into conditions.
func (c *cartesianCheck) addFromItem(n *pg_query.Node, conditions *[]*pg_query.Node) int {
	first := len(c.items)
	add := func(name, label string, table bool) {
		c.items = append(c.items, fromItem{name: name, label: label, table: table, group: len(c.items)})
	}

	switch x := n.GetNode().(type) {
	case *pg_query.Node_RangeVar:
		rv := x.RangeVar
		name, label := rv.Relname, rv.Relname
		if rv.Schemaname != "" {
			label = rv.Schemaname + "." + rv.Relname
		}
		if a := rv.GetAlias().GetAliasname(); a != "" {
			name, label = a, label+" "+a
		}
		isCTE := rv.Schemaname == "" && c.ctes[rv.Relname]
		add(name, label, !isCTE)
		c.items[len(c.items)-1].rel = TableName{Schema: rv.Schemaname, Name: rv.Relname}

	case *pg_query.Node_RangeSubselect:
		add(x.RangeSubselect.GetAlias().GetAliasname(), "a subquery", false)
		if x.RangeSubselect.Lateral {
			// It refers to the items before it, which is a join.
			c.unionRange(0, len(c.items)-1)
		}

	case *pg_query.Node_RangeFunction:
		rf := x.RangeFunction
		add(rf.GetAlias().GetAliasname(), "a function", false)
		if rf.Lateral {
			c.unionRange(0, len(c.items)-1)
		}

	case *pg_query.Node_JoinExpr:
		j := x.JoinExpr
		lFirst := c.addFromItem(j.Larg, conditions)
		rFirst := c.addFromItem(j.Rarg, conditions)
		if a := j.GetAlias().GetAliasname(); a != "" {
			c.joinAliases[a] = true
		}
		switch {
		case j.IsNatural || len(j.UsingClause) > 0 || isTrue(j.Quals) ||
			(j.Quals == nil && j.Jointype == pg_query.JoinType_JOIN_INNER):
			// NATURAL and USING join on columns of both sides; CROSS JOIN
			// and ON true ask for the product on purpose.
			c.union(lFirst, rFirst)
		case j.Quals != nil:
			*conditions = append(*conditions, j.Quals)
		}

	default:
		// VALUES, XMLTABLE, JSON_TABLE, TABLESAMPLE and whatever comes next.
		add("", "a row source", false)
	}
	return first
}

// link joins the items a condition uses columns of.
func (c *cartesianCheck) link(cond *pg_query.Node) {
	qualified := map[int]bool{}
	unqualified := 0
	walk(cond.ProtoReflect(), func(m protoreflect.Message) bool {
		ref, ok := m.Interface().(*pg_query.ColumnRef)
		if !ok {
			return true
		}
		qualifier := columnQualifier(ref)
		if c.joinAliases[qualifier] {
			unqualified++
			return true
		}
		if qualifier == "" {
			switch i, ok := c.owner(columnName(ref)); {
			case !ok:
				unqualified++
			case i >= 0:
				qualified[i] = true
			}
			return true
		}
		// A name from an outer query, or a subquery's own table, is not an
		// item of this level and joins nothing here.
		for i := range c.items {
			if c.items[i].name == qualifier {
				qualified[i] = true
			}
		}
		return true
	})

	if unqualified > 0 && len(qualified)+unqualified >= 2 {
		c.unsure = true
		return
	}
	first := -1
	for i := range qualified {
		if first == -1 {
			first = i
		} else {
			c.union(first, i)
		}
	}
}

// owner finds the item of this level an unqualified column belongs to, as
// PostgreSQL does: the one table that has a column of that name. -1 means
// none here has it and every item is a table whose columns are known, so it
// is an outer query's column. Without the catalog, with several tables having
// it, or with an item whose columns are unknown, ok is false.
func (c *cartesianCheck) owner(column string) (i int, ok bool) {
	if c.catalog == nil || column == "" {
		return 0, false
	}
	found, unknown := -1, false
	for j, it := range c.items {
		if !it.table {
			unknown = true
			continue
		}
		cols, known := c.catalog.Columns(it.rel)
		if !known {
			unknown = true
			continue
		}
		if slices.Contains(cols, column) {
			if found >= 0 {
				return 0, false // ambiguous; the server will say so
			}
			found = j
		}
	}
	if found >= 0 {
		return found, true
	}
	return -1, !unknown
}

// columnName is the column a reference names, "" for a star.
func columnName(ref *pg_query.ColumnRef) string {
	if len(ref.Fields) == 0 {
		return ""
	}
	return ref.Fields[len(ref.Fields)-1].GetString_().GetSval()
}

// columnQualifier is the table name a column is written with, "" for none:
// "o" in o.id and in public.o.id.
func columnQualifier(ref *pg_query.ColumnRef) string {
	var names []string
	for _, f := range ref.Fields {
		if s := f.GetString_(); s != nil {
			names = append(names, s.Sval)
		} else {
			names = append(names, "*")
		}
	}
	if len(names) < 2 {
		return ""
	}
	return names[len(names)-2]
}

// conjuncts splits a condition at its top-level ANDs.
func conjuncts(n *pg_query.Node) []*pg_query.Node {
	if b := n.GetBoolExpr(); b != nil && b.Boolop == pg_query.BoolExprType_AND_EXPR {
		var out []*pg_query.Node
		for _, a := range b.Args {
			out = append(out, conjuncts(a)...)
		}
		return out
	}
	return []*pg_query.Node{n}
}

func isTrue(n *pg_query.Node) bool {
	c := n.GetAConst()
	return c != nil && c.GetBoolval() != nil && c.GetBoolval().Boolval
}

func (c *cartesianCheck) find(i int) int {
	for c.items[i].group != i {
		c.items[i].group = c.items[c.items[i].group].group
		i = c.items[i].group
	}
	return i
}

func (c *cartesianCheck) union(a, b int) {
	if a < 0 || b < 0 || a >= len(c.items) || b >= len(c.items) {
		return
	}
	c.items[c.find(a)].group = c.find(b)
}

func (c *cartesianCheck) unionRange(first, last int) {
	for i := first + 1; i <= last; i++ {
		c.union(first, i)
	}
}

func (c *cartesianCheck) countTables() int {
	n := 0
	for _, it := range c.items {
		if it.table {
			n++
		}
	}
	return n
}

// tableGroups lists the tables of each group of joined items that has any,
// in the order they are written.
func (c *cartesianCheck) tableGroups() [][]string {
	index := map[int]int{}
	var groups [][]string
	for i, it := range c.items {
		if !it.table {
			continue
		}
		root := c.find(i)
		g, ok := index[root]
		if !ok {
			g = len(groups)
			index[root] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], it.label)
	}
	return groups
}

// cteNames collects the names of every CTE in the statement, at any level.
func cteNames(stmt *pg_query.Node) map[string]bool {
	names := map[string]bool{}
	walk(stmt.ProtoReflect(), func(m protoreflect.Message) bool {
		if cte, ok := m.Interface().(*pg_query.CommonTableExpr); ok {
			names[cte.Ctename] = true
		}
		return true
	})
	return names
}
