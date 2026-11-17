// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"slices"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// TableName is a table as a query writes it; Schema is empty when the query
// leaves it to the search path.
type TableName struct {
	Schema string
	Name   string
}

// Catalog tells which columns the tables a query names have.
type Catalog interface {
	// Columns returns the columns of t, or false when there is no such table.
	Columns(t TableName) ([]string, bool)
}

// MapCatalog is a Catalog read beforehand.
type MapCatalog map[TableName][]string

func (m MapCatalog) Columns(t TableName) ([]string, bool) {
	cols, ok := m[t]
	return cols, ok
}

// Query is a statement Parse accepted.
type Query struct {
	text string
	stmt *pg_query.Node
	ctes map[string]bool
	// needsCatalog says the join check let some query level through only
	// because a column there was not written with its table's name.
	needsCatalog bool
}

// Text is the statement's own text; see CheckQuery.
func (q *Query) Text() string {
	return q.text
}

// NeedsCatalog says CheckColumns could still refuse the query. When it is
// false there is no need to read the catalog.
func (q *Query) NeedsCatalog() bool {
	return q.needsCatalog
}

// Tables lists the tables the query names, at any level, each once and in the
// order they are first written; the CTEs it names are not tables.
func (q *Query) Tables() []TableName {
	var out []TableName
	walk(q.stmt.ProtoReflect(), func(m protoreflect.Message) bool {
		rv, ok := m.Interface().(*pg_query.RangeVar)
		if !ok || (rv.Schemaname == "" && q.ctes[rv.Relname]) {
			return true
		}
		t := TableName{Schema: rv.Schemaname, Name: rv.Relname}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
		return true
	})
	return out
}

// CheckColumns repeats the join check with catalog to tell which table each
// column without a table name belongs to.
func (q *Query) CheckColumns(catalog Catalog) error {
	if !q.needsCatalog {
		return nil
	}
	return q.checkJoins(catalog)
}

// checkJoins runs the cartesian check on every query level.
func (q *Query) checkJoins(catalog Catalog) error {
	var rejection *Rejection
	unsure := false
	walk(q.stmt.ProtoReflect(), func(m protoreflect.Message) bool {
		s, ok := m.Interface().(*pg_query.SelectStmt)
		if !ok {
			return true
		}
		r, u := checkCartesian(s, q.ctes, catalog)
		rejection, unsure = r, unsure || u
		return r == nil
	})
	if rejection != nil {
		return rejection
	}
	if catalog == nil {
		q.needsCatalog = unsure
	}
	return nil
}
