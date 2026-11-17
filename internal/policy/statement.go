// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"fmt"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// CheckQuery accepts sql when it is exactly one SELECT (WITH, VALUES, TABLE
// and set operations included) that neither writes, locks rows, calls a
// function on the deny list, nor leaves tables unjoined, anywhere in it.
//
// It returns the statement's own text, without the semicolon or anything
// after it, so that it can be put into a larger statement (DECLARE … CURSOR
// FOR, EXPLAIN) as it is.
//
// CheckQuery decides without the catalog; see Parse for the check that also
// uses it.
func CheckQuery(sql string) (string, error) {
	q, err := Parse(sql)
	if err != nil {
		return "", err
	}
	return q.Text(), nil
}

// Parse checks sql as CheckQuery does, and returns the query for the checks
// that need the catalog.
func Parse(sql string) (*Query, error) {
	if strings.TrimSpace(sql) == "" {
		return nil, reject("The query is empty", "Send one SELECT statement")
	}

	tree, err := pg_query.Parse(sql)
	if err != nil {
		return nil, reject("The query does not parse: "+err.Error(), "Fix the syntax and send it again")
	}

	switch len(tree.Stmts) {
	case 0:
		return nil, reject("The query has no statement", "Send one SELECT statement")
	case 1:
	default:
		return nil, reject(fmt.Sprintf("The query has %d statements", len(tree.Stmts)),
			"Send one SELECT statement per call")
	}

	raw := tree.Stmts[0]
	stmt := raw.GetStmt()
	if stmt.GetSelectStmt() == nil {
		return nil, reject("Only SELECT is allowed, not "+statementKind(stmt),
			"This server is read-only: rewrite it as a SELECT")
	}

	q := &Query{text: statementText(sql, raw), stmt: stmt, ctes: cteNames(stmt)}
	var rejection *Rejection
	walk(stmt.ProtoReflect(), func(m protoreflect.Message) bool {
		rejection = checkNode(m.Interface())
		return rejection == nil
	})
	if rejection != nil {
		return nil, rejection
	}
	if err := q.checkJoins(nil); err != nil {
		return nil, err
	}
	return q, nil
}

// statementText cuts the statement out of the input by the parser's byte
// offsets; a length of 0 means it runs to the end. A comment that ends the
// text may be a line comment, so the text gets a newline after it: whatever
// a caller puts after the statement must not end up commented out.
func statementText(sql string, raw *pg_query.RawStmt) string {
	start := int(raw.StmtLocation)
	end := len(sql)
	if raw.StmtLen > 0 {
		end = start + int(raw.StmtLen)
	}
	return strings.TrimSpace(sql[start:end]) + "\n"
}

// checkNode looks at one node of the tree; the walk reaches every subquery,
// CTE and expression, so a rule here applies however deeply it is nested.
func checkNode(node any) *Rejection {
	switch n := node.(type) {
	case *pg_query.SelectStmt:
		if n.IntoClause != nil {
			return reject("SELECT INTO creates a table", "Leave out INTO")
		}
		if len(n.LockingClause) > 0 {
			return reject("FOR UPDATE and FOR SHARE lock rows", "Leave out the locking clause")
		}
	case *pg_query.InsertStmt, *pg_query.UpdateStmt, *pg_query.DeleteStmt, *pg_query.MergeStmt:
		return reject("The query modifies data (in a WITH clause or subquery)",
			"This server is read-only: use only SELECT in WITH clauses")
	case *pg_query.FuncCall:
		name := functionName(n)
		if denied(name) {
			return reject(fmt.Sprintf("The function %s is not allowed", name),
				"It can affect the server or other sessions, or run SQL this check "+
					"cannot see; leave it out")
		}
	}
	return nil
}

// walk calls visit for m and every message below it, depth first, until
// visit returns false. It goes by protobuf reflection rather than the node
// types, so a node kind added to the parser is still searched.
func walk(m protoreflect.Message, visit func(protoreflect.Message) bool) bool {
	if !m.IsValid() {
		return true
	}
	if !visit(m) {
		return false
	}
	ok := true
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList() && fd.Message() != nil:
			list := v.List()
			for i := 0; i < list.Len() && ok; i++ {
				ok = walk(list.Get(i).Message(), visit)
			}
		case fd.IsMap():
			// The parse tree has no maps.
		case fd.Message() != nil:
			ok = walk(v.Message(), visit)
		}
		return ok
	})
	return ok
}

// functionName is the function's own name, without its schema: the deny list
// has to hold for pg_catalog.pg_sleep as much as for pg_sleep.
func functionName(f *pg_query.FuncCall) string {
	if len(f.Funcname) == 0 {
		return ""
	}
	return f.Funcname[len(f.Funcname)-1].GetString_().GetSval()
}

// deniedNames are functions that do harm even inside a read-only
// transaction, or run SQL given as a string, which this check never sees.
var deniedNames = map[string]bool{
	// Other sessions and the server itself.
	"pg_terminate_backend": true, "pg_cancel_backend": true,
	"pg_reload_conf": true, "pg_rotate_logfile": true, "pg_promote": true,
	"pg_switch_wal": true, "pg_create_restore_point": true,
	"pg_log_backend_memory_contexts": true, "pg_notify": true,
	// Changing the session's own limits, statement_timeout among them.
	"set_config": true,
	// SQL in a string, and whole tables or schemas as one value, which
	// neither this check nor the plan's cost sees.
	"query_to_xml": true, "query_to_xmlschema": true, "query_to_xml_and_xmlschema": true,
	"cursor_to_xml": true, "cursor_to_xmlschema": true,
	"table_to_xml": true, "table_to_xmlschema": true, "table_to_xml_and_xmlschema": true,
	"schema_to_xml": true, "schema_to_xmlschema": true, "schema_to_xml_and_xmlschema": true,
	"database_to_xml": true, "database_to_xmlschema": true, "database_to_xml_and_xmlschema": true,
	// Large objects.
	"loread": true, "lowrite": true,
}

// deniedPrefixes cover families of functions, including ones added in later
// releases or by extensions.
var deniedPrefixes = []string{
	"pg_sleep",                       // holds a connection doing nothing
	"pg_advisory", "pg_try_advisory", // locks that outlive the statement
	"pg_read_", "pg_ls_", "pg_stat_file", "pg_file_", // the server's files
	"lo_",    // large objects, lo_export writes server files
	"dblink", // a second connection, not read-only
	"pg_logical_", "pg_replication_", "pg_create_", "pg_drop_", "pg_wal_replay_",
	"pg_stat_reset",   // throws away the statistics others rely on
	"binary_upgrade_", // pg_upgrade internals
}

func denied(name string) bool {
	if deniedNames[name] {
		return true
	}
	for _, p := range deniedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// statementKind names a statement for a rejection, e.g. "UPDATE" from
// UpdateStmt.
func statementKind(n *pg_query.Node) string {
	if n == nil || n.Node == nil {
		return "an empty statement"
	}
	name := string(n.ProtoReflect().WhichOneof(
		n.ProtoReflect().Descriptor().Oneofs().ByName("node")).Message().Name())
	name = strings.TrimSuffix(name, "Stmt")
	var b strings.Builder
	for i, r := range name {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}
