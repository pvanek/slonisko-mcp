// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pvanek/slonisko-mcp/internal/policy"
)

// maxTables caps a table list; a database with more is better searched by
// schema.
const maxTables = 1000

// Table is a table, view or the like that the role may read.
type Table struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	// Rows is the planner's estimate, nil when the table was never analysed.
	Rows    *int64  `json:"estimated_rows,omitempty"`
	Comment *string `json:"comment,omitempty"`
}

// TableList is what ListTables found.
type TableList struct {
	Database  string  `json:"database"`
	Tables    []Table `json:"tables"`
	Truncated bool    `json:"truncated,omitempty"`
}

// relationColumns is shared by the queries that return a Table. Only
// relations the role can read at least one column of are listed: an agent
// has no use for the others.
const relationColumns = `
	n.nspname,
	c.relname,
	CASE c.relkind
		WHEN 'r' THEN 'table'
		WHEN 'p' THEN 'partitioned table'
		WHEN 'v' THEN 'view'
		WHEN 'm' THEN 'materialized view'
		WHEN 'f' THEN 'foreign table'
	END,
	CASE WHEN c.reltuples >= 0 THEN c.reltuples::bigint END,
	obj_description(c.oid, 'pg_class')`

const listTablesQuery = `
SELECT` + relationColumns + `
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND NOT c.relispartition
  AND has_any_column_privilege(c.oid, 'SELECT')
  AND CASE WHEN $1 = ''
      THEN n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND n.nspname NOT LIKE 'pg\_toast%'
           AND n.nspname NOT LIKE 'pg\_temp\_%'
      ELSE n.nspname = $1
  END
ORDER BY n.nspname, c.relname
LIMIT $2`

// ListTables lists what the role may read in database, in schema or, when it
// is empty, in every schema but the system ones. Partitions are left out;
// their parent stands for them.
func (d *DB) ListTables(ctx context.Context, database, schema string) (*TableList, error) {
	database, err := d.resolve(ctx, database)
	if err != nil {
		return nil, err
	}
	list := &TableList{Database: database, Tables: []Table{}}
	err = d.catalogQuery(ctx, database, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, d.sql(ctx, listTablesQuery), schema, maxTables+1)
		if err != nil {
			return err
		}
		list.Tables, err = pgx.CollectRows(rows, scanTable)
		return err
	})
	if err != nil {
		return nil, d.explainError(err)
	}
	if len(list.Tables) > maxTables {
		list.Tables, list.Truncated = list.Tables[:maxTables], true
	}
	return list, nil
}

// TableColumn is one column of a described table.
type TableColumn struct {
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Nullable bool    `json:"nullable"`
	Default  *string `json:"default,omitempty"`
	// Generated is the expression of a generated column.
	Generated *string `json:"generated,omitempty"`
	Comment   *string `json:"comment,omitempty"`
	// Readable is false for a column the role is not granted.
	Readable bool `json:"readable"`
}

// Constraint is a constraint as PostgreSQL writes its definition.
type Constraint struct {
	Name       string `json:"name"`
	Definition string `json:"definition"`
}

// Reference is a foreign key of another table pointing at the described one,
// which is how an agent finds what joins to it.
type Reference struct {
	Table      string `json:"table"`
	Name       string `json:"name"`
	Definition string `json:"definition"`
}

// TableDescription is everything an agent needs to query a table well: its
// columns, keys, what refers to it, and which columns are indexed.
type TableDescription struct {
	Database string `json:"database"`
	Table
	Columns        []TableColumn `json:"columns"`
	Constraints    []Constraint  `json:"constraints"`
	ReferencedBy   []Reference   `json:"referenced_by"`
	Indexes        []string      `json:"indexes"`
	ViewDefinition *string       `json:"view_definition,omitempty"`
}

const describeRelationQuery = `
SELECT c.oid,` + relationColumns + `,
	CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid, true) END
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.oid = to_regclass($1)
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND has_any_column_privilege(c.oid, 'SELECT')`

const describeColumnsQuery = `
SELECT a.attname,
	format_type(a.atttypid, a.atttypmod),
	NOT a.attnotnull,
	CASE WHEN a.attgenerated = '' THEN pg_get_expr(d.adbin, d.adrelid) END,
	CASE WHEN a.attgenerated <> '' THEN pg_get_expr(d.adbin, d.adrelid) END,
	col_description(a.attrelid, a.attnum),
	has_column_privilege(a.attrelid, a.attnum, 'SELECT')
FROM pg_attribute a
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY a.attnum`

const describeConstraintsQuery = `
SELECT conname, pg_get_constraintdef(oid, true)
FROM pg_constraint
WHERE conrelid = $1
  -- PostgreSQL 18 keeps NOT NULL as constraints too; the columns say it.
  AND contype <> 'n'
ORDER BY CASE contype WHEN 'p' THEN 0 WHEN 'f' THEN 1 WHEN 'u' THEN 2 ELSE 3 END, conname`

const describeReferencesQuery = `
SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid, true)
FROM pg_constraint
WHERE confrelid = $1 AND contype = 'f'
  AND has_any_column_privilege(conrelid, 'SELECT')
ORDER BY 1, 2`

const describeIndexesQuery = `
SELECT pg_get_indexdef(indexrelid)
FROM pg_index
WHERE indrelid = $1
ORDER BY indisprimary DESC, indexrelid::regclass::text`

// DescribeTable describes table, written as a query would write it: name or
// schema.name, quoted where it needs to be, found along the search path.
func (d *DB) DescribeTable(ctx context.Context, database, table string) (*TableDescription, error) {
	database, err := d.resolve(ctx, database)
	if err != nil {
		return nil, err
	}
	desc := &TableDescription{Database: database}
	err = d.catalogQuery(ctx, database, func(conn *pgx.Conn) error {
		var oid uint32
		err := conn.QueryRow(ctx, d.sql(ctx, describeRelationQuery), table).Scan(&oid,
			&desc.Schema, &desc.Name, &desc.Kind, &desc.Rows, &desc.Comment, &desc.ViewDefinition)
		if err == pgx.ErrNoRows {
			return &policy.Rejection{
				Reason: fmt.Sprintf("There is no table %q that this server may read in %s", table, database),
				Hint:   "list_tables shows the ones there are; write it as schema.name when it is not on the search path",
			}
		}
		if err != nil {
			return err
		}

		rows, _ := conn.Query(ctx, d.sql(ctx, describeColumnsQuery), oid)
		if desc.Columns, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (TableColumn, error) {
			var c TableColumn
			err := r.Scan(&c.Name, &c.Type, &c.Nullable, &c.Default, &c.Generated, &c.Comment, &c.Readable)
			return c, err
		}); err != nil {
			return err
		}

		rows, _ = conn.Query(ctx, d.sql(ctx, describeConstraintsQuery), oid)
		if desc.Constraints, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Constraint, error) {
			var c Constraint
			err := r.Scan(&c.Name, &c.Definition)
			return c, err
		}); err != nil {
			return err
		}

		rows, _ = conn.Query(ctx, d.sql(ctx, describeReferencesQuery), oid)
		if desc.ReferencedBy, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Reference, error) {
			var ref Reference
			err := r.Scan(&ref.Table, &ref.Name, &ref.Definition)
			return ref, err
		}); err != nil {
			return err
		}

		rows, _ = conn.Query(ctx, d.sql(ctx, describeIndexesQuery), oid)
		desc.Indexes, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		var pgErr *pgconn.PgError
		// to_regclass refuses a malformed name rather than finding nothing.
		if errors.As(err, &pgErr) && (pgErr.Code == "42601" || pgErr.Code == "42602") {
			return nil, &policy.Rejection{
				Reason: fmt.Sprintf("%q is not a table name", table),
				Hint:   "Write it as name or schema.name, in double quotes where it has capitals or spaces",
			}
		}
		return nil, d.explainError(err)
	}
	return desc, nil
}

// catalogQuery runs fn in a read-only transaction with the limits, as every
// query of this server runs.
func (d *DB) catalogQuery(ctx context.Context, database string, fn func(*pgx.Conn) error) error {
	// A handful of quick statements, each within the statement timeout.
	ctx, cancel := context.WithTimeout(ctx, 2*d.limits.StatementTimeout+deadlineSlack)
	defer cancel()
	return d.withConn(ctx, database, func(conn *pgx.Conn) error {
		return d.readOnly(ctx, conn.PgConn(), func(*pgconn.PgConn) error {
			return fn(conn)
		})
	})
}

func scanTable(r pgx.CollectableRow) (Table, error) {
	var t Table
	err := r.Scan(&t.Schema, &t.Name, &t.Kind, &t.Rows, &t.Comment)
	return t, err
}
