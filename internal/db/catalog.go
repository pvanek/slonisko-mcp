// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/pvanek/slonisko-mcp/internal/policy"
)

// columnsQuery finds, for each table as a query writes it, the columns of
// the relation that name resolves to on the connection's search path: the
// same one the query itself will read. A name that resolves to nothing is
// left out, and stays unknown to the policy.
const columnsQuery = `
SELECT t.schema, t.name, a.attname
FROM unnest($1::text[], $2::text[]) AS t(schema, name)
JOIN pg_attribute a ON a.attrelid = to_regclass(
	CASE WHEN t.schema = '' THEN quote_ident(t.name)
	     ELSE quote_ident(t.schema) || '.' || quote_ident(t.name) END)
WHERE a.attnum > 0 AND NOT a.attisdropped
ORDER BY a.attnum`

// readColumns reads the columns of the tables a query names.
func (d *DB) readColumns(ctx context.Context, conn *pgx.Conn, tables []policy.TableName) (policy.MapCatalog, error) {
	schemas := make([]string, len(tables))
	names := make([]string, len(tables))
	for i, t := range tables {
		schemas[i], names[i] = t.Schema, t.Name
	}
	rows, err := conn.Query(ctx, d.sql(ctx, columnsQuery), schemas, names)
	if err != nil {
		return nil, err
	}
	catalog := policy.MapCatalog{}
	var t policy.TableName
	var column string
	_, err = pgx.ForEachRow(rows, []any{&t.Schema, &t.Name, &column}, func() error {
		catalog[t] = append(catalog[t], column)
		return nil
	})
	return catalog, err
}

// checkColumns finishes the policy's join check with the catalog, when the
// check could not decide without it.
func (d *DB) checkColumns(ctx context.Context, conn *pgx.Conn, q *policy.Query) error {
	if !q.NeedsCatalog() {
		return nil
	}
	catalog, err := d.readColumns(ctx, conn, q.Tables())
	if err != nil {
		return err
	}
	return q.CheckColumns(catalog)
}
