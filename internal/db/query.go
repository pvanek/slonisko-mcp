// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pvanek/slonisko-mcp/internal/policy"
)

const (
	cursorName    = "slonisko_mcp"
	declarePrefix = "DECLARE " + cursorName + " NO SCROLL CURSOR FOR\n"
	explainPrefix = "EXPLAIN (FORMAT JSON)\n"
	explainText   = "EXPLAIN\n"

	// maxLockWait is how long a query may wait for a lock. A read waits only
	// behind DDL, and while it waits, everything else that wants the table
	// queues behind it: it must give up quickly.
	maxLockWait = 2 * time.Second
	// deadlineSlack is how much longer than the statement timeout the client
	// waits for the server before it gives up on the connection itself.
	deadlineSlack = 5 * time.Second
)

// Column is one column of a result.
type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Truncation says why a result has fewer rows than the query would return.
type Truncation string

const (
	NotTruncated     Truncation = ""
	TruncatedByRows  Truncation = "rows"
	TruncatedByBytes Truncation = "bytes"
)

// Result is what a query returned, values in PostgreSQL's own text form;
// nil is NULL.
type Result struct {
	Database  string
	Columns   []Column
	Rows      [][]*string
	Truncated Truncation
	Plan      policy.PlanSummary
	Elapsed   time.Duration
}

// Query runs sql on database ("" for the default) if the policy accepts it,
// with the catalog when it needs it, and its plan is cheap enough, and returns at most the configured rows and
// bytes of its result.
func (d *DB) Query(ctx context.Context, database, sql string) (*Result, error) {
	start := time.Now()
	q, err := policy.Parse(sql)
	if err != nil {
		return nil, err
	}
	text := q.Text()
	database, err = d.resolve(ctx, database)
	if err != nil {
		return nil, err
	}

	// Two statements do the work (EXPLAIN, FETCH), each within the
	// statement timeout.
	ctx, cancel := context.WithTimeout(ctx, 2*d.limits.StatementTimeout+deadlineSlack)
	defer cancel()

	res := &Result{Database: database}
	err = d.withConn(ctx, database, func(conn *pgx.Conn) error {
		return d.readOnly(ctx, conn.PgConn(), func(pc *pgconn.PgConn) error {
			if err := d.checkColumns(ctx, conn, q); err != nil {
				return err
			}
			plan, err := d.explainJSON(ctx, pc, text)
			if err != nil {
				return err
			}
			if res.Plan, err = policy.CheckPlan(plan, d.limits.MaxCost); err != nil {
				return err
			}

			if err := d.execParams(ctx, pc, declarePrefix, text); err != nil {
				return err
			}
			return d.fetch(ctx, conn, res)
		})
	})
	if err != nil {
		return nil, d.explainError(err)
	}
	res.Elapsed = time.Since(start)
	return res, nil
}

// fetch reads the cursor: one row more than allowed, to tell a result that
// fits exactly from one that does not.
func (d *DB) fetch(ctx context.Context, conn *pgx.Conn, res *Result) error {
	// A query of its own, which may be stopped halfway: the rows already
	// sent by the server are then not read, and the connection is closed
	// instead of reused.
	fetchCtx, stop := context.WithCancel(ctx)
	defer stop()

	rr := conn.PgConn().ExecParams(fetchCtx,
		d.sql(ctx, fmt.Sprintf("FETCH FORWARD %d FROM %s", d.limits.MaxRows+1, cursorName)),
		nil, nil, nil, nil)

	for _, f := range rr.FieldDescriptions() {
		res.Columns = append(res.Columns, Column{Name: f.Name, Type: typeName(conn, f.DataTypeOID)})
	}

	var size int64
	for rr.NextRow() {
		if len(res.Rows) == d.limits.MaxRows {
			res.Truncated = TruncatedByRows
			break
		}
		values := rr.Values()
		var rowSize int64
		row := make([]*string, len(values))
		for i, v := range values {
			if v != nil {
				s := string(v)
				row[i] = &s
				rowSize += int64(len(v))
			}
		}
		if size+rowSize > d.limits.MaxBytes {
			res.Truncated = TruncatedByBytes
			stop()
			break
		}
		size += rowSize
		res.Rows = append(res.Rows, row)
	}

	_, err := rr.Close()
	if res.Truncated == TruncatedByBytes {
		// The error is the cancellation, which was the point.
		return nil
	}
	return err
}

// Explanation is a query's plan as EXPLAIN prints it, and whether the cost
// gate would let it run.
type Explanation struct {
	Database string
	Plan     string
	Summary  policy.PlanSummary
	// Refusal is why Query would refuse it, or empty when it would run.
	Refusal string
}

// Explain plans sql on database without running it. A query too expensive to
// run is still explained, with the reason it would be refused: that is
// exactly when an agent needs to see the plan.
func (d *DB) Explain(ctx context.Context, database, sql string) (*Explanation, error) {
	q, err := policy.Parse(sql)
	if err != nil {
		return nil, err
	}
	text := q.Text()
	database, err = d.resolve(ctx, database)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, 2*d.limits.StatementTimeout+deadlineSlack)
	defer cancel()

	ex := &Explanation{Database: database}
	err = d.withConn(ctx, database, func(conn *pgx.Conn) error {
		return d.readOnly(ctx, conn.PgConn(), func(pc *pgconn.PgConn) error {
			if err := d.checkColumns(ctx, conn, q); err != nil {
				return err
			}
			plan, err := d.explainJSON(ctx, pc, text)
			if err != nil {
				return err
			}
			ex.Summary, err = policy.CheckPlan(plan, d.limits.MaxCost)
			var r *policy.Rejection
			switch {
			case errors.As(err, &r):
				ex.Refusal = r.Error()
			case err != nil:
				return err
			}

			lines, err := d.readAll(ctx, pc, explainText, text)
			if err != nil {
				return err
			}
			for _, l := range lines {
				ex.Plan += l + "\n"
			}
			return nil
		})
	})
	if err != nil {
		return nil, d.explainError(err)
	}
	return ex, nil
}

// readOnly runs fn in a read-only transaction with this server's limits, and
// rolls it back: nothing a query does is ever kept.
func (d *DB) readOnly(ctx context.Context, pc *pgconn.PgConn, fn func(*pgconn.PgConn) error) error {
	timeout := d.limits.StatementTimeout.Milliseconds()
	lockWait := min(maxLockWait, d.limits.StatementTimeout).Milliseconds()
	// Our own statements, with nothing from outside in them: the simple
	// protocol is fine here, and saves round trips.
	setup := d.sql(ctx, "BEGIN READ ONLY;") + fmt.Sprintf(
		" SET LOCAL statement_timeout = %d;"+
			" SET LOCAL lock_timeout = %d;"+
			" SET LOCAL idle_in_transaction_session_timeout = %d",
		timeout, lockWait, timeout)
	if err := pc.Exec(ctx, setup).Close(); err != nil {
		return err
	}

	err := fn(pc)

	if !pc.IsClosed() {
		if rbErr := pc.Exec(ctx, d.sql(ctx, "ROLLBACK")).Close(); err == nil {
			err = rbErr
		}
	}
	return err
}

// execParams runs prefix+text through the extended protocol, which, unlike
// the simple one, refuses more than one statement: a second line of defence
// behind the parser.
func (d *DB) execParams(ctx context.Context, pc *pgconn.PgConn, prefix, text string) error {
	prefix = d.sql(ctx, prefix)
	_, err := pc.ExecParams(ctx, prefix+text, nil, nil, nil, nil).Close()
	return withPosition(err, prefix)
}

// readAll runs prefix+text and returns the first column of every row.
func (d *DB) readAll(ctx context.Context, pc *pgconn.PgConn, prefix, text string) ([]string, error) {
	prefix = d.sql(ctx, prefix)
	rr := pc.ExecParams(ctx, prefix+text, nil, nil, nil, nil)
	var out []string
	for rr.NextRow() {
		out = append(out, string(rr.Values()[0]))
	}
	_, err := rr.Close()
	return out, withPosition(err, prefix)
}

func (d *DB) explainJSON(ctx context.Context, pc *pgconn.PgConn, text string) ([]byte, error) {
	rows, err := d.readAll(ctx, pc, explainPrefix, text)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, fmt.Errorf("EXPLAIN returned %d rows", len(rows))
	}
	return []byte(rows[0]), nil
}

// withPosition makes the position of a syntax or semantic error count from
// the start of the agent's query rather than of the statement sent, which
// has prefix in front of it.
func withPosition(err error, prefix string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Position > 0 {
		shift := int32(utf8.RuneCountInString(prefix))
		if pgErr.Position > shift {
			pgErr.Position -= shift
		} else {
			pgErr.Position = 0
		}
	}
	return err
}

// explainError turns the server running out of time into a rejection the
// agent can act on; other errors are returned as they are.
func (d *DB) explainError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		if errors.Is(err, context.DeadlineExceeded) {
			return &policy.Rejection{
				Reason: "The query did not finish in time",
				Hint:   "Narrow it with a WHERE clause on indexed columns, aggregate, or add a LIMIT",
			}
		}
		return err
	}
	switch pgErr.Code {
	case "57014": // query_canceled, here by statement_timeout
		return &policy.Rejection{
			Reason: fmt.Sprintf("The query ran longer than this server's limit of %s",
				d.limits.StatementTimeout),
			Hint: "Narrow it with a WHERE clause on indexed columns, aggregate, or add a LIMIT",
		}
	case "55P03": // lock_not_available
		return &policy.Rejection{
			Reason: "A table the query reads is locked by a schema change",
			Hint:   "Try again in a little while",
		}
	}
	return err
}

func typeName(conn *pgx.Conn, oid uint32) string {
	if t, ok := conn.TypeMap().TypeForOID(oid); ok {
		return t.Name
	}
	return fmt.Sprintf("oid %d", oid)
}
