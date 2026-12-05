// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/pvanek/slonisko-mcp/internal/config"
	"github.com/pvanek/slonisko-mcp/internal/policy"
)

const (
	applicationName = "slonisko-mcp"
	idleTimeout     = 5 * time.Minute
	reapInterval    = time.Minute
	// databaseListTTL is how long the list of databases is trusted: a new
	// database shows up within it, and an agent naming databases does not
	// cost a catalog query each time.
	databaseListTTL = time.Minute
)

// DB serves every database on one server that its role may connect to.
type DB struct {
	// comment says, before every statement sent, where it comes from; the
	// user it is run for, if known, follows it.
	comment   string
	base      *pgx.ConnConfig
	defaultDB string
	limits    config.Limits
	pool      *pool[*pgx.Conn]
	stop      context.CancelFunc

	listMu   sync.Mutex
	list     []string
	listTime time.Time
}

// Open prepares connections as cfg describes; it does not connect, so a
// server that starts before its database does is still fine.
func Open(cfg config.Config) (*DB, error) {
	base, err := pgx.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		// pgx leaves the password out of its parse errors.
		return nil, fmt.Errorf("%sDB_URL: %w", config.Prefix, err)
	}
	if base.Database == "" {
		return nil, fmt.Errorf("%sDB_URL names no database", config.Prefix)
	}
	if _, set := base.RuntimeParams["application_name"]; !set {
		base.RuntimeParams["application_name"] = applicationName
	}

	comment := cfg.QueryComment
	if comment == "" {
		// The application name may come from the URL or PGAPPNAME, which
		// nobody checked for what would end a comment.
		comment = base.RuntimeParams["application_name"]
		if config.CheckQueryComment(comment) != nil {
			comment = applicationName
		}
	}

	d := &DB{comment: comment, base: base, defaultDB: base.Database, limits: cfg.Limits}
	d.pool = newPool(cfg.MaxConnections, idleTimeout, d.connect)

	ctx, stop := context.WithCancel(context.Background())
	d.stop = stop
	go d.pool.runReaper(ctx, reapInterval)
	return d, nil
}

// Close closes the connections; queries still running end with an error.
func (d *DB) Close() {
	d.stop()
	d.pool.close()
}

// DefaultDatabase is the database of SLONISKO_MCP_DB_URL, used when a tool is
// given none.
func (d *DB) DefaultDatabase() string {
	return d.defaultDB
}

func (d *DB) connect(ctx context.Context, database string) (*pgx.Conn, error) {
	cfg := d.base.Copy()
	cfg.Database = database
	return pgx.ConnectConfig(ctx, cfg)
}

// Databases lists the databases the role may connect to, by name.
func (d *DB) Databases(ctx context.Context) ([]string, error) {
	d.listMu.Lock()
	defer d.listMu.Unlock()
	if d.list != nil && time.Since(d.listTime) < databaseListTTL {
		return slices.Clone(d.list), nil
	}

	var names []string
	err := d.withConn(ctx, d.defaultDB, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, d.sql(ctx, `
			SELECT datname
			FROM pg_database
			WHERE datallowconn
			  AND NOT datistemplate
			  AND has_database_privilege(datname, 'CONNECT')
			ORDER BY datname`))
		if err != nil {
			return err
		}
		names, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("listing databases: %w", err)
	}
	d.list, d.listTime = names, time.Now()
	return slices.Clone(names), nil
}

// sql puts the comment that says where a statement comes from, and for whom,
// before it: /* slonisko-mcp user=corp:alice */.
func (d *DB) sql(ctx context.Context, statement string) string {
	comment := d.comment
	if user := UserFrom(ctx); user != "" {
		comment += " user=" + commentSafe(user)
	}
	return "/* " + comment + " */ " + statement
}

type userKey struct{}

// WithUser says who the statements run with ctx are for, so the comment
// before each can name them.
func WithUser(ctx context.Context, user string) context.Context {
	return context.WithValue(ctx, userKey{}, user)
}

// UserFrom is the user WithUser put into ctx, or "".
func UserFrom(ctx context.Context) string {
	user, _ := ctx.Value(userKey{}).(string)
	return user
}

// maxCommentUser bounds a user's name in a comment.
const maxCommentUser = 100

// commentSafe makes a user's name, which comes from a token or an identity
// provider and was checked by nobody, safe inside a comment: without * there
// is no */ to end it and no /* to nest another, and without control
// characters the statement stays one line in a log.
func commentSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '*':
			return '_'
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxCommentUser {
		s = string(r[:maxCommentUser])
	}
	return s
}

// resolve turns a database a tool was given into one to connect to: the
// default when it is empty, and only one of those Databases lists, so that
// an agent cannot reach templates or databases it has no grant on.
func (d *DB) resolve(ctx context.Context, database string) (string, error) {
	if database == "" {
		return d.defaultDB, nil
	}
	names, err := d.Databases(ctx)
	if err != nil {
		return "", err
	}
	if !slices.Contains(names, database) {
		return "", &policy.Rejection{
			Reason: fmt.Sprintf("There is no database %q that this server may use", database),
			Hint:   "list_databases shows the ones there are",
		}
	}
	return database, nil
}

// withConn runs fn on a connection to database. The connection goes back to
// the pool only when it is known to be clean: open, outside a transaction,
// and not interrupted by the context.
func (d *DB) withConn(ctx context.Context, database string, fn func(*pgx.Conn) error) error {
	conn, err := d.pool.acquire(ctx, database)
	if err != nil {
		return err
	}
	err = fn(conn)
	reusable := !conn.IsClosed() && conn.PgConn().TxStatus() == 'I' && ctx.Err() == nil
	d.pool.release(database, conn, reusable)
	return err
}
