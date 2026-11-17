// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/pvanek/slonisko-mcp/internal/config"
)

// The databases the tests run against, in one throwaway postgres:18 server
// shared by the package. The server connects as reader, a role like the one
// a deployment should use: it can log in, read what it is granted, and
// nothing else.
const (
	readerPassword = "reader-secret"
	ordersRows     = 200_000
)

var (
	// readerURL connects as reader to the database app.
	readerURL string
	// ownerURL connects as the superuser, for tests that look at the server
	// from outside.
	ownerURL string
)

const setupServer = `
CREATE ROLE reader LOGIN PASSWORD '` + readerPassword + `';
CREATE DATABASE other;
CREATE DATABASE secret;
REVOKE CONNECT ON DATABASE secret FROM PUBLIC;
CREATE DATABASE closed;
ALTER DATABASE closed ALLOW_CONNECTIONS false;
`

var setupApp = fmt.Sprintf(`
CREATE TABLE customers (
	id int PRIMARY KEY,
	name text NOT NULL
);
CREATE TABLE orders (
	id int PRIMARY KEY,
	customer_id int NOT NULL REFERENCES customers,
	total numeric(10, 2) NOT NULL,
	note text
);
INSERT INTO customers SELECT i, 'customer ' || i FROM generate_series(1, 1000) i;
INSERT INTO orders SELECT i, 1 + i %% 1000, i / 100.0, CASE WHEN i %% 2 = 0 THEN 'even' END
	FROM generate_series(1, %d) i;
CREATE INDEX ON orders (customer_id);
CREATE TABLE hidden (x int);
CREATE FUNCTION write_hidden() RETURNS int LANGUAGE sql SECURITY DEFINER
	AS 'INSERT INTO hidden VALUES (1) RETURNING x';
GRANT SELECT ON customers, orders TO reader;
CREATE SCHEMA sales;
CREATE TABLE sales.invoices (invoice_no int PRIMARY KEY, order_ref int NOT NULL);
INSERT INTO sales.invoices SELECT i, i FROM generate_series(1, 1000) i;
GRANT USAGE ON SCHEMA sales TO reader;
GRANT SELECT ON sales.invoices TO reader;
ANALYZE;
`, ordersRows)

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		// Only the tests that need no server run; they check for readerURL.
		os.Exit(m.Run())
	}

	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:18",
		postgres.WithDatabase("app"),
		postgres.WithUsername("owner"),
		postgres.WithPassword("owner-secret"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		log.Fatalf("starting postgres:18 (is Docker running? -short skips these tests): %v", err)
	}

	code := func() int {
		defer func() {
			if err := container.Terminate(context.Background()); err != nil {
				log.Printf("stopping the container: %v", err)
			}
		}()

		ownerURL, err = container.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			log.Printf("connection string: %v", err)
			return 1
		}
		if err := execAll(ctx, ownerURL, setupServer, setupApp); err != nil {
			log.Printf("setting up: %v", err)
			return 1
		}
		readerURL = strings.Replace(ownerURL, "owner:owner-secret@", "reader:"+readerPassword+"@", 1)
		return m.Run()
	}()
	os.Exit(code)
}

func execAll(ctx context.Context, url string, scripts ...string) error {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	for _, script := range scripts {
		// CREATE DATABASE cannot run in the implicit transaction of a
		// multi-statement simple query, so one statement at a time.
		for _, stmt := range strings.Split(script, ";\n") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := conn.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("%s: %w", strings.TrimSpace(stmt), err)
			}
		}
	}
	return nil
}

// openTest opens a DB connected as reader, with limits changed by adjust,
// and closes it when the test ends.
func openTest(t *testing.T, adjust func(*config.Config)) *DB {
	t.Helper()
	if readerURL == "" {
		t.Skip("needs the postgres:18 container, which -short leaves out")
	}
	cfg := config.Config{
		DatabaseURL:    readerURL,
		MaxConnections: 3,
		Limits:         config.DefaultLimits,
	}
	if adjust != nil {
		adjust(&cfg)
	}
	d, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}
