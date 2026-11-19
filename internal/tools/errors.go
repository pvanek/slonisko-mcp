// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pvanek/slonisko-mcp/internal/policy"
)

// toolError turns an error into the text an agent reads: a refusal with its
// hint, or the server's error with everything PostgreSQL says about it, as
// that is what the agent needs to fix its query.
func toolError(err error) error {
	var r *policy.Rejection
	if errors.As(err, &r) {
		return fmt.Errorf("Refused: %s", r.Error())
	}

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		var b strings.Builder
		fmt.Fprintf(&b, "PostgreSQL error %s: %s", pgErr.Code, pgErr.Message)
		if pgErr.Detail != "" {
			fmt.Fprintf(&b, "\nDetail: %s", pgErr.Detail)
		}
		if pgErr.Hint != "" {
			fmt.Fprintf(&b, "\nHint: %s", pgErr.Hint)
		}
		if pgErr.Position > 0 {
			fmt.Fprintf(&b, "\nPosition: character %d of the query", pgErr.Position)
		}
		return errors.New(b.String())
	}

	if errors.Is(err, context.Canceled) {
		return errors.New("Cancelled")
	}
	// Connection failures and the like: not the agent's to fix, but it should
	// know the call did not happen. pgx keeps passwords out of these.
	return fmt.Errorf("The server could not do it: %v", err)
}

func isRejection(err error) bool {
	var r *policy.Rejection
	return errors.As(err, &r)
}
