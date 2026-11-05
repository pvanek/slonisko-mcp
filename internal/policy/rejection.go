// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package policy decides whether a query may run: what kind of statement it
// is, which functions it calls, and what its plan says it will cost. It does
// no I/O, so every rule is tested without a server.
//
// None of this is the security boundary; a read-only role with only the
// grants it needs is. The policy keeps an agent from hurting the server by
// accident, and tells it what to change when it is refused.
package policy

// Rejection is why a query was refused, written for the agent that sent it:
// Hint says what to change so that it is accepted.
type Rejection struct {
	Reason string
	Hint   string
}

func (r *Rejection) Error() string {
	if r.Hint == "" {
		return r.Reason
	}
	return r.Reason + ". " + r.Hint
}

func reject(reason, hint string) *Rejection {
	return &Rejection{Reason: reason, Hint: hint}
}
