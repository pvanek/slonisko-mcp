// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

// Package db runs checked queries against any database on one PostgreSQL
// server, read-only and within the configured limits, over a small pool of
// connections shared by all the databases.
package db
