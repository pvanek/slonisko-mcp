// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"errors"
	"sync"
	"time"
)

// closer is what the pool needs of a connection.
type closer interface {
	Close(ctx context.Context) error
}

var errPoolClosed = errors.New("the connection pool is closed")

// closeTimeout bounds closing one connection, which may wait on the network.
const closeTimeout = 5 * time.Second

// pool keeps connections to any number of databases, with at most max of
// them open at once, idle or busy, across all databases together. A pool per
// database would let an agent that wanders over many databases hold many
// times the cap; here, when the cap is reached, an idle connection to some
// other database is closed to make room.
type pool[C closer] struct {
	connect     func(ctx context.Context, database string) (C, error)
	max         int
	idleTimeout time.Duration
	now         func() time.Time

	mu     sync.Mutex
	open   int
	idle   []idleConn[C] // oldest first
	closed bool
	// changed is closed and replaced whenever a slot or an idle connection
	// may have become free, waking everyone waiting for one.
	changed chan struct{}
}

type idleConn[C closer] struct {
	database string
	conn     C
	since    time.Time
}

func newPool[C closer](max int, idleTimeout time.Duration,
	connect func(ctx context.Context, database string) (C, error)) *pool[C] {
	return &pool[C]{
		connect:     connect,
		max:         max,
		idleTimeout: idleTimeout,
		now:         time.Now,
		changed:     make(chan struct{}),
	}
}

// acquire returns a connection to database, waiting for one to become free
// until ctx ends. Every connection acquired must be given back by release.
func (p *pool[C]) acquire(ctx context.Context, database string) (C, error) {
	var zero C
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return zero, errPoolClosed
		}

		// The most recently used one is the likeliest to still be alive.
		for i := len(p.idle) - 1; i >= 0; i-- {
			if p.idle[i].database == database {
				c := p.idle[i].conn
				p.idle = append(p.idle[:i], p.idle[i+1:]...)
				p.mu.Unlock()
				return c, nil
			}
		}

		if p.open < p.max {
			p.open++
			p.mu.Unlock()
			return p.dial(ctx, database)
		}

		if len(p.idle) > 0 {
			// The slot passes from the closed connection to the new one, so
			// open stays the same.
			victim := p.idle[0]
			p.idle = p.idle[1:]
			p.mu.Unlock()
			closeConn(victim.conn)
			return p.dial(ctx, database)
		}

		wait := p.changed
		p.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
}

// dial opens a connection in a slot already counted in open, and gives the
// slot back if it fails.
func (p *pool[C]) dial(ctx context.Context, database string) (C, error) {
	c, err := p.connect(ctx, database)
	if err != nil {
		p.mu.Lock()
		p.open--
		p.signal()
		p.mu.Unlock()
	}
	return c, err
}

// release gives a connection back. One that may be in an unknown state, after
// an error or a cancelled query, is not reusable and is closed.
func (p *pool[C]) release(database string, c C, reusable bool) {
	p.mu.Lock()
	if reusable && !p.closed {
		p.idle = append(p.idle, idleConn[C]{database: database, conn: c, since: p.now()})
		p.signal()
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	p.closeAndFree(c)
}

// closeAndFree closes a connection counted in open and only then gives its
// slot back: until the close is done the server still counts it.
func (p *pool[C]) closeAndFree(c C) {
	closeConn(c)
	p.mu.Lock()
	p.open--
	p.signal()
	p.mu.Unlock()
}

// reap closes the connections idle for longer than idleTimeout, so that an
// unused server holds nothing open on the database.
func (p *pool[C]) reap() {
	p.mu.Lock()
	cutoff := p.now().Add(-p.idleTimeout)
	var stale []C
	kept := p.idle[:0]
	for _, ic := range p.idle {
		if ic.since.Before(cutoff) {
			stale = append(stale, ic.conn)
		} else {
			kept = append(kept, ic)
		}
	}
	p.idle = kept
	p.mu.Unlock()

	for _, c := range stale {
		p.closeAndFree(c)
	}
}

// runReaper calls reap every interval until ctx ends.
func (p *pool[C]) runReaper(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.reap()
		}
	}
}

// close closes the idle connections and makes acquire fail from now on;
// connections in use are closed as they are released.
func (p *pool[C]) close() {
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.closed = true
	p.signal()
	p.mu.Unlock()

	for _, ic := range idle {
		p.closeAndFree(ic.conn)
	}
}

// stats reports the connections open and idle, for tests and health checks.
func (p *pool[C]) stats() (open, idle int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.open, len(p.idle)
}

// signal must be called with mu held.
func (p *pool[C]) signal() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func closeConn[C closer](c C) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	_ = c.Close(ctx)
}
