// SPDX-FileCopyrightText: 2026 Petr Vanek
// SPDX-License-Identifier: GPL-3.0-or-later

package db

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeConn struct {
	id       int
	database string
	closed   atomic.Bool
}

func (c *fakeConn) Close(context.Context) error {
	c.closed.Store(true)
	return nil
}

type fakeServer struct {
	mu     sync.Mutex
	next   int
	opened []*fakeConn
	fail   error
}

func (s *fakeServer) connect(_ context.Context, database string) (*fakeConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return nil, s.fail
	}
	s.next++
	c := &fakeConn{id: s.next, database: database}
	s.opened = append(s.opened, c)
	return c, nil
}

func (s *fakeServer) liveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.opened {
		if !c.closed.Load() {
			n++
		}
	}
	return n
}

func newTestPool(max int) (*pool[*fakeConn], *fakeServer) {
	s := &fakeServer{}
	return newPool(max, time.Minute, s.connect), s
}

func mustAcquire(t *testing.T, p *pool[*fakeConn], database string) *fakeConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := p.acquire(ctx, database)
	if err != nil {
		t.Fatalf("acquire(%s): %v", database, err)
	}
	if c.database != database {
		t.Fatalf("acquire(%s) gave a connection to %s", database, c.database)
	}
	return c
}

func checkStats(t *testing.T, p *pool[*fakeConn], wantOpen, wantIdle int) {
	t.Helper()
	if open, idle := p.stats(); open != wantOpen || idle != wantIdle {
		t.Errorf("open, idle = %d, %d; want %d, %d", open, idle, wantOpen, wantIdle)
	}
}

func TestPoolReusesConnectionToTheSameDatabase(t *testing.T) {
	p, _ := newTestPool(3)
	a := mustAcquire(t, p, "app")
	p.release("app", a, true)
	if b := mustAcquire(t, p, "app"); b != a {
		t.Errorf("got connection %d, want the idle %d", b.id, a.id)
	}
	checkStats(t, p, 1, 0)
}

func TestPoolEvictsIdleConnectionOfOtherDatabaseAtTheCap(t *testing.T) {
	p, s := newTestPool(2)
	a := mustAcquire(t, p, "a")
	b := mustAcquire(t, p, "b")
	p.release("a", a, true)
	p.release("b", b, true)

	c := mustAcquire(t, p, "c")
	if !a.closed.Load() || b.closed.Load() {
		t.Errorf("closed a=%v b=%v; want the oldest idle (a) closed", a.closed.Load(), b.closed.Load())
	}
	checkStats(t, p, 2, 1)
	if n := s.liveCount(); n != 2 {
		t.Errorf("%d connections live on the server, want 2", n)
	}
	p.release("c", c, true)
}

func TestPoolWaitsAtTheCapUntilRelease(t *testing.T) {
	p, _ := newTestPool(1)
	a := mustAcquire(t, p, "app")

	got := make(chan *fakeConn)
	go func() {
		c, err := p.acquire(context.Background(), "other")
		if err != nil {
			t.Error(err)
		}
		got <- c
	}()

	select {
	case <-got:
		t.Fatal("acquire did not wait for the only connection")
	case <-time.After(50 * time.Millisecond):
	}

	p.release("app", a, true)
	select {
	case c := <-got:
		if c.database != "other" || !a.closed.Load() {
			t.Errorf("got %s, a closed=%v", c.database, a.closed.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("acquire still waiting after release")
	}
	checkStats(t, p, 1, 0)
}

func TestPoolWaitEndsWithContext(t *testing.T) {
	p, _ := newTestPool(1)
	mustAcquire(t, p, "app")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := p.acquire(ctx, "app"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("acquire = %v, want DeadlineExceeded", err)
	}
	checkStats(t, p, 1, 0)
}

func TestPoolFailedConnectFreesTheSlot(t *testing.T) {
	p, s := newTestPool(1)
	s.fail = errors.New("no route to host")
	if _, err := p.acquire(context.Background(), "app"); err == nil {
		t.Fatal("acquire succeeded")
	}
	checkStats(t, p, 0, 0)

	s.fail = nil
	mustAcquire(t, p, "app")
}

func TestPoolClosesUnreusableConnections(t *testing.T) {
	p, _ := newTestPool(2)
	a := mustAcquire(t, p, "app")
	p.release("app", a, false)
	if !a.closed.Load() {
		t.Error("unreusable connection left open")
	}
	checkStats(t, p, 0, 0)
	if b := mustAcquire(t, p, "app"); b == a {
		t.Error("unreusable connection handed out again")
	}
}

func TestPoolReapClosesOnlyStaleConnections(t *testing.T) {
	p, _ := newTestPool(3)
	now := time.Unix(1_000_000, 0)
	p.now = func() time.Time { return now }

	old := mustAcquire(t, p, "a")
	p.release("a", old, true)
	now = now.Add(2 * time.Minute)
	fresh := mustAcquire(t, p, "b")
	p.release("b", fresh, true)

	p.reap()
	if !old.closed.Load() || fresh.closed.Load() {
		t.Errorf("closed old=%v fresh=%v", old.closed.Load(), fresh.closed.Load())
	}
	checkStats(t, p, 1, 1)
}

func TestPoolClose(t *testing.T) {
	p, _ := newTestPool(2)
	idle := mustAcquire(t, p, "a")
	busy := mustAcquire(t, p, "b")
	p.release("a", idle, true)

	p.close()
	if !idle.closed.Load() {
		t.Error("idle connection left open")
	}
	if _, err := p.acquire(context.Background(), "a"); !errors.Is(err, errPoolClosed) {
		t.Errorf("acquire after close = %v", err)
	}

	p.release("b", busy, true)
	if !busy.closed.Load() {
		t.Error("connection released after close left open")
	}
	checkStats(t, p, 0, 0)
}

// Many goroutines over several databases: the server never sees more than
// the cap, and nothing is leaked when they are done.
func TestPoolNeverExceedsTheCap(t *testing.T) {
	const max = 3
	p, s := newTestPool(max)
	databases := []string{"a", "b", "c", "d", "e"}

	var wg sync.WaitGroup
	var peak atomic.Int32
	for i := range 50 {
		wg.Go(func() {
			database := databases[i%len(databases)]
			for range 20 {
				c, err := p.acquire(context.Background(), database)
				if err != nil {
					t.Error(err)
					return
				}
				if n := int32(s.liveCount()); n > peak.Load() {
					peak.Store(n)
				}
				p.release(database, c, i%7 != 0)
			}
		})
	}
	wg.Wait()

	if peak.Load() > max {
		t.Errorf("peak of %d connections, cap %d", peak.Load(), max)
	}
	open, idle := p.stats()
	if open != idle || open > max || s.liveCount() != open {
		t.Errorf("open=%d idle=%d live=%d", open, idle, s.liveCount())
	}
}
