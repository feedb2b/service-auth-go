package core

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Clock is the time source of every timer and wait in the module, so tests
// can replace it.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
	// Sleep waits for d, or returns ctx.Err() when ctx ends first.
	Sleep(ctx context.Context, d time.Duration) error
}

type Timer interface{ Stop() bool }

// RealClock uses the time package.
type RealClock struct{}

func (RealClock) Now() time.Time                            { return time.Now() }
func (RealClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }
func (RealClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// FakeClock is a manual clock for tests. Time moves only with Advance.
type FakeClock struct {
	mu      sync.Mutex
	now     time.Time
	seq     int
	waiters []*fakeWaiter
}

type fakeWaiter struct {
	at      time.Time
	seq     int
	f       func()
	ch      chan struct{}
	stopped bool
}

func NewFakeClock(start time.Time) *FakeClock { return &FakeClock{now: start} }

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *FakeClock) add(d time.Duration, f func(), ch chan struct{}) *fakeWaiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	w := &fakeWaiter{at: c.now.Add(d), seq: c.seq, f: f, ch: ch}
	c.waiters = append(c.waiters, w)
	return w
}

type fakeTimer struct {
	c *FakeClock
	w *fakeWaiter
}

func (t fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	for i, w := range t.c.waiters {
		if w == t.w {
			t.c.waiters = append(t.c.waiters[:i], t.c.waiters[i+1:]...)
			return true
		}
	}
	return false
}

func (c *FakeClock) AfterFunc(d time.Duration, f func()) Timer {
	return fakeTimer{c, c.add(d, f, nil)}
}

func (c *FakeClock) Sleep(ctx context.Context, d time.Duration) error {
	ch := make(chan struct{})
	w := c.add(d, nil, ch)
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		fakeTimer{c, w}.Stop()
		return ctx.Err()
	}
}

// Advance moves time forward by d, firing every timer and sleep that falls
// due, in order. Callbacks run synchronously; woken sleeps get a moment to
// run before the next one fires.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	target := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		sort.SliceStable(c.waiters, func(i, j int) bool {
			if c.waiters[i].at.Equal(c.waiters[j].at) {
				return c.waiters[i].seq < c.waiters[j].seq
			}
			return c.waiters[i].at.Before(c.waiters[j].at)
		})
		if len(c.waiters) == 0 || c.waiters[0].at.After(target) {
			c.now = target
			c.mu.Unlock()
			return
		}
		w := c.waiters[0]
		c.waiters = c.waiters[1:]
		if w.at.After(c.now) {
			c.now = w.at
		}
		c.mu.Unlock()
		if w.f != nil {
			w.f()
		}
		if w.ch != nil {
			close(w.ch)
		}
		settle()
	}
}

// Pending is the number of timers and sleeps waiting.
func (c *FakeClock) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiters)
}

// WaitPending blocks until at least n timers/sleeps are waiting (or 2 s pass).
func (c *FakeClock) WaitPending(n int) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.Pending() >= n {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

// settle lets goroutines woken by a fake timer run before time moves on.
func settle() {
	for i := 0; i < 20; i++ {
		time.Sleep(200 * time.Microsecond)
	}
}
