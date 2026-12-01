package core

import "sync"

// Flight runs one call at a time; callers arriving while it runs share its
// result (like golang.org/x/sync/singleflight, for a single key).
type Flight[T any] struct {
	mu   sync.Mutex
	call *flightCall[T]
}

type flightCall[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// Do runs fn unless a call is running, in which case it waits for that one.
// joined reports whether the result came from another caller's run.
func (f *Flight[T]) Do(fn func() (T, error)) (val T, err error, joined bool) {
	f.mu.Lock()
	if c := f.call; c != nil {
		f.mu.Unlock()
		<-c.done
		return c.val, c.err, true
	}
	c := &flightCall[T]{done: make(chan struct{})}
	f.call = c
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.call = nil
		f.mu.Unlock()
		close(c.done)
	}()
	c.val, c.err = fn()
	return c.val, c.err, false
}

// Running reports whether a call is in progress.
func (f *Flight[T]) Running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.call != nil
}
