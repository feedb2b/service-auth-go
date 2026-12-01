package core

import (
	"context"
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i, w := range want {
		if got := Backoff(i+1, 0.5); got != w*time.Second {
			t.Errorf("n=%d: got %v, want %v", i+1, got, w*time.Second)
		}
	}
	if got := Backoff(3, 0); got != 2*time.Second {
		t.Errorf("low jitter: %v", got)
	}
	if got := Backoff(20, 0.999999); got != 45*time.Second {
		t.Errorf("high jitter cap: %v", got)
	}
}

func TestParseInt(t *testing.T) {
	if v, err := ParseInt("x", ""); v != nil || err != nil {
		t.Errorf("empty: %v %v", v, err)
	}
	if v, _ := ParseInt("x", " 3.9 "); v == nil || *v != 3 {
		t.Errorf("floor: %v", v)
	}
	if _, err := ParseInt("x", "abc"); err == nil {
		t.Error("non-number accepted")
	}
}

func TestFakeClock(t *testing.T) {
	c := NewFakeClock(time.Unix(0, 0))
	fired := false
	c.AfterFunc(time.Second, func() { fired = true })
	woke := make(chan struct{})
	go func() { _ = c.Sleep(context.Background(), 2*time.Second); close(woke) }()
	c.WaitPending(2)
	c.Advance(time.Second)
	if !fired {
		t.Fatal("timer not fired")
	}
	select {
	case <-woke:
		t.Fatal("sleep woke early")
	default:
	}
	c.Advance(time.Second)
	<-woke
}

func TestFlightJoins(t *testing.T) {
	var f Flight[int]
	release := make(chan struct{})
	calls := 0
	results := make(chan bool, 2)
	run := func() {
		_, _, joined := f.Do(func() (int, error) { calls++; <-release; return 1, nil })
		results <- joined
	}
	go run()
	for !f.Running() {
		time.Sleep(time.Millisecond)
	}
	go run()
	time.Sleep(10 * time.Millisecond)
	close(release)
	a, b := <-results, <-results
	if calls != 1 || a == b {
		t.Fatalf("calls=%d joined=%v,%v", calls, a, b)
	}
}
