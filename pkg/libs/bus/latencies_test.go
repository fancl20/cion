package bus

import (
	"testing"
	"time"
)

// TestLinkLatencies checks the latencies: an event holds the estimates its
// map held, copied, leaves the zero delays out, and reports zero for a link
// it lacks; the zero event holds none; and With adds a link's estimate to a
// copy, the event it came from unchanged.
func TestLinkLatencies(t *testing.T) {
	m := map[uint16]time.Duration{1: 5 * time.Millisecond, 2: 0}
	l := NewLinkLatencies(m)
	m[1] = time.Second
	if got := l.Of(1); got != 5*time.Millisecond {
		t.Errorf("link 1's estimate = %v, want 5ms, unchanged by its map's later write", got)
	}
	if _, ok := l.m[2]; ok {
		t.Error("a zero delay was kept")
	}
	if got := l.Of(3); got != 0 {
		t.Errorf("a link the event lacks = %v, want 0", got)
	}
	var zero LinkLatencies
	if got := zero.Of(1); got != 0 {
		t.Errorf("the zero event's estimate = %v, want 0", got)
	}
	with := l.With(3, 2*time.Millisecond)
	if with.Of(1) != 5*time.Millisecond || with.Of(3) != 2*time.Millisecond || l.Of(3) != 0 {
		t.Errorf("With: links 1 and 3 hold %v and %v, the original's 3 %v; want 5ms, 2ms, and 0",
			with.Of(1), with.Of(3), l.Of(3))
	}
	if got := zero.With(1, time.Millisecond).Of(1); got != time.Millisecond {
		t.Errorf("With on the zero event = %v, want 1ms", got)
	}
}
