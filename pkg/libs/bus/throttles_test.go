package bus

import (
	"testing"
	"time"
)

// TestLinkThrottles checks the throttles: a link is throttled at any time
// while its throttle stands, and once it ended, at the end and before it but
// not after; a link whose throttle never began is not throttled; a throttle
// that begins again stands; a link's throttle the event goes without is gone,
// the others standing; and a published event keeps its throttles whatever an
// event made from it holds.
func TestLinkThrottles(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var zero LinkThrottles
	if zero.Throttled(1, t0) {
		t.Error("the zero event throttles link 1")
	}
	began := zero.Began(1)
	ended := began.Ended(1, t0)
	again := ended.Began(1)
	both := again.Began(2)
	without := both.Without(1)
	for _, tc := range []struct {
		name string
		s    LinkThrottles
		ifID uint16
		at   time.Time
		want bool
	}{
		{"a standing throttle, before it", began, 1, t0.Add(-time.Hour), true},
		{"a standing throttle, long after", began, 1, t0.Add(time.Hour), true},
		{"an ended throttle, before its end", ended, 1, t0.Add(-time.Second), true},
		{"an ended throttle, at its end", ended, 1, t0, true},
		{"an ended throttle, after its end", ended, 1, t0.Add(time.Nanosecond), false},
		{"a throttle begun again", again, 1, t0.Add(time.Hour), true},
		{"another link", began, 2, t0, false},
		{"a link the event goes without", without, 1, t0, false},
		{"a link beside one the event goes without", without, 2, t0.Add(time.Hour), true},
	} {
		if got := tc.s.Throttled(tc.ifID, tc.at); got != tc.want {
			t.Errorf("%s: Throttled(%d, %v) = %v, want %v", tc.name, tc.ifID, tc.at, got, tc.want)
		}
	}
	if zero.Throttled(1, t0) || !began.Throttled(1, t0.Add(time.Hour)) || !both.Throttled(1, t0) {
		t.Error("an event changed with the events made from it")
	}
}
