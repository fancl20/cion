package bus

import (
	"maps"
	"time"
)

// LinkThrottles is the node's link throttles, by interface ID: the links
// whose throttle stands, and when each other link's last throttle ended. A
// link is throttled while its rate holds data back; its throttle ends at the
// last write that held data back. A published LinkThrottles is never
// mutated. The zero LinkThrottles holds no throttle.
type LinkThrottles struct {
	m map[uint16]throttle
}

// throttle is one link's throttle: whether it stands, and when the last one
// ended.
type throttle struct {
	stands bool
	ended  time.Time
}

// Began returns the throttles with the link's throttle standing.
func (s LinkThrottles) Began(ifID uint16) LinkThrottles {
	return s.with(ifID, throttle{stands: true})
}

// Ended returns the throttles with the link's throttle ended at at.
func (s LinkThrottles) Ended(ifID uint16, at time.Time) LinkThrottles {
	return s.with(ifID, throttle{ended: at})
}

// Without returns the throttles holding none of the given links'.
func (s LinkThrottles) Without(ifIDs ...uint16) LinkThrottles {
	m := maps.Clone(s.m)
	for _, ifID := range ifIDs {
		delete(m, ifID)
	}
	return LinkThrottles{m: m}
}

// with returns a copy of the throttles holding t as the link's.
func (s LinkThrottles) with(ifID uint16, t throttle) LinkThrottles {
	m := maps.Clone(s.m)
	if m == nil {
		m = make(map[uint16]throttle)
	}
	m[ifID] = t
	return LinkThrottles{m: m}
}

// Throttled reports whether the link was throttled at or after at: its
// throttle stands, or its last one ended at or after at.
func (s LinkThrottles) Throttled(ifID uint16, at time.Time) bool {
	t := s.m[ifID]
	return t.stands || !t.ended.Before(at)
}
