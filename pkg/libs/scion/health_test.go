package scion

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/segment"
)

// measuredFixture is the rank fixture's leaf with the measurements and
// requests topics, and its two routes to the destination: direct to the
// core, 40ms declared, and through the middle, 10ms; both then down the core's
// segment, 5ms.
type measuredFixture struct {
	rankFixture
	p              *PathProvider
	direct, viaMid Candidate
}

func newMeasuredFixture(t *testing.T, midAge time.Duration) measuredFixture {
	t.Helper()
	f := measuredFixture{rankFixture: newRankFixture(t, midAge)}
	f.p = f.provider(t, f.upDirect, f.upMid)
	f.p.InterfaceDown = new(bus.Topic[bus.InterfaceDownState])
	f.p.Measurements = new(bus.Topic[bus.PathMeasurements])
	f.p.Requests = new(bus.Topic[bus.PathRequests])
	candidates, err := f.p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range candidates {
		switch c.Segments[0].PCB {
		case f.upDirect:
			f.direct = c
		case f.upMid:
			f.viaMid = c
		}
	}
	return f
}

// measure publishes the records, by the candidates they measure.
func (f measuredFixture) measure(records map[*Candidate]bus.PathRecord) {
	m := make(map[bus.PathID]bus.PathRecord, len(records))
	for c, r := range records {
		r.Links = c.Crossed
		m[c.ID] = r
	}
	f.p.Measurements.Publish(bus.NewPathMeasurements(m))
}

// signalAt records a signal on the link, arrived at the given time.
func (f measuredFixture) signalAt(link segment.LinkID, at time.Time) {
	f.p.InterfaceDown.Update(func(s bus.InterfaceDownState) bus.InterfaceDownState {
		return s.Signaled(link, at)
	})
}

// answered returns a record whose probes, each answered at at, took the
// round trips.
func answered(at time.Time, rtts ...time.Duration) bus.PathRecord {
	r := bus.PathRecord{LastAnswer: at}
	for _, rtt := range rtts {
		r.Samples = append(r.Samples, bus.PathSample{At: at, RTT: rtt})
	}
	return r
}

// ejectedAt returns a record that answered a minute before now and lost two
// bursts since, each probe sent at now.
func ejectedAt(now time.Time) bus.PathRecord {
	r := answered(now.Add(-time.Minute), 10*time.Millisecond)
	r.LastLoss, r.LostBursts = now, 2
	for range 2 * 5 {
		r.Samples = append(r.Samples, bus.PathSample{At: now, Lost: true})
	}
	return r
}

// interleaved returns a record of twenty probes sent at at, the given
// number of them, which divides twenty, answered at 10ms, spread evenly
// among the lost, the last answered.
func interleaved(at time.Time, answered int) bus.PathRecord {
	r := bus.PathRecord{LastAnswer: at, LastLoss: at}
	for i := range 20 {
		s := bus.PathSample{At: at, Lost: true}
		if (20-1-i)%(20/answered) == 0 {
			s = bus.PathSample{At: at, RTT: 10 * time.Millisecond}
		}
		r.Samples = append(r.Samples, s)
	}
	return r
}

// failedThrough returns a measured path of its own crossing the link alone,
// for a record that fails it.
func (f measuredFixture) failedThrough(link segment.LinkID) *Candidate {
	failed := f.viaMid
	failed.ID = bus.PathID("through " + link.IA.String())
	failed.Crossed = []segment.LinkID{link}
	return &failed
}

// TestCandidateIdentity checks the pairs a candidate's packets cross: a
// meeting's, travel order, without the core-ward interface at its turn; a
// containing branch's, without the destination's core-ward interface its
// links still name; and one route's ID through two refreshes of its segment.
func TestCandidateIdentity(t *testing.T) {
	f := newMeasuredFixture(t, time.Minute)
	link := func(ia addr.IA, ifID uint16) segment.LinkID { return segment.LinkID{IA: ia, IfID: ifID} }
	want := []segment.LinkID{link(iaLeaf, 24), link(iaMid, 23), link(iaMid, 22), link(iaCore, 21),
		link(iaCore, 31), link(iaDest, 32)}
	if diff := cmp.Diff(want, f.viaMid.Crossed); diff != "" {
		t.Errorf("the meeting's crossed pairs (-want +got):\n%s", diff)
	}
	if f.viaMid.ID != bus.PathIDOf(want) {
		t.Errorf("ID = %q, want its crossed pairs'", f.viaMid.ID)
	}

	branch, err := f.p.local(iaMid)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]segment.LinkID{link(iaLeaf, 24), link(iaMid, 23)}, branch.Crossed); diff != "" {
		t.Errorf("the containing branch's crossed pairs (-want +got):\n%s", diff)
	}
	if !slices.Contains(branch.Links, link(iaMid, 22)) {
		t.Errorf("the branch's links %v lack the destination's core-ward interface", branch.Links)
	}

	refreshed := f.provider(t, signedLine(t, time.Now().Add(time.Second),
		linkHop{ia: iaCore, eg: 21, latency: 5 * time.Millisecond},
		linkHop{ia: iaMid, in: 22, eg: 23, latency: 5 * time.Millisecond},
		linkHop{ia: iaLeaf, in: 24}))
	again, err := refreshed.Choose(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != f.viaMid.ID {
		t.Errorf("a refreshed segment's ID = %q, want %q", again.ID, f.viaMid.ID)
	}
}

// TestHealth checks the health and cost a candidate carries by its record,
// its callers' reports, the signals, its staleness, and the links its failed
// paths share.
func TestHealth(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		name   string
		midAge time.Duration
		setup  func(f measuredFixture, now time.Time)
		health Health
		cost   time.Duration
	}{{
		name:   "unmeasured",
		midAge: time.Minute,
		setup:  func(measuredFixture, time.Time) {},
		health: HealthUnknown,
		cost:   30 * ms, // twice the declared 15ms
	}, {
		name:   "answered lately",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			r := answered(now.Add(-time.Minute), 10*ms, 12*ms, 30*ms)
			r.Samples = append(r.Samples, bus.PathSample{At: now, Lost: true})
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: r})
		},
		health: HealthHealthy,
		cost:   16 * ms, // the median 12ms over a delivery of three in four
	}, {
		name:   "answered before the trust window",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-4*time.Minute), 20*ms)})
		},
		health: HealthUnknown,
		cost:   20 * ms,
	}, {
		name:   "a burst lost whole",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			r := answered(now.Add(-time.Minute), 10*ms)
			r.LastLoss, r.LostBursts = now, 1
			for range 5 {
				r.Samples = append(r.Samples, bus.PathSample{At: now, Lost: true})
			}
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: r})
		},
		health: HealthEjected,
		cost:   60 * ms, // its delivery one in six
	}, {
		name:   "four probes lost in a row",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			r := answered(now.Add(-time.Minute), 10*ms, 10*ms, 10*ms, 10*ms)
			r.LastLoss = now
			for range 4 {
				r.Samples = append(r.Samples, bus.PathSample{At: now, Lost: true})
			}
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: r})
		},
		health: HealthHealthy,
		cost:   20 * ms, // its delivery one in two
	}, {
		name:   "five answers of twenty",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: interleaved(now, 5)})
		},
		health: HealthEjected,
		cost:   40 * ms, // its delivery one in four
	}, {
		name:   "ten answers of twenty",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: interleaved(now, 10)})
		},
		health: HealthHealthy,
		cost:   20 * ms, // its delivery one in two
	}, {
		name:   "nearly every probe lost",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			r := answered(now, 10*ms)
			for range 19 {
				r.Samples = append(r.Samples, bus.PathSample{At: now, Lost: true})
			}
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: r})
		},
		health: HealthEjected,
		cost:   100 * ms, // its loss counted to nine in ten
	}, {
		name:   "a lost probe alone",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: {Samples: []bus.PathSample{{At: now, Lost: true}}, LastLoss: now},
			})
		},
		health: HealthUnknown,
		cost:   30 * ms,
	}, {
		name:   "a signal newer than the last answer",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-5*time.Second), 10*ms)})
			f.signalAt(segment.LinkID{IA: iaMid, IfID: 22}, now.Add(-time.Second))
		},
		health: HealthSuspect,
		cost:   10 * ms,
	}, {
		name:   "a signal older than the last answer",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-time.Second), 10*ms)})
			f.signalAt(segment.LinkID{IA: iaMid, IfID: 22}, now.Add(-5*time.Second))
		},
		health: HealthHealthy,
		cost:   10 * ms,
	}, {
		name:   "a signal standing since the last answer",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-2*time.Minute), 10*ms)})
			f.signalAt(segment.LinkID{IA: iaMid, IfID: 22}, now.Add(-time.Minute))
		},
		health: HealthSuspect,
		cost:   10 * ms,
	}, {
		name:   "a signal past its lapse",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.signalAt(segment.LinkID{IA: iaMid, IfID: 22}, now.Add(-bus.RequestLapse))
		},
		health: HealthUnknown,
		cost:   30 * ms,
	}, {
		name:   "stale and unanswered",
		midAge: StaleAfter + time.Minute,
		setup:  func(measuredFixture, time.Time) {},
		health: HealthSuspect,
		cost:   30 * ms,
	}, {
		name:   "stale but answered",
		midAge: StaleAfter + time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-time.Minute), 10*ms)})
		},
		health: HealthHealthy,
		cost:   10 * ms,
	}, {
		name:   "a link its failed paths share",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			// A measured path crossing the middle's link failed while the
			// direct route answers.
			f.measure(map[*Candidate]bus.PathRecord{
				f.failedThrough(segment.LinkID{IA: iaMid, IfID: 23}): ejectedAt(now),
				&f.direct: answered(now.Add(-time.Second), 50*ms),
			})
		},
		health: HealthSuspect,
		cost:   30 * ms,
	}, {
		name:   "a link failed paths share while nothing answers",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{
				f.failedThrough(segment.LinkID{IA: iaMid, IfID: 23}): ejectedAt(now),
			})
		},
		health: HealthUnknown,
		cost:   30 * ms,
	}, {
		name:   "a link an answering path crosses too",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			// The failed path crosses the core's link toward the
			// destination, which the answering direct route crosses too.
			f.measure(map[*Candidate]bus.PathRecord{
				f.failedThrough(segment.LinkID{IA: iaCore, IfID: 31}): ejectedAt(now),
				&f.direct: answered(now.Add(-time.Second), 50*ms),
			})
		},
		health: HealthUnknown,
		cost:   30 * ms,
	}, {
		name:   "a caller's delivery",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.p.record(f.viaMid.ID, true, now.Add(-time.Minute))
		},
		health: HealthHealthy,
		cost:   30 * ms,
	}, {
		name:   "a caller's delivery since a lost burst",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: ejectedAt(now.Add(-10 * time.Second))})
			f.p.record(f.viaMid.ID, true, now.Add(-5*time.Second))
		},
		health: HealthHealthy,
		cost:   100 * ms, // the bursts' losses counted to nine in ten
	}, {
		name:   "a caller's loss since the last answer",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-time.Minute), 10*ms)})
			f.p.record(f.viaMid.ID, false, now.Add(-30*time.Second))
		},
		health: HealthSuspect,
		cost:   10 * ms,
	}, {
		name:   "callers' losses within the trust window",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-2*time.Minute), 10*ms)})
			for _, ago := range []time.Duration{100, 80, 60, 40, 20} {
				f.p.record(f.viaMid.ID, false, now.Add(-ago*time.Second))
			}
		},
		health: HealthEjected,
		cost:   10 * ms,
	}, {
		name:   "four callers' losses within the trust window",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-2*time.Minute), 10*ms)})
			for _, ago := range []time.Duration{80, 60, 40, 20} {
				f.p.record(f.viaMid.ID, false, now.Add(-ago*time.Second))
			}
		},
		health: HealthSuspect,
		cost:   10 * ms,
	}, {
		name:   "callers' losses beside its probes'",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			r := answered(now.Add(-2*time.Minute), 10*ms, 10*ms, 10*ms)
			r.LastLoss = now.Add(-90 * time.Second)
			for range 3 {
				r.Samples = append(r.Samples, bus.PathSample{At: now.Add(-90 * time.Second), Lost: true})
			}
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: r})
			for _, ago := range []time.Duration{60, 30} {
				f.p.record(f.viaMid.ID, false, now.Add(-ago*time.Second))
			}
		},
		health: HealthEjected,
		cost:   20 * ms, // its delivery one in two
	}, {
		name:   "callers' losses before the last answer",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			for _, ago := range []time.Duration{90, 80, 70} {
				f.p.record(f.viaMid.ID, false, now.Add(-ago*time.Second))
			}
			f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-time.Minute), 10*ms)})
		},
		health: HealthHealthy,
		cost:   10 * ms,
	}, {
		name:   "callers' losses past the trust window",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			for _, ago := range []time.Duration{240, 220, 200, 30, 20} {
				f.p.record(f.viaMid.ID, false, now.Add(-ago*time.Second))
			}
		},
		health: HealthSuspect,
		cost:   30 * ms,
	}, {
		name:   "a caller's loss past the request lapse",
		midAge: time.Minute,
		setup: func(f measuredFixture, now time.Time) {
			f.p.record(f.viaMid.ID, false, now.Add(-bus.RequestLapse))
		},
		health: HealthUnknown,
		cost:   30 * ms,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMeasuredFixture(t, tc.midAge)
			tc.setup(f, time.Now())
			candidates, err := f.p.Enumerate(context.Background(), iaDest)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(candidates, func(c Candidate) bool { return c.ID == f.viaMid.ID })
			c := candidates[i]
			if c.Health != tc.health {
				t.Errorf("health = %d, want %d", c.Health, tc.health)
			}
			if c.Cost == nil || *c.Cost != tc.cost {
				t.Errorf("cost = %v, want %v", c.Cost, tc.cost)
			}
		})
	}
}

// TestCandidateReading checks the reading a candidate carries beside its
// cost: its record's reading over ReadingSpan, read once ReadingSamples of
// its probes answered, else twice its declared one-way sum, never read —
// while its health reads its last bus.PathSamples probes, its cost those of
// them within ReadingSpan, and its bounds its last BoundSamples probes within
// BoundSpan — and the estimates its reading and its bounds come from.
func TestCandidateReading(t *testing.T) {
	ms := time.Millisecond
	probes := func(at time.Time, n int, rtt time.Duration, lost bool) []bus.PathSample {
		samples := make([]bus.PathSample, n)
		for i := range samples {
			samples[i] = bus.PathSample{At: at, RTT: rtt, Lost: lost}
		}
		return samples
	}
	for _, tc := range []struct {
		name      string
		record    func(now time.Time) bus.PathRecord
		health    Health
		cost      time.Duration
		reading   time.Duration
		read      bool
		low, high time.Duration
		// answered is the probes the reading's estimate rests on.
		answered int
	}{{
		name:    "unmeasured",
		health:  HealthUnknown,
		cost:    30 * ms,
		reading: 30 * ms, // twice the declared 15ms
	}, {
		name: "four answered",
		record: func(now time.Time) bus.PathRecord {
			return answered(now.Add(-time.Minute), 10*ms, 10*ms, 10*ms, 10*ms)
		},
		health:   HealthHealthy,
		cost:     10 * ms,
		reading:  10 * ms,
		low:      10 * ms, // too few for an upper bound
		answered: 4,
	}, {
		name: "answered lately",
		record: func(now time.Time) bus.PathRecord {
			r := answered(now.Add(-time.Minute), 10*ms, 12*ms, 30*ms)
			r.Samples = append(r.Samples, bus.PathSample{At: now, Lost: true})
			return r
		},
		health:   HealthHealthy,
		cost:     16 * ms, // the median 12ms over a delivery of three in four
		reading:  40 * ms, // the highest of three, 30ms, over the same delivery
		low:      40 * ms / 3,
		answered: 3,
	}, {
		name: "answered before the five minutes",
		record: func(now time.Time) bus.PathRecord {
			return answered(now.Add(-6*time.Minute), 20*ms)
		},
		health:  HealthUnknown,
		cost:    30 * ms,
		reading: 30 * ms,
	}, {
		name: "more probes within the span than the last ones",
		record: func(now time.Time) bus.PathRecord {
			last := now.Add(-time.Minute)
			samples := append(probes(now.Add(-4*time.Minute), 25, 50*ms, false), probes(last, 20, 10*ms, false)...)
			return bus.PathRecord{Samples: samples, LastAnswer: last}
		},
		health:   HealthHealthy,
		cost:     10 * ms,
		reading:  50 * ms,
		read:     true,
		low:      10 * ms, // the 20th of the last thirty, the fast twenty's last
		high:     50 * ms,
		answered: 45,
	}, {
		name: "losses before the last probes",
		record: func(now time.Time) bus.PathRecord {
			last := now.Add(-time.Minute)
			samples := probes(now.Add(-4*time.Minute), 30, 0, true)
			samples = append(samples, probes(last, 5, 10*ms, false)...)
			samples = append(samples, probes(last, 15, 0, true)...)
			return bus.PathRecord{Samples: samples, LastAnswer: last}
		},
		health:   HealthEjected, // fifteen probes lost in a row since its last answer
		cost:     40 * ms,       // 10ms over a delivery of one in four
		reading:  100 * ms,      // 10ms over the delivery of one in ten
		read:     true,          // five answered
		low:      60 * ms,       // over the delivery of its last thirty, one in six
		answered: 5,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMeasuredFixture(t, time.Minute)
			if tc.record != nil {
				f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: tc.record(time.Now())})
			}
			candidates, err := f.p.Enumerate(context.Background(), iaDest)
			if err != nil {
				t.Fatal(err)
			}
			c := candidates[slices.IndexFunc(candidates, func(c Candidate) bool { return c.ID == f.viaMid.ID })]
			if c.Health != tc.health {
				t.Errorf("health = %d, want %d", c.Health, tc.health)
			}
			if c.Cost == nil || *c.Cost != tc.cost {
				t.Errorf("cost = %v, want %v", c.Cost, tc.cost)
			}
			if c.Reading == nil || *c.Reading != tc.reading || c.Read != tc.read {
				t.Errorf("reading = %v, read %v, want %v, read %v", c.Reading, c.Read, tc.reading, tc.read)
			}
			if low, high := deref(c.Low), deref(c.High); low != tc.low || high != tc.high {
				t.Errorf("bounds = %v, %v, want %v, %v", low, high, tc.low, tc.high)
			}
			if r := c.ReadingEvidence; r.Answered != tc.answered || tc.answered > 0 && r.Value != tc.reading {
				t.Errorf("the reading's estimate %+v, want its value at %v over %d answered",
					r, tc.reading, tc.answered)
			}
			if b := c.BoundsEvidence; b.HasLo != (tc.low > 0) || b.Lo != tc.low || b.HasHi != (tc.high > 0) ||
				b.Hi != tc.high {
				t.Errorf("the bounds' estimate %+v, want its bounds at %v, %v", b, tc.low, tc.high)
			}
		})
	}
}

// TestCandidateReadingLeavesLoadedProbesOut checks a candidate's reading
// beside loaded probes, marked or throttled: they count for nothing in its
// reading and its bounds, while its cost and its offer read every probe;
// while one lies within ReadingSpan the path keeps its last value and its
// bounds, its cool probes meanwhile counting for nothing either, and reports
// itself loaded; once none does, it reads its cool probes again and reports
// no load; the last value goes with the path's record; a path whose reading
// never rested on ReadingSamples has none, so it reads its cool probes
// beside loaded ones, reporting itself loaded; and a path offers once
// ReadingSamples of its probes answered, loaded or cool, and nothing before.
func TestCandidateReadingLeavesLoadedProbesOut(t *testing.T) {
	ms := time.Millisecond
	f := newMeasuredFixture(t, time.Minute)
	probes := func(at time.Time, n int, rtt time.Duration, marked, throttled bool) []bus.PathSample {
		return slices.Repeat([]bus.PathSample{{At: at, RTT: rtt, Marked: marked, Throttled: throttled}}, n)
	}
	read := func(samples ...[]bus.PathSample) Candidate {
		t.Helper()
		all := slices.Concat(samples...)
		f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: {Samples: all, LastAnswer: all[len(all)-1].At}})
		candidates, err := f.p.Enumerate(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		return candidates[slices.IndexFunc(candidates, func(c Candidate) bool { return c.ID == f.viaMid.ID })]
	}
	now := time.Now()
	cool := probes(now.Add(-2*time.Minute), 10, 10*ms, false, false)
	first := read(cool)
	if *first.Reading != 10*ms || !first.Read {
		t.Fatalf("the cool record read %v, read %v, want 10ms, read", *first.Reading, first.Read)
	}
	if first.Loaded || first.OfferEvidence != first.BoundsEvidence {
		t.Errorf("the cool record loaded %v, offering %+v; want unloaded, offering its bounds %+v",
			first.Loaded, first.OfferEvidence, first.BoundsEvidence)
	}

	loaded := read(cool, probes(now.Add(-time.Minute), 8, 300*ms, true, false),
		probes(now.Add(-time.Minute), 7, 300*ms, false, true), probes(now.Add(-30*time.Second), 5, 50*ms, false, false))
	if diff := cmp.Diff(first.ReadingEvidence, loaded.ReadingEvidence); diff != "" {
		t.Errorf("the reading moved beside loaded probes (-last +read):\n%s", diff)
	}
	if diff := cmp.Diff(first.BoundsEvidence, loaded.BoundsEvidence); diff != "" {
		t.Errorf("the bounds moved beside loaded probes (-last +read):\n%s", diff)
	}
	if *loaded.Reading != 10*ms || !loaded.Read {
		t.Errorf("the reading beside loaded probes = %v, read %v, want the last 10ms, read", *loaded.Reading, loaded.Read)
	}
	if *loaded.Cost != 300*ms {
		t.Errorf("cost = %v, want the median of every probe, 300ms", *loaded.Cost)
	}
	if !loaded.Loaded || loaded.OfferEvidence.Value != 300*ms {
		t.Errorf("beside loaded probes loaded %v, offering %v; want loaded, offering the 80th percentile of "+
			"every probe, 300ms", loaded.Loaded, loaded.OfferEvidence.Value)
	}

	past := now.Add(-ReadingSpan - time.Minute)
	cleared := read(probes(past, 10, 10*ms, false, false), probes(past, 15, 300*ms, true, false),
		probes(now.Add(-time.Minute), 5, 20*ms, false, false))
	if *cleared.Reading != 20*ms || cleared.ReadingEvidence.Answered != 5 || cleared.Loaded {
		t.Errorf("past the last loaded probe's span the reading = %v over %d, loaded %v; want 20ms over "+
			"five, unloaded", *cleared.Reading, cleared.ReadingEvidence.Answered, cleared.Loaded)
	}

	f.p.Measurements.Publish(bus.NewPathMeasurements(nil))
	if _, err := f.p.Enumerate(context.Background(), iaDest); err != nil {
		t.Fatal(err)
	}
	thin := probes(now.Add(-time.Minute), 2, 40*ms, false, false)
	if c := read(thin); *c.Reading != 40*ms || c.Read || c.OfferEvidence.Answered != 0 {
		t.Fatalf("a path measured afresh read %v, read %v, offering %+v; want its 40ms, unread, offering "+
			"nothing", *c.Reading, c.Read, c.OfferEvidence)
	}
	underLoad := read(probes(now.Add(-30*time.Second), ReadingSamples, 300*ms, true, false))
	if underLoad.Read || !underLoad.Loaded || underLoad.OfferEvidence.Answered != ReadingSamples ||
		underLoad.OfferEvidence.Value != 300*ms {
		t.Errorf("a path measured afresh under load read %v, loaded %v, offering %+v; want unread, loaded, "+
			"offering its %d loaded probes' 300ms", underLoad.Read, underLoad.Loaded, underLoad.OfferEvidence,
			ReadingSamples)
	}
	afresh := read(thin, probes(now.Add(-30*time.Second), 3, 60*ms, false, false), probes(now, 3, 300*ms, true, false))
	if *afresh.Reading != 60*ms || !afresh.Read || !afresh.Loaded {
		t.Errorf("a path whose thin reading went unkept read %v, read %v, loaded %v, beside loaded probes; "+
			"want its cool 60ms, read, loaded", *afresh.Reading, afresh.Read, afresh.Loaded)
	}
}

// TestCandidateReadingHoldsWhileItsLinkThrottled checks a candidate's
// reading beside cool probes that waited in a line, as the probes that go
// between two throttles do: while the node's link its record leaves by has
// a throttle standing, or one that ended within ReadingSpan, the path keeps
// its last value and reports itself loaded; a throttle that ended past the
// span, another link's throttle, and a provider with no topic leave it
// reading its cool probes, unloaded.
func TestCandidateReadingHoldsWhileItsLinkThrottled(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	probes := func(at time.Time, n int, rtt time.Duration) []bus.PathSample {
		return slices.Repeat([]bus.PathSample{{At: at, RTT: rtt}}, n)
	}
	cool := probes(now.Add(-2*time.Minute), 10, 10*ms)
	queued := slices.Concat(cool, probes(now.Add(-time.Minute), 10, 300*ms))
	var none bus.LinkThrottles
	for _, tc := range []struct {
		name      string
		throttles func(link uint16) *bus.Topic[bus.LinkThrottles]
		reading   time.Duration
		loaded    bool
	}{
		{"the link's throttle stands", func(link uint16) *bus.Topic[bus.LinkThrottles] {
			return throttlesOf(none.Began(link))
		}, 10 * ms, true},
		{"the link's throttle ended within the span", func(link uint16) *bus.Topic[bus.LinkThrottles] {
			return throttlesOf(none.Ended(link, now.Add(-30*time.Second)))
		}, 10 * ms, true},
		{"the link's throttle ended past the span", func(link uint16) *bus.Topic[bus.LinkThrottles] {
			return throttlesOf(none.Ended(link, now.Add(-ReadingSpan-time.Minute)))
		}, 300 * ms, false},
		{"another link's throttle stands", func(link uint16) *bus.Topic[bus.LinkThrottles] {
			return throttlesOf(none.Began(link + 1))
		}, 300 * ms, false},
		{"no topic", func(uint16) *bus.Topic[bus.LinkThrottles] { return nil }, 300 * ms, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMeasuredFixture(t, time.Minute)
			read := func(samples []bus.PathSample) Candidate {
				t.Helper()
				f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: {Samples: samples,
					LastAnswer: samples[len(samples)-1].At}})
				candidates, err := f.p.Enumerate(context.Background(), iaDest)
				if err != nil {
					t.Fatal(err)
				}
				return candidates[slices.IndexFunc(candidates, func(c Candidate) bool { return c.ID == f.viaMid.ID })]
			}
			if first := read(cool); *first.Reading != 10*ms || first.Loaded {
				t.Fatalf("the cool record read %v, loaded %v; want 10ms, unloaded", *first.Reading, first.Loaded)
			}
			f.p.Throttles = tc.throttles(f.viaMid.Crossed[0].IfID)
			c := read(queued)
			if *c.Reading != tc.reading || c.Loaded != tc.loaded {
				t.Errorf("beside the queued cool probes the reading = %v, loaded %v; want %v, loaded %v",
					*c.Reading, c.Loaded, tc.reading, tc.loaded)
			}
		})
	}
}

// throttlesOf returns a throttle topic holding the throttles.
func throttlesOf(s bus.LinkThrottles) *bus.Topic[bus.LinkThrottles] {
	topic := new(bus.Topic[bus.LinkThrottles])
	topic.Publish(s)
	return topic
}

// deref returns the duration pointed at, zero for nil.
func deref(d *time.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return *d
}

// TestCostKind checks a record's cost estimate: the median by nearest rank
// of its last bus.PathSamples probes sent within ReadingSpan of now, the one
// at the span's edge among them, divided by their delivery rate, the loss
// counted up to nine in ten; none when none of them answered.
func TestCostKind(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	at := func(ago, rtt time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), RTT: rtt}
	}
	lost := func(ago time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), Lost: true}
	}
	past := ReadingSpan + time.Nanosecond
	for _, tc := range []struct {
		name    string
		samples []bus.PathSample
		want    time.Duration
		ok      bool
	}{
		{"none", nil, 0, false},
		{"lost alone", []bus.PathSample{lost(0)}, 0, false},
		{"answered past the span", []bus.PathSample{at(past, 10*ms), lost(0)}, 0, false},
		{"at the span's edge", []bus.PathSample{at(past, 90*ms), at(ReadingSpan, 20*ms), at(0, 10*ms)}, 10 * ms, true},
		{"the last ones past the span among them", append(slices.Repeat([]bus.PathSample{at(past, 10*ms)}, 18),
			at(time.Minute, 40*ms), at(0, 40*ms)), 40 * ms, true},
		{"more within the span than the last ones", append(slices.Repeat([]bus.PathSample{at(2*time.Minute, 50*ms)}, 25),
			slices.Repeat([]bus.PathSample{at(0, 10*ms)}, bus.PathSamples)...), 10 * ms, true},
		{"a loss within the span", []bus.PathSample{lost(past), at(time.Minute, 30*ms), lost(30 * time.Second),
			at(0, 15*ms), at(0, 15*ms)}, 20 * ms, true},
		{"losses past the cap", append([]bus.PathSample{at(0, 10*ms)}, slices.Repeat([]bus.PathSample{lost(0)}, 19)...),
			100 * ms, true},
	} {
		e := costKind.Of(tc.samples, now)
		if got, ok := e.Value, e.Answered > 0; got != tc.want || ok != tc.ok {
			t.Errorf("%s: cost %v, answered %v, want %v, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestReadingKind checks a record's reading estimate: the reading of its
// probes sent within ReadingSpan of now, the one at the span's edge among
// them, divided by their delivery rate, the loss counted up to nine in ten,
// beside how many answered; none when none of them did.
func TestReadingKind(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	at := func(ago, rtt time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), RTT: rtt}
	}
	lost := func(ago time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), Lost: true}
	}
	past := ReadingSpan + time.Nanosecond
	for _, tc := range []struct {
		name     string
		samples  []bus.PathSample
		want     time.Duration
		answered int
	}{
		{"none", nil, 0, 0},
		{"lost alone", []bus.PathSample{lost(0)}, 0, 0},
		{"answered past the span", []bus.PathSample{at(past, 10*ms), lost(0)}, 0, 0},
		{"at the span's edge", []bus.PathSample{at(past, 90*ms), at(ReadingSpan, 20*ms), at(0, 10*ms)}, 20 * ms, 2},
		{"a loss within the span", []bus.PathSample{lost(past), at(time.Minute, 30*ms), lost(30 * time.Second),
			at(0, 10*ms), at(0, 10*ms)}, 40 * ms, 3},
		{"losses past the cap", append([]bus.PathSample{at(0, 10*ms)}, slices.Repeat([]bus.PathSample{lost(0)}, 19)...),
			100 * ms, 1},
	} {
		e := readingKind.Of(tc.samples, now)
		if e.Value != tc.want || e.Answered != tc.answered {
			t.Errorf("%s: reading %v over %d, want %v over %d", tc.name, e.Value, e.Answered, tc.want, tc.answered)
		}
	}
}

// TestBoundKind checks a record's reading bounds: those of its last
// BoundSamples probes sent within BoundSpan of now, the one at the span's
// edge among them, each divided by their delivery rate, the loss counted up
// to nine in ten; zero for a bound they do not give.
func TestBoundKind(t *testing.T) {
	ms := time.Millisecond
	now := time.Now()
	at := func(ago, rtt time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), RTT: rtt}
	}
	lost := func(ago time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), Lost: true}
	}
	past := BoundSpan + time.Nanosecond
	// thirty returns thirty probes within the span, 1ms to 30ms.
	thirty := func() []bus.PathSample {
		samples := make([]bus.PathSample, 30)
		for i := range samples {
			samples[i] = at(ReadingSpan+time.Duration(i)*time.Second, time.Duration(i+1)*ms)
		}
		return samples
	}
	// over returns a round trip divided by the delivery of the answered
	// samples of those sent.
	over := func(rtt time.Duration, answered, sent int) time.Duration {
		return time.Duration(float64(rtt) / (1 - float64(sent-answered)/float64(sent)))
	}
	for _, tc := range []struct {
		name    string
		samples []bus.PathSample
		lo, hi  time.Duration
	}{
		{"none", nil, 0, 0},
		{"one answered", []bus.PathSample{at(0, 10*ms)}, 0, 0},
		{"two answered, one past the span", []bus.PathSample{at(past, ms), at(BoundSpan, 10*ms), at(0, 20*ms)}, 10 * ms, 0},
		{"two answered fourteen minutes ago, two sixteen", []bus.PathSample{at(16*time.Minute, ms), at(16*time.Minute, ms),
			at(14*time.Minute, 10*ms), at(14*time.Minute, 10*ms)}, 10 * ms, 0},
		{"thirty answered, past the readings' span", thirty(), 20 * ms, 28 * ms},
		{"twenty-four answered, six lost", append(thirty()[:24], slices.Repeat([]bus.PathSample{lost(0)}, 6)...),
			over(16*ms, 24, 30), over(23*ms, 24, 30)},
		{"the last thirty of more", append(slices.Repeat([]bus.PathSample{at(time.Minute, 90*ms)}, 10),
			slices.Repeat([]bus.PathSample{at(0, 10*ms)}, 30)...), 10 * ms, 10 * ms},
		{"losses past the cap", append([]bus.PathSample{at(0, 10*ms), at(0, 10*ms)},
			slices.Repeat([]bus.PathSample{lost(0)}, 28)...), 100 * ms, 0},
	} {
		if e := boundKind.Of(tc.samples, now); e.Lo != tc.lo || e.Hi != tc.hi {
			t.Errorf("%s: bounds %v, %v, want %v, %v", tc.name, e.Lo, e.Hi, tc.lo, tc.hi)
		}
	}
}

// TestEjectedRetry checks when an ejected candidate is due its half-open
// probe: its backoff after its last loss, and never for one not ejected.
func TestEjectedRetry(t *testing.T) {
	f := newMeasuredFixture(t, time.Minute)
	now := time.Now()
	f.measure(map[*Candidate]bus.PathRecord{
		&f.viaMid: ejectedAt(now),
		&f.direct: answered(now, 10*time.Millisecond),
	})
	candidates, err := f.p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range candidates {
		var want time.Time
		if c.ID == f.viaMid.ID {
			want = now.Add(backoff(2))
		}
		if !c.Retry.Equal(want) {
			t.Errorf("%s retries at %v, want %v", c.ID, c.Retry, want)
		}
	}
}

// TestBackoff checks the half-open backoff: ten seconds after the first lost
// burst, doubling with each, at most a minute.
func TestBackoff(t *testing.T) {
	for lost, want := range map[int]time.Duration{
		0: 10 * time.Second, 1: 10 * time.Second, 2: 20 * time.Second, 3: 40 * time.Second,
		4: time.Minute, 9: time.Minute,
	} {
		if got := backoff(lost); got != want {
			t.Errorf("backoff(%d) = %v, want %v", lost, got, want)
		}
	}
}

// TestPicksFollowHealth checks the picks' order: a deliverable path before a
// suspect one before an ejected one, a suspect one no signal names since its
// last answer before a signaled one; within a tier, a price beyond the band,
// each transit charged and an unmeasured path's prior standing in, else the
// prior order.
func TestPicksFollowHealth(t *testing.T) {
	ms := time.Millisecond
	viaMidLink := func(measuredFixture) segment.LinkID { return segment.LinkID{IA: iaMid, IfID: 23} }
	for _, tc := range []struct {
		name    string
		records func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord
		// signal, when set, names the link signaled as the pick runs.
		signal func(f measuredFixture) segment.LinkID
		// stale has the route through the middle read stale.
		stale  bool
		direct bool
	}{{
		name:    "the prior order unmeasured",
		records: func(measuredFixture, time.Time) map[*Candidate]bus.PathRecord { return nil },
	}, {
		name: "an ejected prior best",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{&f.viaMid: ejectedAt(now)}
		},
		direct: true,
	}, {
		name: "a signaled prior best",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{&f.viaMid: answered(now.Add(-5*time.Second), 5*ms)}
		},
		signal: viaMidLink,
		direct: true,
	}, {
		name: "an ejected path below a signaled one",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{&f.viaMid: ejectedAt(now)}
		},
		signal: func(f measuredFixture) segment.LinkID { return f.direct.Crossed[1] },
		direct: true,
	}, {
		name: "a stale path above a cheaper signaled one",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{&f.direct: answered(now.Add(-5*time.Second), 5*ms)}
		},
		signal: func(f measuredFixture) segment.LinkID { return f.direct.Crossed[1] },
		stale:  true,
	}, {
		name: "a measured cost beyond the band",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{
				&f.direct: answered(now, 10*ms),
				&f.viaMid: answered(now, 20*ms),
			}
		},
		direct: true,
	}, {
		// The middle's route crosses one more transit: 25ms against 30ms
		// prices at 45ms against 40ms, within the band's share of 8ms.
		name: "measured prices within the band",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{
				&f.direct: answered(now, 30*ms),
				&f.viaMid: answered(now, 25*ms),
			}
		},
	}, {
		name: "a transit shorter at the same round trip",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{
				&f.direct: answered(now, 20*ms),
				&f.viaMid: answered(now, 20*ms),
			}
		},
		direct: true,
	}, {
		// 200ms against 205ms prices at 210ms against 225ms: within the
		// band's share of 42ms, beyond its cap of a transit's price.
		name: "long paths beyond the band's cap",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{
				&f.direct: answered(now, 200*ms),
				&f.viaMid: answered(now, 205*ms),
			}
		},
		direct: true,
	}, {
		// The middle's declared 30ms prices at 50ms, the direct route's
		// measured 50ms at 60ms.
		name: "an unmeasured prior beyond a measured price",
		records: func(f measuredFixture, now time.Time) map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{&f.direct: answered(now, 50*ms)}
		},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			midAge := time.Minute
			if tc.stale {
				midAge = StaleAfter + time.Minute
			}
			f := newMeasuredFixture(t, midAge)
			now := time.Now()
			f.measure(tc.records(f, now))
			if tc.signal != nil {
				f.signalAt(tc.signal(f), now)
			}
			pick, err := f.p.Choose(context.Background(), iaDest)
			if err != nil {
				t.Fatal(err)
			}
			want := f.viaMid.ID
			if tc.direct {
				want = f.direct.ID
			}
			if pick.ID != want {
				t.Errorf("Choose picked %q, want %q", pick.ID, want)
			}
		})
	}

	t.Run("LocalPath's containing branches", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		mid, err := f.p.local(iaCore)
		if err != nil {
			t.Fatal(err)
		}
		f.measure(map[*Candidate]bus.PathRecord{mid: ejectedAt(time.Now())})
		pick, err := f.p.local(iaCore)
		if err != nil {
			t.Fatal(err)
		}
		if pick.ID == mid.ID || pick.Segments[0].PCB != f.upDirect {
			t.Errorf("LocalPath picked %q, want the direct branch over the ejected %q", pick.ID, mid.ID)
		}
	})
}

// TestPrice checks a path's price: its cost charged the transit penalty
// for every AS it crosses between its ends, each way, and none without a
// cost.
func TestPrice(t *testing.T) {
	ms := time.Millisecond
	f := newMeasuredFixture(t, time.Minute)
	f.measure(map[*Candidate]bus.PathRecord{&f.direct: answered(time.Now(), 10*ms)})
	candidates, err := f.p.Enumerate(context.Background(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	prices := map[bus.PathID]time.Duration{}
	for _, c := range candidates {
		if p, ok := c.Price(); ok {
			prices[c.ID] = p
		}
	}
	// The direct route crosses the core, the middle's the middle too; the
	// middle's cost is its declared 15ms doubled.
	want := map[bus.PathID]time.Duration{
		f.direct.ID: 10*ms + 2*TransitPenalty,
		f.viaMid.ID: 30*ms + 4*TransitPenalty,
	}
	if diff := cmp.Diff(want, prices); diff != "" {
		t.Errorf("prices (-want +got):\n%s", diff)
	}
	if _, ok := (&Candidate{}).Price(); ok {
		t.Error("a path without a cost has a price")
	}
}

// TestBand checks the band two prices tie within: a fifth of the smaller,
// at least bandFloor and at most bandCap, the difference at the band's edge
// beyond it.
func TestBand(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		a, b   time.Duration
		beyond bool
	}{
		{a: ms, b: 2500 * time.Microsecond, beyond: false},       // within the floor
		{a: 5 * ms, b: 7 * ms, beyond: true},                     // at the floor
		{a: 15 * ms, b: 17900 * time.Microsecond, beyond: false}, // within a fifth
		{a: 15 * ms, b: 18 * ms, beyond: true},                   // at a fifth
		{a: 200 * ms, b: 200*ms + bandCap - ms, beyond: false},   // within the cap
		{a: 200 * ms, b: 200*ms + bandCap, beyond: true},         // at the cap
	} {
		if got := BeyondBand(tc.a, tc.b); got != tc.beyond {
			t.Errorf("BeyondBand(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.beyond)
		}
		if got := BeyondBand(tc.b, tc.a); got != tc.beyond {
			t.Errorf("BeyondBand(%v, %v) = %v, want %v", tc.b, tc.a, got, tc.beyond)
		}
	}
}

// TestPickRequests checks the entries a pick updates for its destination:
// the pick in use; the best other path sharing no link with it, standby; a
// suspect path whose prior order beats the pick's, suspect; an ejected path
// whose prior order beats the pick's, half-open at its backoff; either one
// whatever its order while the pick runs hot or is ejected; all stamped with
// the pick's time; and the lapse of another destination's.
func TestPickRequests(t *testing.T) {
	// requests returns the provider's entries by path, failing on a path
	// two entries name.
	requests := func(t *testing.T, p *PathProvider) map[bus.PathID]bus.PathRequest {
		t.Helper()
		out := make(map[bus.PathID]bus.PathRequest)
		for r := range p.Requests.Latest().All() {
			if _, ok := out[r.ID]; ok {
				t.Errorf("two entries name %q", r.ID)
			}
			out[r.ID] = r
		}
		return out
	}

	t.Run("in use and standby", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		lapsed := time.Now().Add(-bus.RequestLapse - time.Second)
		f.p.Requests.Update(func(r bus.PathRequests) bus.PathRequests {
			return r.Requested(picksRequester, iaMid, []bus.PathRequest{{ID: "old", Dst: iaMid, Picked: lapsed}}, lapsed)
		})
		before := time.Now()
		if _, err := f.p.Choose(context.Background(), iaDest); err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 2 {
			t.Fatalf("requests = %v, want the pick and its standby alone", got)
		}
		inUse, standby := got[f.viaMid.ID], got[f.direct.ID]
		if inUse.Role != bus.PathInUse || standby.Role != bus.PathStandby {
			t.Errorf("roles = %d, %d, want in use and standby", inUse.Role, standby.Role)
		}
		if inUse.Dst != iaDest || inUse.Path == nil || !slices.Equal(inUse.Links, f.viaMid.Crossed) {
			t.Errorf("the in-use entry = %+v, want the pick's destination, path, and crossed pairs", inUse)
		}
		if inUse.Picked.Before(before) || !standby.Picked.Equal(inUse.Picked) {
			t.Errorf("picked at %v and %v, want the pick's time", inUse.Picked, standby.Picked)
		}
	})

	t.Run("half-open", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		lastLoss := time.Now().Add(-5 * time.Second)
		f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: ejectedAt(lastLoss)})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 2 || pick.ID != f.direct.ID || got[f.direct.ID].Role != bus.PathInUse {
			t.Fatalf("requests = %v, want the direct route in use and the ejected one alone", got)
		}
		halfOpen := got[f.viaMid.ID]
		if halfOpen.Role != bus.PathHalfOpen || !halfOpen.Due.Equal(lastLoss.Add(20*time.Second)) {
			t.Errorf("the ejected entry = role %d due %v, want half-open 20s after its last loss",
				halfOpen.Role, halfOpen.Due)
		}
	})

	t.Run("an ejected path the pick outranks", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		f.measure(map[*Candidate]bus.PathRecord{&f.direct: ejectedAt(time.Now())})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		if got := requests(t, f.p); len(got) != 1 || pick.ID != f.viaMid.ID || got[pick.ID].Role != bus.PathInUse {
			t.Errorf("requests = %v, want the pick in use alone", got)
		}
	})

	t.Run("an ejected path the pick outranks, the pick running hot", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		lastLoss := time.Now()
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: marked(time.Now(), ReadingSamples, 20*time.Millisecond),
			&f.direct: ejectedAt(lastLoss),
		})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 2 || pick.ID != f.viaMid.ID || got[pick.ID].Role != bus.PathInUse {
			t.Fatalf("requests = %v, want the hot pick in use and the ejected path alone", got)
		}
		if halfOpen := got[f.direct.ID]; halfOpen.Role != bus.PathHalfOpen || !halfOpen.Due.Equal(lastLoss.Add(backoff(2))) {
			t.Errorf("the ejected entry = role %d due %v, want half-open at its backoff", halfOpen.Role, halfOpen.Due)
		}
	})

	t.Run("every path ejected", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		lastLoss := time.Now()
		// The first branch through the middle answered faster before both
		// were ejected, so the pick takes it, and the direct route's prior
		// order ranks under it.
		viaMid, direct := ejectedAt(lastLoss), ejectedAt(lastLoss)
		viaMid.Samples[0].RTT, direct.Samples[0].RTT = time.Millisecond, 100*time.Millisecond
		f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: viaMid, &f.direct: direct})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 2 || pick.ID != f.viaMid.ID || got[pick.ID].Role != bus.PathInUse {
			t.Fatalf("requests = %v, want the ejected pick in use and the other ejected path alone", got)
		}
		if halfOpen := got[f.direct.ID]; halfOpen.Role != bus.PathHalfOpen || !halfOpen.Due.Equal(lastLoss.Add(backoff(2))) {
			t.Errorf("the other ejected entry = role %d due %v, want half-open at its backoff", halfOpen.Role, halfOpen.Due)
		}
	})

	t.Run("a suspect path whose prior order beats the pick's", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		// A second branch through the middle, over a link to the core of its
		// own. A failed path through the leaf's link to the middle makes
		// both branches through it suspect while the direct route answers.
		f.p = f.provider(t, f.upDirect, f.upMid, signedLine(t, time.Now(),
			linkHop{ia: iaCore, eg: 26, latency: 6 * time.Millisecond},
			linkHop{ia: iaMid, in: 25, eg: 23, latency: 5 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 24}))
		f.p.Measurements = new(bus.Topic[bus.PathMeasurements])
		f.p.Requests = new(bus.Topic[bus.PathRequests])
		now := time.Now()
		f.measure(map[*Candidate]bus.PathRecord{
			f.failedThrough(segment.LinkID{IA: iaLeaf, IfID: 24}): ejectedAt(now),
			&f.direct: answered(now, 50*time.Millisecond),
		})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 3 || pick.ID != f.direct.ID || got[f.viaMid.ID].Role != bus.PathStandby {
			t.Fatalf("requests = %v, want the direct route, the middle branch standby, and a suspect", got)
		}
		for id, r := range got {
			if id != pick.ID && id != f.viaMid.ID && r.Role != bus.PathSuspect {
				t.Errorf("the second middle branch's entry %q = role %d, want suspect", id, r.Role)
			}
		}
	})

	t.Run("a suspect path the pick outranks", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		// The second branch through the middle is suspect by a failed path
		// through its own link to the core, and the first branch answers.
		f.p = f.provider(t, f.upDirect, f.upMid, signedLine(t, time.Now(),
			linkHop{ia: iaCore, eg: 26, latency: 6 * time.Millisecond},
			linkHop{ia: iaMid, in: 25, eg: 23, latency: 5 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 24}))
		f.p.Measurements = new(bus.Topic[bus.PathMeasurements])
		f.p.Requests = new(bus.Topic[bus.PathRequests])
		now := time.Now()
		f.measure(map[*Candidate]bus.PathRecord{
			f.failedThrough(segment.LinkID{IA: iaCore, IfID: 26}): ejectedAt(now),
			&f.viaMid: answered(now, 20*time.Millisecond),
		})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 2 || pick.ID != f.viaMid.ID || got[f.direct.ID].Role != bus.PathStandby {
			t.Errorf("requests = %v, want the first middle branch in use and the direct route standby alone", got)
		}
	})

	t.Run("a suspect path the pick outranks, every path that serves hot", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		// The second branch through the middle is suspect by a failed path
		// through its own link to the core; the first branch, the pick, and
		// the direct route answer, every answer marked.
		f.p = f.provider(t, f.upDirect, f.upMid, signedLine(t, time.Now(),
			linkHop{ia: iaCore, eg: 26, latency: 6 * time.Millisecond},
			linkHop{ia: iaMid, in: 25, eg: 23, latency: 5 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 24}))
		f.p.Measurements = new(bus.Topic[bus.PathMeasurements])
		f.p.Requests = new(bus.Topic[bus.PathRequests])
		now := time.Now()
		f.measure(map[*Candidate]bus.PathRecord{
			f.failedThrough(segment.LinkID{IA: iaCore, IfID: 26}): ejectedAt(now),
			&f.viaMid: marked(now, ReadingSamples, 20*time.Millisecond),
			&f.direct: marked(now, ReadingSamples, 50*time.Millisecond),
		})
		pick, err := f.p.Choose(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, f.p)
		if len(got) != 3 || pick.ID != f.viaMid.ID || got[f.direct.ID].Role != bus.PathStandby {
			t.Fatalf("requests = %v, want the first middle branch in use, the direct route standby, and a suspect", got)
		}
		for id, r := range got {
			if id != pick.ID && id != f.direct.ID && r.Role != bus.PathSuspect {
				t.Errorf("the second middle branch's entry %q = role %d, want suspect", id, r.Role)
			}
		}
	})

	t.Run("LocalPath's disjoint standby", func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		// A second branch through the middle, over a link to the core of its
		// own, ranks between the pick and the direct branch, and shares the
		// leaf's link to the middle with the pick.
		p := f.provider(t, f.upDirect, f.upMid, signedLine(t, time.Now(),
			linkHop{ia: iaCore, eg: 26, latency: 6 * time.Millisecond},
			linkHop{ia: iaMid, in: 25, eg: 23, latency: 5 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 24}))
		p.Requests = new(bus.Topic[bus.PathRequests])
		pick, err := p.local(iaCore)
		if err != nil {
			t.Fatal(err)
		}
		got := requests(t, p)
		if len(got) != 2 || got[pick.ID].Role != bus.PathInUse {
			t.Fatalf("requests = %v, want the pick and a standby", got)
		}
		for id, r := range got {
			if id != pick.ID && (r.Role != bus.PathStandby || slices.ContainsFunc(r.Links,
				func(l segment.LinkID) bool { return slices.Contains(pick.Crossed, l) })) {
				t.Errorf("the other entry %q = %+v, want a standby sharing no link with the pick", id, r)
			}
		}
	})
}

// TestHot checks when a path's answers read hot: three answered within
// hotSpan, all marked, do; two of three marked do not, nor marks past the
// span; lost probes count for neither side.
func TestHot(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	answer := func(ago time.Duration, marked bool) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), RTT: 10 * time.Millisecond, Marked: marked}
	}
	lost := func(ago time.Duration) bus.PathSample {
		return bus.PathSample{At: now.Add(-ago), Lost: true}
	}
	s := time.Second
	tests := []struct {
		name    string
		samples []bus.PathSample
		want    bool
	}{
		{"three answers marked", []bus.PathSample{answer(10*s, true), answer(5*s, true), answer(0, true)}, true},
		{"two of three marked", []bus.PathSample{answer(10*s, true), answer(5*s, false), answer(0, true)}, false},
		{"marks past the span", []bus.PathSample{
			answer(hotSpan+10*s, true), answer(hotSpan+5*s, true), answer(5*s, true), answer(0, true)}, false},
		{"lost probes between marked answers", []bus.PathSample{
			answer(10*s, true), lost(7 * s), answer(5*s, true), lost(2 * s), answer(0, true)}, true},
		{"nothing answered", []bus.PathSample{lost(10 * s), lost(5 * s), lost(0)}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hot(tc.samples, now); got != tc.want {
				t.Errorf("hot() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestHotRanksAfterCool checks the picks' order of a hot path: after a
// healthy path that is not hot, however cheaper, and still before a suspect
// one.
func TestHotRanksAfterCool(t *testing.T) {
	fast, slow := 5*time.Millisecond, 50*time.Millisecond
	hotPath := Candidate{Health: HealthHealthy, Cost: &fast, Hot: true}
	cool := Candidate{Health: HealthHealthy, Cost: &slow}
	suspect := Candidate{Health: HealthSuspect, Cost: &fast}
	if !ranksAbove(&cool, &hotPath) || ranksAbove(&hotPath, &cool) {
		t.Error("a hot path ranked above a slower healthy path that is not hot")
	}
	if !ranksAbove(&hotPath, &suspect) {
		t.Error("a suspect path ranked above a healthy hot one")
	}
}
