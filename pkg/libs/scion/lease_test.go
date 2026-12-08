package scion

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	spath "github.com/scionproto/scion/pkg/slayers/path/scion"

	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/evidence"
	"github.com/fancl20/cion/pkg/libs/segment"
	"github.com/fancl20/cion/pkg/modules/pathdb"
)

// heartbeats returns a record of n probes of the round trip, a second apart,
// the last sent at at.
func heartbeats(at time.Time, n int, rtt time.Duration) bus.PathRecord {
	r := bus.PathRecord{LastAnswer: at}
	for i := n - 1; i >= 0; i-- {
		r.Samples = append(r.Samples, bus.PathSample{At: at.Add(-time.Duration(i) * time.Second), RTT: rtt})
	}
	return r
}

// leased reads the lease.
func leased(t *testing.T, l *Lease) Leased {
	t.Helper()
	got, err := l.Path()
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestLeaseKeepsAndMoves checks what keeps and moves a lease: the first read
// leases the best path; a suspect leased path stays; an ejected one is left
// at once, but for another ejected one; a path within the band never takes
// over; a healthy path cheaper beyond the band takes over only once both
// prices' bounds stand and part by the band, and that verdict has stood for
// LeaseSwitchHold with a fresh probe of each path.
func TestLeaseKeepsAndMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the best %q", got, f.viaMid.ID)
		}

		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: answered(time.Now(), 5*ms),
			&f.direct: answered(time.Now(), 50*ms),
		})
		time.Sleep(LeaseEvaluation)
		lease.Lost(f.viaMid.ID)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Errorf("a suspect leased path moved the lease to %q", got)
		}

		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: ejectedAt(time.Now()),
			&f.direct: answered(time.Now(), 50*ms),
		})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("an ejected leased path kept the lease on %q", got)
		}

		slow := answered(time.Now().Add(-time.Minute), 50*ms)
		slow.LastLoss, slow.LostBursts = time.Now(), 2
		for range 2 * 5 {
			slow.Samples = append(slow.Samples, bus.PathSample{At: time.Now(), Lost: true})
		}
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: ejectedAt(time.Now()),
			&f.direct: slow,
		})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("with every path ejected the lease moved to %q", got)
		}

		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: answered(time.Now(), 45*ms),
			&f.direct: answered(time.Now(), 50*ms),
		})
		for range 3 * LeaseSwitchHold / LeaseEvaluation {
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatal("a path within the band took the lease")
			}
		}

		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples-1, 5*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
		})
		for range 3 * LeaseSwitchHold / LeaseEvaluation {
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatal("a cheaper path too few probes bound took the lease")
			}
		}

		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
		})
		for range LeaseSwitchHold / LeaseEvaluation {
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatal("the cheaper path took the lease without a fresh probe of each path")
			}
		}
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
		})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Errorf("the cheaper path stood its hold, the lease still on %q", got)
		}
	})
}

// TestLeaseMovesForATransit checks the band's cap on long paths: a healthy
// path whose price beats the leased one's by a transit's price takes over,
// though within a fifth of it.
func TestLeaseMovesForATransit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 100*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
		})
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the middle's %q", got, f.viaMid.ID)
		}
		// 205ms through the middle prices at 205ms and two transits' charge,
		// 200ms direct at 200ms and one's.
		slow := func() {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 205*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
			})
		}
		slow()
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		time.Sleep(LeaseSwitchHold)
		slow()
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Errorf("the lease holds %q, want the direct route, a transit's price cheaper", got)
		}
	})
}

// TestLeaseHoldsAgainstSpreadProbes checks that a path cheaper by its median
// but whose probes spread, its bounds straddling the leased path's price,
// never takes the lease, however long its probes keep coming.
func TestLeaseHoldsAgainstSpreadProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		spread := func(at time.Time) bus.PathRecord {
			r := bus.PathRecord{LastAnswer: at}
			for i, rtt := range []time.Duration{300 * ms, 10 * ms, 15 * ms, 20 * ms, 25 * ms} {
				r.Samples = append(r.Samples, bus.PathSample{At: at.Add(time.Duration(i-4) * time.Second), RTT: rtt})
			}
			return r
		}
		measure := func() {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: spread(time.Now()),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 60*ms),
			})
		}
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: ejectedAt(time.Now()),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 60*ms),
		})
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("the first read leased %q, want the direct route %q", got, f.direct.ID)
		}
		for range 6 * LeaseSwitchHold / LeaseEvaluation {
			measure()
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatal("a path whose bounds straddle the leased path's price took the lease")
			}
		}
	})
}

// TestLeaseHoldEndsWithItsVerdict checks that a verdict that lapses ends
// the hold: a cheaper path whose bounds part from the leased path's starts
// it, a spread of its probes ends it, and once its bounds part again the
// hold starts over, however long ago the first began.
func TestLeaseHoldEndsWithItsVerdict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		measure := func(mid bus.PathRecord) {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: mid,
				&f.direct: heartbeats(time.Now(), ReadingSamples, 60*ms),
			})
		}
		spread := func(at time.Time) bus.PathRecord {
			r := heartbeats(at, ReadingSamples, 10*ms)
			r.Samples[0].RTT = 300 * ms
			return r
		}
		measure(ejectedAt(time.Now()))
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("the first read leased %q, want the direct route %q", got, f.direct.ID)
		}
		measure(heartbeats(time.Now(), ReadingSamples, 10*ms))
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		measure(spread(time.Now()))
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		time.Sleep(LeaseSwitchHold)
		measure(heartbeats(time.Now(), ReadingSamples, 10*ms))
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatal("the cheaper path took the lease on a hold its lapsed verdict began")
		}
		time.Sleep(LeaseSwitchHold)
		measure(heartbeats(time.Now(), ReadingSamples, 10*ms))
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Errorf("the cheaper path stood its new hold, the lease still on %q", got)
		}
	})
}

// TestLeaseRecordsItsMoves checks the record each change of a lease's path
// appends to the journal of changes: the first read's, an ejection's, and a
// cheaper path's beside the band and both prices' estimates.
func TestLeaseRecordsItsMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		f.p.Changes = new(bus.Journal[bus.Change])
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 100*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
		})
		lease := f.p.Lease(iaDest)
		leased(t, lease)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: ejectedAt(time.Now()),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
		})
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		recovered := func() {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 10*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
			})
		}
		recovered()
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		time.Sleep(LeaseSwitchHold)
		recovered()
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the lease holds %q, want the recovered middle's %q", got, f.viaMid.ID)
		}

		changes, _ := f.p.Changes.Since(0)
		type move struct{ from, to, why string }
		var records []evidence.Record
		var got []move
		for _, c := range changes {
			r, ok := c.(evidence.Record)
			if !ok || r.Change != LeaseMoved || r.Subject != iaDest.String() {
				t.Errorf("change %+v is no record of the lease's move", c)
				continue
			}
			records = append(records, r)
			got = append(got, move{r.From, r.To, r.Why})
		}
		mid, direct := string(f.viaMid.ID), string(f.direct.ID)
		want := []move{{"", mid, whyFirst}, {mid, direct, whyEjected}, {direct, mid, whyCheaper}}
		if diff := cmp.Diff(want, got, cmp.AllowUnexported(move{})); diff != "" {
			t.Fatalf("records (-want +got):\n%s", diff)
		}
		cheaper := records[2]
		from, to := cheaper.Weighed[0], cheaper.Weighed[1]
		// The direct route prices its 200ms beside a transit, the middle's its
		// 10ms beside two.
		ownPrice, midPrice := 200*ms+2*TransitPenalty, 10*ms+4*TransitPenalty
		if cheaper.Line != Band(midPrice, ownPrice) || from.Name != "from" || to.Name != "to" ||
			from.Value != ownPrice || from.Lo != ownPrice || to.Value != midPrice || to.Hi != midPrice ||
			to.Answered != ReadingSamples {
			t.Errorf("the cheaper path's record weighed %+v and %+v over %v", from, to, cheaper.Line)
		}
	})
}

// TestLeaseIdleTakesACheaperPath checks an idle lease: a healthy path cheaper
// beyond the band that one probe prices never takes a lease in use, but takes
// the lease at once at a read that finds it unused for bus.RequestLapse, and
// the move's record names both prices' estimates; a lease no caller ever
// used takes such a path at once too.
func TestLeaseIdleTakesACheaperPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		f.p.Changes = new(bus.Journal[bus.Change])
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: ejectedAt(time.Now()),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
		})
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("the first read leased %q, want the direct %q", got, f.direct.ID)
		}
		recovered := func(f measuredFixture) {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: answered(time.Now(), 10*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
			})
		}
		recovered(f)
		for range 3 * LeaseSwitchHold / LeaseEvaluation {
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatalf("a path one probe prices took the lease in use, now on %q", got)
			}
		}

		time.Sleep(bus.RequestLapse)
		recovered(f)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the idle lease kept %q, want the cheaper %q at once", got, f.viaMid.ID)
		}
		changes, _ := f.p.Changes.Since(0)
		r, ok := changes[len(changes)-1].(evidence.Record)
		if !ok || r.Why != whyIdle || r.From != string(f.direct.ID) || r.To != string(f.viaMid.ID) || r.Line == 0 ||
			len(r.Weighed) != 2 || r.Weighed[0].Answered != ReadingSamples || r.Weighed[1].Answered != 1 {
			t.Errorf("the idle move recorded %+v", changes[len(changes)-1])
		}

		g := newMeasuredFixture(t, time.Minute)
		g.measure(map[*Candidate]bus.PathRecord{
			&g.viaMid: ejectedAt(time.Now()),
			&g.direct: heartbeats(time.Now(), ReadingSamples, 200*ms),
		})
		unused := g.p.Lease(iaDest)
		if got, err := unused.Peek(); err != nil || got.ID != g.direct.ID {
			t.Fatalf("the unused lease's first read leased %q (%v), want the direct %q", got.ID, err, g.direct.ID)
		}
		recovered(g)
		time.Sleep(LeaseEvaluation)
		if got, err := unused.Peek(); err != nil || got.ID != g.viaMid.ID {
			t.Errorf("a lease no caller used kept %q (%v), want the cheaper %q at once", got.ID, err, g.viaMid.ID)
		}
	})
}

// TestLeaseIgnoresUnmeasuredChallengers checks that an unmeasured path whose
// declared cost beats the leased path's beyond the band never takes over.
func TestLeaseIgnoresUnmeasuredChallengers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: ejectedAt(time.Now()),
			&f.direct: answered(time.Now(), 50*time.Millisecond),
		})
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("the first read leased %q, want the healthy %q", got, f.direct.ID)
		}
		f.measure(map[*Candidate]bus.PathRecord{&f.direct: answered(time.Now(), 50*time.Millisecond)})
		for range 3 * LeaseSwitchHold / LeaseEvaluation {
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatalf("the unmeasured path %q took the lease", got)
			}
		}
	})
}

// TestLeaseComparesPricesWithinTheSpan checks that a lease compares the
// prices of ReadingSpan: a path fast only in probes past the span never takes
// the lease, and a path left behind, slow only in probes past the span, takes
// it back once its probes within the span beat the leased path's beyond the
// band.
func TestLeaseComparesPricesWithinTheSpan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newMeasuredFixture(t, time.Minute)
		probes := func(at time.Time, n int, rtt time.Duration) []bus.PathSample {
			return slices.Repeat([]bus.PathSample{{At: at, RTT: rtt}}, n)
		}
		record := func(samples ...[]bus.PathSample) bus.PathRecord {
			r := bus.PathRecord{Samples: slices.Concat(samples...)}
			r.LastAnswer = r.Samples[len(r.Samples)-1].At
			return r
		}

		now := time.Now()
		f.measure(map[*Candidate]bus.PathRecord{
			&f.direct: record(probes(now, bus.PathSamples, 50*ms)),
			&f.viaMid: record(probes(now, 1, 200*ms)),
		})
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("the first read leased %q, want the direct route %q", got, f.direct.ID)
		}
		f.measure(map[*Candidate]bus.PathRecord{
			&f.direct: record(probes(now, bus.PathSamples, 50*ms)),
			&f.viaMid: record(probes(now.Add(-2*ReadingSpan), bus.PathSamples-1, 5*ms), probes(now, 1, 200*ms)),
		})
		for range 3 * LeaseSwitchHold / LeaseEvaluation {
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatal("a path fast only past the span took the lease")
			}
		}

		// Each phase measures twice, so that a fresh probe of each path
		// answers within the hold.
		slowDirect := func() {
			now := time.Now()
			f.measure(map[*Candidate]bus.PathRecord{
				&f.direct: record(probes(now, bus.PathSamples, 100*ms)),
				&f.viaMid: record(probes(now, bus.PathSamples, 10*ms)),
			})
		}
		slowDirect()
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		time.Sleep(LeaseSwitchHold)
		slowDirect()
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the lease holds %q, want the middle's %q", got, f.viaMid.ID)
		}
		fastAgain := func() {
			now := time.Now()
			f.measure(map[*Candidate]bus.PathRecord{
				&f.direct: record(probes(now.Add(-2*ReadingSpan), 15, 300*ms), probes(now, 5, 10*ms)),
				&f.viaMid: record(probes(now, bus.PathSamples, 40*ms)),
			})
		}
		fastAgain()
		time.Sleep(LeaseEvaluation)
		leased(t, lease)
		time.Sleep(LeaseSwitchHold)
		fastAgain()
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Errorf("a path slow only past the span stayed behind, the lease on %q", got)
		}
	})
}

// TestLeaseRefreshesTheLeasedPath checks that an evaluation refreshes the
// leased path to its freshest composition: a fresher origination of the
// leased route replaces the one leased, and the lease names its segment.
func TestLeaseRefreshesTheLeasedPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRankFixture(t, time.Minute)
		direct := func(origin time.Time) *segment.PCB {
			return signedLine(t, origin,
				linkHop{ia: iaCore, eg: 11, latency: 40 * time.Millisecond},
				linkHop{ia: iaLeaf, in: 12})
		}
		p := f.provider(t, direct(time.Now().Add(-4*time.Minute)))
		lease := p.Lease(iaDest)
		first := leased(t, lease)
		fresher := direct(time.Now().Add(-2 * time.Minute))
		if _, err := p.DB.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  fresher,
		}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(LeaseEvaluation)
		got := leased(t, lease)
		if got.ID != first.ID || !PathExpiry(got.Path).After(PathExpiry(first.Path)) {
			t.Errorf("the lease holds %q lapsing at %v, want %q's fresher origination",
				got.ID, PathExpiry(got.Path), first.ID)
		}
		if !slices.ContainsFunc(got.Segments, func(s *pathdb.Segment) bool { return s.PCB == fresher }) {
			t.Error("the lease does not name the fresher origination's segment")
		}
	})
}

// TestLeaseLeavesExpiringPath checks that a leased path whose hop fields
// lapse within LeaseExpiryMargin is left for one that lapses later, and that
// with every path lapsing the bootstrap route stands in.
func TestLeaseLeavesExpiringPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRankFixture(t, time.Minute)
		// The direct route was originated an hour after the middle's, so its
		// hop fields lapse an hour later.
		direct := signedLine(t, time.Now().Add(time.Hour),
			linkHop{ia: iaCore, eg: 11, latency: 40 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 12})
		p := f.provider(t, direct, f.upMid)
		route := linePCB(t, time.Now(), iaCore, iaLeaf).ReversePath()
		p.Bootstrap = func(addr.IA) *spath.Decoded { return route }
		lease := p.Lease(iaDest)
		first := leased(t, lease)

		time.Sleep(time.Until(PathExpiry(first.Path).Add(-LeaseExpiryMargin)) + time.Second)
		if got := leased(t, lease).ID; got == first.ID || got == "" {
			t.Errorf("a lapsing leased path kept the lease: %q", got)
		}

		time.Sleep(time.Hour)
		if got := leased(t, lease); got.ID != "" || got.Path != route {
			t.Errorf("with every path lapsing the lease holds %+v, want the bootstrap route", got)
		}
	})
}

// TestLeaseLeavesAStalePath checks that a leased path gone stale — its
// pieces no longer refreshed, as across a link turned passive — is left at
// once for a fresh healthy path, however cheaper the stale one reads, the
// move recorded, and that the stale path takes the lease back by no price.
func TestLeaseLeavesAStalePath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		// The route through the middle was originated four minutes ago, the
		// direct one now.
		f := newMeasuredFixture(t, StaleAfter-time.Minute)
		f.p.Changes = new(bus.Journal[bus.Change])
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the best %q", got, f.viaMid.ID)
		}
		time.Sleep(2 * time.Minute)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: answered(time.Now(), 5*ms),
			&f.direct: answered(time.Now(), 50*ms),
		})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Fatalf("the lease kept %q gone stale, want the fresh %q", got, f.direct.ID)
		}
		changes, _ := f.p.Changes.Since(0)
		if i := slices.IndexFunc(changes, func(c bus.Change) bool {
			r, ok := c.(evidence.Record)
			return ok && r.Why == whyStale
		}); i < 0 {
			t.Errorf("the journal holds %v, want the stale path's move", changes)
		}
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != f.direct.ID {
			t.Errorf("the lease moved back to %q, stale, want the fresh %q kept", got, f.direct.ID)
		}
	})
}

// TestLeaseKeepsAStalePathForAnUnprovenOne checks the stale rule's other
// side: a fresh path no probe has proven healthy draws no lease off a stale
// one that answers, though its declared cost ranks it above the stale one's
// slow answers.
func TestLeaseKeepsAStalePathForAnUnprovenOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newMeasuredFixture(t, StaleAfter-time.Minute)
		lease := f.p.Lease(iaDest)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the best %q", got, f.viaMid.ID)
		}
		time.Sleep(2 * time.Minute)
		f.measure(map[*Candidate]bus.PathRecord{&f.viaMid: answered(time.Now(), 900*time.Millisecond)})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Errorf("the lease left the stale %q for %q, unproven; want it kept", f.viaMid.ID, got)
		}
	})
}

// TestLeaseReadsItsPathByItsFreshestComposition checks that a leased path
// reads stale only while no fresh composition serves it: a stale
// composition of fewer hops leaves it fresh, so a cheaper path takes the
// lease by the switch's hold, not at once as from a stale path.
func TestLeaseReadsItsPathByItsFreshestComposition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newRankFixture(t, time.Minute)
		// A segment the destination originated, down through the core and
		// the middle, crosses the links the middle's join with the core's
		// segment to the destination does, in one segment of fewer hops; it
		// went stale.
		fromDest := signedLine(t, time.Now().Add(-(StaleAfter + time.Minute)),
			linkHop{ia: iaDest, eg: 32, latency: 5 * ms},
			linkHop{ia: iaCore, in: 31, eg: 21, latency: 5 * ms},
			linkHop{ia: iaMid, in: 22, eg: 23, latency: 5 * ms},
			linkHop{ia: iaLeaf, in: 24})
		p := f.provider(t, f.upDirect, f.upMid, fromDest)
		p.Measurements = new(bus.Topic[bus.PathMeasurements])
		candidates, err := p.Enumerate(context.Background(), iaDest)
		if err != nil {
			t.Fatal(err)
		}
		var direct, joined, branch *Candidate
		for i := range candidates {
			switch c := &candidates[i]; {
			case c.Segments[0].PCB == f.upDirect:
				direct = c
			case c.Segments[0].PCB == f.upMid:
				joined = c
			case c.Segments[0].PCB == fromDest && len(c.Segments) == 1:
				branch = c
			}
		}
		if direct == nil || joined == nil || branch == nil || branch.ID != joined.ID ||
			branch.Hops >= joined.Hops || !branch.Stale || joined.Stale {

			t.Fatalf("direct %v, joined %v, branch %v; want the path through the middle composed twice, "+
				"the stale composition of fewer hops", direct, joined, branch)
		}
		measure := func(records map[*Candidate]bus.PathRecord) {
			m := make(map[bus.PathID]bus.PathRecord, len(records))
			for c, r := range records {
				r.Links = c.Crossed
				m[c.ID] = r
			}
			p.Measurements.Publish(bus.NewPathMeasurements(m))
		}
		measure(map[*Candidate]bus.PathRecord{joined: answered(time.Now(), 30*ms)})
		lease := p.Lease(iaDest)
		if got := leased(t, lease).ID; got != joined.ID {
			t.Fatalf("the first read leased %q, want the path through the middle %q", got, joined.ID)
		}
		measure(map[*Candidate]bus.PathRecord{
			joined: answered(time.Now(), 30*ms),
			direct: answered(time.Now(), 5*ms),
		})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != joined.ID {
			t.Errorf("the lease left %q, fresh, for the cheaper %q at once; want it held", joined.ID, got)
		}
	})
}

// TestLeaseEvaluates checks the lease's reads: the reads within
// LeaseEvaluation share one evaluation; Path reads the lookups' held answers
// without waiting, and Await waits for the destination's lookup while
// nothing composes.
func TestLeaseEvaluates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRankFixture(t, time.Minute)
		p := f.provider(t, f.upDirect)
		var mtx sync.Mutex
		landed, waited, lookups := false, false, 0
		land := make(chan struct{})
		p.Lookup = func(ctx context.Context, dst addr.IA) []*pathdb.Segment {
			mtx.Lock()
			lookups++
			wait := !landed && ctx.Err() == nil
			waited = waited || wait
			mtx.Unlock()
			if wait {
				<-land
			}
			mtx.Lock()
			defer mtx.Unlock()
			if !landed {
				return nil
			}
			return []*pathdb.Segment{{Type: pathdb.SegmentTypeDown, PCB: f.down}}
		}
		state := func() (int, bool) {
			mtx.Lock()
			defer mtx.Unlock()
			return lookups, waited
		}
		// Nothing composes to the destination before its down segment lands.
		lease := p.Lease(iaDest)
		for range 3 {
			if _, err := lease.Path(); err == nil {
				t.Fatal("a lease composed before the lookup landed")
			}
		}
		if n, w := state(); n != 1 || w {
			t.Fatalf("lookups = %d, waited %v; want one lookup, not waited on", n, w)
		}

		done := make(chan error)
		go func() {
			_, err := lease.Await(context.Background())
			done <- err
		}()
		synctest.Wait()
		if _, w := state(); !w {
			t.Fatal("Await did not wait for the lookup")
		}
		mtx.Lock()
		landed = true
		mtx.Unlock()
		close(land)
		if err := <-done; err != nil {
			t.Errorf("Await = %v, want the path the lookup landed", err)
		}
	})
}

// TestLeaseRequests checks the entries an evaluation updates while the
// destination is in use: the leased path in use, picked at the last use,
// with its callers' confirmation and doubt, beside its standby; a read
// without use updates none, nor does one RequestLapse past the last use.
func TestLeaseRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		lease := f.p.Lease(iaDest)
		if _, err := lease.Peek(); err != nil {
			t.Fatal(err)
		}
		for r := range f.p.Requests.Latest().All() {
			t.Fatalf("a read without use requested %+v", r)
		}

		used := time.Now()
		id := leased(t, lease).ID
		lease.Delivered(id)
		time.Sleep(LeaseEvaluation)
		lease.Lost(f.direct.ID)
		if _, err := lease.Peek(); err != nil {
			t.Fatal(err)
		}
		entries := map[bus.PathID]bus.PathRequest{}
		for r := range f.p.Requests.Latest().All() {
			entries[r.ID] = r
		}
		inUse, standby := entries[id], entries[f.direct.ID]
		if len(entries) != 2 || inUse.Role != bus.PathInUse || standby.Role != bus.PathStandby {
			t.Fatalf("requests = %v, want the leased path in use and its standby", entries)
		}
		if !inUse.Picked.Equal(used) || !inUse.Confirmed.Equal(used) || !standby.Doubted.After(used) {
			t.Errorf("in use %+v, standby %+v; want picked and confirmed at the use, the standby doubted since",
				inUse, standby)
		}

		time.Sleep(bus.RequestLapse)
		lease.Delivered(id)
		if _, err := lease.Peek(); err != nil {
			t.Fatal(err)
		}
		for r := range f.p.Requests.Latest().All() {
			if r.ID == id && !r.Confirmed.Equal(used) {
				t.Errorf("an evaluation RequestLapse past the last use updated %+v", r)
			}
		}
	})
}

// TestLeaseRequestsItsChallenger checks that a lease measures the path it
// would move to: an unmeasured path ranking above the leased one, sharing a
// link with it so that another path is the disjoint standby, is requested
// weighed beside that one.
func TestLeaseRequestsItsChallenger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		// A second branch through the middle, over a link to the core of
		// its own, shares the leaf's link to the middle with the first.
		second := signedLine(t, time.Now(),
			linkHop{ia: iaCore, eg: 26, latency: 6 * time.Millisecond},
			linkHop{ia: iaMid, in: 25, eg: 23, latency: 5 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 24})
		p := f.provider(t, f.upDirect, f.upMid, second)
		p.Measurements = new(bus.Topic[bus.PathMeasurements])
		p.Requests = new(bus.Topic[bus.PathRequests])
		candidates, err := p.Enumerate(context.Background(), iaCore)
		if err != nil {
			t.Fatal(err)
		}
		branch := map[*segment.PCB]*Candidate{}
		for i := range candidates {
			branch[candidates[i].Segments[0].PCB] = &candidates[i]
		}
		direct, first, viaSecond := branch[f.upDirect], branch[f.upMid], branch[second]
		measure := func(records map[*Candidate]bus.PathRecord) {
			m := make(map[bus.PathID]bus.PathRecord, len(records))
			for c, r := range records {
				r.Links = c.Crossed
				m[c.ID] = r
			}
			p.Measurements.Publish(bus.NewPathMeasurements(m))
		}
		measure(map[*Candidate]bus.PathRecord{
			viaSecond: answered(time.Now(), 20*time.Millisecond),
			first:     ejectedAt(time.Now()),
		})
		lease := p.Lease(iaCore)
		if got := leased(t, lease).ID; got != viaSecond.ID {
			t.Fatalf("the lease took %q, want the second middle branch %q", got, viaSecond.ID)
		}

		// The second branch slows and the first's record is gone: the first
		// ranks above the leased path by its declared cost, unmeasured.
		measure(map[*Candidate]bus.PathRecord{viaSecond: answered(time.Now(), 80*time.Millisecond)})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != viaSecond.ID {
			t.Fatalf("the unmeasured first branch took the lease to %q", got)
		}
		roles := map[bus.PathID]bus.PathRole{}
		for r := range p.Requests.Latest().All() {
			roles[r.ID] = r.Role
		}
		want := map[bus.PathID]bus.PathRole{
			viaSecond.ID: bus.PathInUse, direct.ID: bus.PathStandby, first.ID: bus.PathWeighed,
		}
		if diff := cmp.Diff(want, roles); diff != "" {
			t.Errorf("requests (-want +got):\n%s", diff)
		}
	})
}

// staleBranches builds the leaf's provider over its routes to the core: the
// first branch through the middle, originated four minutes before now; a
// second branch through the middle, sharing the leaf's link to the middle
// with the first, declaring 20ms; and either the direct route, 40ms,
// crossing none of their links, or, where stalePeer, a third branch through
// the middle as old as the first. It returns the provider, the publisher of
// records by the candidates they measure, and the candidates of the first
// and second branches and of the third route.
func staleBranches(t *testing.T, stalePeer bool) (
	p *PathProvider, measure func(map[*Candidate]bus.PathRecord), first, second, third *Candidate,
) {
	t.Helper()
	f := newRankFixture(t, StaleAfter-time.Minute)
	secondUp := signedLine(t, time.Now(),
		linkHop{ia: iaCore, eg: 26, latency: 15 * time.Millisecond},
		linkHop{ia: iaMid, in: 25, eg: 23, latency: 5 * time.Millisecond},
		linkHop{ia: iaLeaf, in: 24})
	thirdUp := f.upDirect
	if stalePeer {
		thirdUp = signedLine(t, time.Now().Add(-(StaleAfter - time.Minute)),
			linkHop{ia: iaCore, eg: 28, latency: 5 * time.Millisecond},
			linkHop{ia: iaMid, in: 27, eg: 23, latency: 5 * time.Millisecond},
			linkHop{ia: iaLeaf, in: 24})
	}
	p = f.provider(t, f.upMid, secondUp, thirdUp)
	p.Measurements = new(bus.Topic[bus.PathMeasurements])
	p.Requests = new(bus.Topic[bus.PathRequests])
	candidates, err := p.Enumerate(context.Background(), iaCore)
	if err != nil {
		t.Fatal(err)
	}
	branch := map[*segment.PCB]*Candidate{}
	for i := range candidates {
		branch[candidates[i].Segments[0].PCB] = &candidates[i]
	}
	measure = func(records map[*Candidate]bus.PathRecord) {
		m := make(map[bus.PathID]bus.PathRecord, len(records))
		for c, r := range records {
			r.Links = c.Crossed
			m[c.ID] = r
		}
		p.Measurements.Publish(bus.NewPathMeasurements(m))
	}
	return p, measure, branch[f.upMid], branch[secondUp], branch[thirdUp]
}

// TestLeaseLeavesAStalePathForTheBestFreshHealthyOne checks that a lease
// leaves its path once it reads stale for the best fresh path a probe proved
// healthy, though an unproven fresh path ranks above that one by its
// declared cost.
func TestLeaseLeavesAStalePathForTheBestFreshHealthyOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		p, measure, first, _, direct := staleBranches(t, false)
		measure(map[*Candidate]bus.PathRecord{first: answered(time.Now(), 10*ms), direct: answered(time.Now(), 90*ms)})
		lease := p.Lease(iaCore)
		if got := leased(t, lease).ID; got != first.ID {
			t.Fatalf("the first read leased %q, want the first branch %q", got, first.ID)
		}
		time.Sleep(2 * time.Minute)
		measure(map[*Candidate]bus.PathRecord{first: answered(time.Now(), 10*ms), direct: answered(time.Now(), 90*ms)})
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != direct.ID {
			t.Errorf("the lease holds %q gone stale, want the fresh healthy direct route %q", got, direct.ID)
		}
	})
}

// TestLeaseWeighsAFreshPathAgainstAStaleOne checks that a lease on a stale
// path measures the fresh path it would leave it for, though the stale
// path's answers price below it and a stale path answering cheaper stands
// by: the best fresh path, unmeasured, is requested weighed, and once it
// answers the lease moves to it.
func TestLeaseWeighsAFreshPathAgainstAStaleOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		p, measure, first, second, third := staleBranches(t, true)
		stale := func() map[*Candidate]bus.PathRecord {
			return map[*Candidate]bus.PathRecord{first: answered(time.Now(), 10*ms), third: answered(time.Now(), 12*ms)}
		}
		measure(stale())
		lease := p.Lease(iaCore)
		if got := leased(t, lease).ID; got != first.ID {
			t.Fatalf("the first read leased %q, want the first branch %q", got, first.ID)
		}
		time.Sleep(2 * time.Minute)
		measure(stale())
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != first.ID {
			t.Fatalf("the lease left the stale first branch for %q, unproven", got)
		}
		roles := map[bus.PathID]bus.PathRole{}
		for r := range p.Requests.Latest().All() {
			roles[r.ID] = r.Role
		}
		if role, ok := roles[second.ID]; !ok || role != bus.PathWeighed {
			t.Fatalf("requests %v, want the fresh second branch %q weighed", roles, second.ID)
		}
		records := stale()
		records[second] = answered(time.Now(), 40*ms)
		measure(records)
		time.Sleep(LeaseEvaluation)
		if got := leased(t, lease).ID; got != second.ID {
			t.Errorf("the lease holds %q gone stale, want the fresh second branch %q once it answered", got,
				second.ID)
		}
	})
}

// TestLeaseNoPath checks a lease of a destination no path composes for: each
// read reports ErrNoPath, naming the destination, the awaiting read's too,
// and the same lease serves the destination once a path composes.
func TestLeaseNoPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := &fakePathDB{}
		p := &PathProvider{IA: iaLeaf, DB: db}
		lease := p.Lease(iaDest)
		for name, read := range map[string]func() (Leased, error){
			"Path":  lease.Path,
			"Peek":  lease.Peek,
			"Await": func() (Leased, error) { return lease.Await(context.Background()) },
		} {
			if _, err := read(); !errors.Is(err, ErrNoPath) || !strings.Contains(err.Error(), iaDest.String()) {
				t.Errorf("%s = %v, want ErrNoPath naming %s", name, err, iaDest)
			}
		}

		// A route through the destination composes the path to it.
		if _, err := db.Insert(context.Background(), &pathdb.Segment{
			Type: pathdb.SegmentTypeUp,
			PCB:  linePCB(t, time.Now(), iaCore, iaDest, iaLeaf),
		}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(LeaseEvaluation)
		if got, err := lease.Path(); err != nil || got.ID == "" {
			t.Errorf("Path once a path composes = %q, %v, want the composed path", got.ID, err)
		}
	})
}

// TestLeaseDropped checks that every caller shares a destination's lease,
// that a lease read within RequestLapse outlives the sweep, and that one
// nothing read for RequestLapse is dropped.
func TestLeaseDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newMeasuredFixture(t, time.Minute)
		lease := f.p.Lease(iaDest)
		if f.p.Lease(iaDest) != lease {
			t.Fatal("two calls returned two leases")
		}
		time.Sleep(bus.RequestLapse - time.Minute)
		if _, err := lease.Peek(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if f.p.Lease(iaDest) != lease {
			t.Fatal("a lease read within RequestLapse was dropped")
		}
		time.Sleep(bus.RequestLapse)
		if f.p.Lease(iaDest) == lease {
			t.Error("a lease nothing read for RequestLapse outlived it")
		}
	})
}

// marked returns a record of n probes of the round trip, a second apart, the
// last sent at at, each answered marked.
func marked(at time.Time, n int, rtt time.Duration) bus.PathRecord {
	r := heartbeats(at, n, rtt)
	for i := range r.Samples {
		r.Samples[i].Marked = true
	}
	return r
}

// heldFixture is a measured fixture whose provider reads its source's held
// traffic from a switch the test sets, and counts the restarts of its
// destination's rate.
type heldFixture struct {
	measuredFixture
	mu       sync.Mutex
	held     bool
	restarts int
}

// newHeldFixture returns a held fixture whose traffic is not held back.
func newHeldFixture(t *testing.T) *heldFixture {
	f := &heldFixture{measuredFixture: newMeasuredFixture(t, time.Minute)}
	f.p.Holds = func(dst addr.IA, _ time.Time) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.held && dst.Equal(iaDest)
	}
	f.p.Restart = func(dst addr.IA, _ time.Time) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if dst.Equal(iaDest) {
			f.restarts++
		}
	}
	return f
}

// hold sets whether the source's rate holds the traffic back.
func (f *heldFixture) hold(held bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held = held
}

// restarted returns how many times the destination's rate restarted.
func (f *heldFixture) restarted() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.restarts
}

// TestLeaseLeavesAPathItsTrafficOverflows checks a lease whose source's rate
// holds its traffic back, its path's probes answered clean: it stays while
// every other path is hot; once a path that is not hot serves, it leaves for
// it within LeaseHotHold, slower though that path is, and restarts the
// destination's rate; it takes the path it left back for no price within
// LeaseHotBar, cool though that path reads; and once the bar lapses, it
// returns to it by the band as it takes any cheaper path.
func TestLeaseLeavesAPathItsTrafficOverflows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newHeldFixture(t)
		lease := f.p.Lease(iaDest)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
		})
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the cheaper %q", got, f.viaMid.ID)
		}

		f.hold(true)
		for range 2 * LeaseHotHold / LeaseEvaluation {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
				&f.direct: marked(time.Now(), ReadingSamples, 50*ms),
			})
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.viaMid.ID {
				t.Fatalf("with every other path hot the lease moved to %q", got)
			}
		}

		left := false
		for range LeaseHotHold/LeaseEvaluation + 1 {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
			})
			time.Sleep(LeaseEvaluation)
			if leased(t, lease).ID == f.direct.ID {
				left = true
				break
			}
		}
		if !left {
			t.Fatalf("the lease stayed on the path its traffic overflows %v past its hold", LeaseHotHold)
		}
		if got := f.restarted(); got != 1 {
			t.Errorf("the move restarted the destination's rate %d times, want once", got)
		}

		f.hold(false)
		for range (LeaseHotBar - LeaseEvaluation) / LeaseEvaluation {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
			})
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.direct.ID {
				t.Fatalf("the path the lease left took it back to %q within the bar", got)
			}
		}

		returned := false
		for range 2*LeaseSwitchHold/LeaseEvaluation + 2 {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
			})
			time.Sleep(LeaseEvaluation)
			if leased(t, lease).ID == f.viaMid.ID {
				returned = true
				break
			}
		}
		if !returned {
			t.Fatal("the bar lapsed, but the lease never returned to the cheaper path")
		}
		if got := f.restarted(); got != 2 {
			t.Errorf("two moves restarted the destination's rate %d times, want twice", got)
		}
	})
}

// TestLeaseKeepsAPathItsTrafficFits checks a lease whose path's probes come
// back marked while its source's rate holds nothing back: it keeps the path,
// though a path that is not hot serves, for the marks hold a held queue's
// share at their own level, and the held traffic alone moves the lease.
func TestLeaseKeepsAPathItsTrafficFits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newHeldFixture(t)
		lease := f.p.Lease(iaDest)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
			&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
		})
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the cheaper %q", got, f.viaMid.ID)
		}
		for range 2 * LeaseHotHold / LeaseEvaluation {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: marked(time.Now(), ReadingSamples, 5*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
			})
			time.Sleep(LeaseEvaluation)
			if got := leased(t, lease).ID; got != f.viaMid.ID {
				t.Fatalf("marks on the leased path moved the lease to %q, its traffic held back none", got)
			}
		}
		if got := f.restarted(); got != 0 {
			t.Errorf("a lease that kept its path restarted the destination's rate %d times", got)
		}
	})
}

// TestLeaseLeavesAPathItsTrafficOverflowsForAnEjectedOne checks a lease
// whose source's rate holds its traffic back, beside a slower path that was
// ejected: it asks for the slower path's half-open probe at its backoff,
// though the path's prior order ranks under its own, and once the probe
// answers, it leaves for that path within LeaseHotHold.
func TestLeaseLeavesAPathItsTrafficOverflowsForAnEjectedOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := time.Millisecond
		f := newHeldFixture(t)
		lease := f.p.Lease(iaDest)
		lastLoss := time.Now()
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
			&f.direct: ejectedAt(lastLoss),
		})
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("the first read leased %q, want the cheaper %q", got, f.viaMid.ID)
		}

		f.hold(true)
		time.Sleep(LeaseEvaluation)
		f.measure(map[*Candidate]bus.PathRecord{
			&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
			&f.direct: ejectedAt(lastLoss),
		})
		if got := leased(t, lease).ID; got != f.viaMid.ID {
			t.Fatalf("with the other path ejected the lease moved to %q", got)
		}
		var halfOpen bus.PathRequest
		for r := range f.p.Requests.Latest().All() {
			if r.ID == f.direct.ID {
				halfOpen = r
			}
		}
		if halfOpen.Role != bus.PathHalfOpen || !halfOpen.Due.Equal(lastLoss.Add(backoff(2))) {
			t.Fatalf("the ejected path's entry = %+v, want half-open at its backoff", halfOpen)
		}

		time.Sleep(time.Until(halfOpen.Due))
		left := false
		for range LeaseHotHold/LeaseEvaluation + 1 {
			f.measure(map[*Candidate]bus.PathRecord{
				&f.viaMid: heartbeats(time.Now(), ReadingSamples, 5*ms),
				&f.direct: heartbeats(time.Now(), ReadingSamples, 50*ms),
			})
			time.Sleep(LeaseEvaluation)
			if leased(t, lease).ID == f.direct.ID {
				left = true
				break
			}
		}
		if !left {
			t.Fatalf("the ejected path answered, but the lease stayed on the path its traffic overflows %v past its hold",
				LeaseHotHold)
		}
	})
}

// TestLeaseLetsItsEnumerationGo checks that a lease keeps its own candidate
// alone: over many candidates, a lease that evaluated holds less than a
// quarter of what the enumeration itself holds, read from the heap two
// collections leave.
func TestLeaseLetsItsEnumerationGo(t *testing.T) {
	f := newRankFixture(t, time.Minute)
	now := time.Now()
	var ups []*segment.PCB
	for i := range uint16(64) {
		ups = append(ups, signedLine(t, now,
			linkHop{ia: iaCore, eg: 100 + 2*i, latency: time.Duration(i+1) * time.Millisecond},
			linkHop{ia: iaLeaf, in: 101 + 2*i}))
	}
	p := f.provider(t, ups...)
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}

	base := heap()
	candidates, err := p.Enumerate(t.Context(), iaDest)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != len(ups) {
		t.Fatalf("%d candidates, want %d", len(candidates), len(ups))
	}
	enumeration := heap() - base
	runtime.KeepAlive(candidates)

	base = heap()
	lease := p.Lease(iaDest)
	leased(t, lease)
	kept := heap() - base
	runtime.KeepAlive(lease)
	if kept*4 >= enumeration {
		t.Errorf("an evaluated lease holds %d bytes, want less than a quarter of the enumeration's %d",
			kept, enumeration)
	}
}
