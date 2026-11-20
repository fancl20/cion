package testnetwork

import (
	"context"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/fancl20/cion/pkg/libs/loops"
	"github.com/fancl20/cion/pkg/libs/scion"
)

// Congestion names an elastic flow's congestion control.
type Congestion int

const (
	// Reno is TCP Reno's control: a window of datagrams in flight, up to the
	// receiver's, grown by one each acknowledgment in slow start and by one
	// each round trip after, halved once a round trip in which a loss is
	// detected, and shut to one when nothing is acknowledged for a timeout.
	Reno Congestion = iota
	// BBRv1 is BBR's first version: it paces at the highest delivery rate of
	// the last ten round trips, probing a quarter above it one round trip in
	// eight, and keeps within twice the path's bandwidth-delay product. It
	// reads loss only to find a policer: two intervals of at least four
	// round trips, each losing more than 50/256 of its datagrams at rates
	// within an eighth of each other, have it pace at their mean rate for 48
	// round trips. Its probe of the round trip's floor is left out.
	BBRv1
)

// The elastic flows' constants.
const (
	// elasticHeader is the bytes a datagram and its acknowledgment lead
	// with: the datagram's sequence and its send time, in nanoseconds of
	// the bubble's clock.
	elasticHeader = 16
	// elasticInitialWindow is the datagrams a flow may first have in flight,
	// and elasticMaxWindow the most it may ever have: the receiver's window,
	// 128 kB of 1000-byte datagrams, which bounds a flow on a path with no
	// line.
	elasticInitialWindow = 10
	elasticMaxWindow     = 128
	// elasticReorder is RACK's reordering window, a share of the least round
	// trip: a datagram in flight is lost once one sent more than the window
	// after it is acknowledged. The fabric delivers datagrams sent at one
	// instant in any order, so a count of the later datagrams acknowledged
	// would read that order as loss.
	elasticReorder = 1.0 / 4
	// elasticMinTimeout is the least a sender waits on an acknowledgment
	// before it takes every datagram in flight as lost.
	elasticMinTimeout = 200 * time.Millisecond
	// elasticGone is the most datagrams taken as lost a sender remembers,
	// so that one acknowledged late counts as acknowledged.
	elasticGone = 4096
)

// BBR's first version's constants.
const (
	// bbrHighGain is the startup's pacing and window gain, 2/ln 2.
	bbrHighGain = 2.885
	// bbrBandwidthRounds is how many round trips the bandwidth's maximum
	// reaches back; bbrFloorSpan how far the round trip's floor does.
	bbrBandwidthRounds = 10
	bbrFloorSpan       = 10 * time.Second
	// bbrFullGrowth and bbrFullRounds end the startup: three round trips
	// in which the bandwidth grew less than a quarter.
	bbrFullGrowth = 1.25
	bbrFullRounds = 3
	// bbrWindowGain is the window's gain once the startup is over, and
	// bbrMinWindow the fewest datagrams it allows in flight.
	bbrWindowGain = 2
	bbrMinWindow  = 4
	// bbrPolicerLoss, bbrPolicerRounds, bbrPolicerSpread, and
	// bbrPolicerHold find a policer: intervals of bbrPolicerRounds round
	// trips at least, losing more than bbrPolicerLoss of their datagrams,
	// two in a row at rates within bbrPolicerSpread of each other, after
	// which the flow paces at their mean for bbrPolicerHold round trips.
	bbrPolicerLoss   = 50.0 / 256
	bbrPolicerRounds = 4
	bbrPolicerSpread = 1.0 / 8
	bbrPolicerHold   = 48
)

// bbrCycle is the probing's pacing gains, one each floor round trip.
var bbrCycle = [...]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// ElasticFlow is a stream one node sends another as fast as its congestion
// control lets it, over the path the sender's lease holds: the receiver
// acknowledges every datagram it reads, back over the path it came by, and
// the sender keeps within its window and its pace. It counts what it sent,
// what was acknowledged, and what its control took as lost.
type ElasticFlow struct {
	stop func()

	// mtx guards the sender's state and the window being counted.
	mtx sync.Mutex
	s   *sender
	win ElasticWindow
	// begun is when the window being counted began.
	begun time.Time
	// wake signals the writer that the state changed.
	wake chan struct{}
}

// ElasticWindow is what an elastic flow did over a window: the datagrams it
// sent, those acknowledged, those its control took as lost, the bytes
// acknowledged, and how long the window ran.
type ElasticWindow struct {
	Sent, Acked, Lost int
	Bytes             uint64
	Span              time.Duration
}

// LossShare returns the share of the window's datagrams sent that were not
// acknowledged within it; zero for none sent.
func (w ElasticWindow) LossShare() float64 {
	if w.Sent == 0 {
		return 0
	}
	return max(0, 1-float64(w.Acked)/float64(w.Sent))
}

// Rate returns the bits a second the window's acknowledged bytes carried.
func (w ElasticWindow) Rate() float64 {
	if w.Span <= 0 {
		return 0
	}
	return float64(w.Bytes*8) / w.Span.Seconds()
}

// StartElasticFlow starts an elastic flow of datagrams of size bytes from one
// node to the port of another under the congestion control cc, until Stop
// or the test ends. The sender awaits its lease's first path, asking again
// each flowRetry, and reads the lease's path for each datagram.
func StartElasticFlow(t *testing.T, from, to *Node, port uint16, cc Congestion, size int) *ElasticFlow {
	t.Helper()
	if size < elasticHeader {
		t.Fatalf("an elastic flow of %d-byte datagrams", size)
	}
	recv, err := to.App().Conn(port)
	if err != nil {
		t.Fatalf("binding the elastic flow's receiver on %v port %d: %v", to.Host(), port, err)
	}
	send, err := from.App().Conn(0)
	if err != nil {
		_ = recv.Close()
		t.Fatalf("binding the elastic flow's sender on %v: %v", from.Host(), err)
	}
	fl := &ElasticFlow{s: newSender(cc, size, time.Now()), begun: time.Now(), wake: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { acknowledge(recv) })
	wg.Go(func() { fl.read(send) })
	wg.Go(func() {
		fl.write(ctx, send, from.App().Provider().Lease(to.App().IA()),
			&scion.Addr{IA: to.App().IA(), Addr: netip.AddrPortFrom(to.Host(), port)}, size)
	})
	fl.stop = sync.OnceFunc(func() {
		cancel()
		_ = recv.Close()
		_ = send.Close()
		wg.Wait()
	})
	t.Cleanup(fl.stop)
	return fl
}

// Stop ends the flow, returning once its sender and receiver have.
func (fl *ElasticFlow) Stop() { fl.stop() }

// Window returns what the flow did since the window before, or since it
// started, and starts the next.
func (fl *ElasticFlow) Window() ElasticWindow {
	fl.mtx.Lock()
	defer fl.mtx.Unlock()
	now := time.Now()
	w := fl.win
	w.Span = now.Sub(fl.begun)
	fl.win, fl.begun = ElasticWindow{}, now
	return w
}

// acknowledge answers every datagram the conn reads with its header, back
// over the path it came by, until the conn closes.
func acknowledge(c *scion.Conn) {
	buf := make([]byte, 64*1024)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < elasticHeader {
			continue
		}
		_, _ = c.WriteTo(buf[:elasticHeader], from)
	}
}

// read hands the sender every acknowledgment the conn reads, until it
// closes.
func (fl *ElasticFlow) read(c *scion.Conn) {
	buf := make([]byte, 64*1024)
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < elasticHeader {
			continue
		}
		seq := binary.BigEndian.Uint64(buf)
		fl.mtx.Lock()
		if size, ok := fl.s.ack(seq, time.Now()); ok {
			fl.win.Acked++
			fl.win.Bytes += uint64(size)
		}
		fl.win.Lost += fl.s.takeLost()
		fl.mtx.Unlock()
		select {
		case fl.wake <- struct{}{}:
		default:
		}
	}
}

// write sends a datagram whenever the sender allows one, over the lease's
// path, until ctx ends; it checks the sender's timeout while it waits.
func (fl *ElasticFlow) write(ctx context.Context, c *scion.Conn, lease *scion.Lease, peer *scion.Addr, size int) {
	for {
		if _, err := lease.Await(ctx); err == nil {
			break
		}
		if !loops.Sleep(ctx, flowRetry) {
			return
		}
	}
	buf := make([]byte, size)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		now := time.Now()
		fl.mtx.Lock()
		fl.s.expire(now)
		fl.win.Lost += fl.s.takeLost()
		wait, ok := fl.s.allows(now)
		var seq uint64
		if ok {
			seq = fl.s.sent(now)
			fl.win.Sent++
		}
		fl.mtx.Unlock()
		if ok {
			if leased, err := lease.Path(); err == nil {
				binary.BigEndian.PutUint64(buf, seq)
				binary.BigEndian.PutUint64(buf[8:], uint64(now.UnixNano()))
				to := *peer
				to.Path = leased.Path
				_, _ = c.WriteTo(buf, &to)
			}
			continue
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-fl.wake:
		case <-timer.C:
		}
	}
}

// inFlight is a datagram in flight: when it was sent, and the deliveries
// counted, the time of the latest, and the first send time of the flight
// they belong to, as it was sent.
type inFlight struct {
	sent        time.Time
	delivered   int
	deliveredAt time.Time
	firstSent   time.Time
}

// sender is an elastic flow's sending state: its datagrams in flight, its
// round trips, and its congestion control's own. The caller holds the
// flow's lock.
type sender struct {
	cc   Congestion
	size int

	next     uint64
	inflight map[uint64]inFlight
	// gone holds the datagrams taken as lost, whose late acknowledgment
	// still counts as one, if at most elasticGone of them.
	gone map[uint64]bool
	// ackedSent is the latest send time of a datagram acknowledged; lost
	// counts the datagrams taken as lost not yet reported.
	ackedSent time.Time
	lost      int
	// delivered counts the datagrams acknowledged, deliveredAt is when the
	// latest was, and firstSent the send time of the latest one's flight.
	delivered   int
	deliveredAt time.Time
	firstSent   time.Time
	// srtt is the smoothed round trip; floor the least round trip within
	// bbrFloorSpan, taken at floorAt; lastAck when the latest
	// acknowledgment arrived.
	srtt    time.Duration
	floor   time.Duration
	floorAt time.Time
	lastAck time.Time
	// rounds counts the round trips, each ending as a datagram sent after
	// the one before ended is acknowledged: one sent once roundEnd
	// deliveries were counted.
	rounds   int
	roundEnd int

	// Reno's window and threshold, and the start of its recovery: losses of
	// datagrams sent before it count as one.
	window, threshold float64
	recovery          time.Time

	// BBR's first version.
	bbr bbrState
}

// bbrState is BBR's first version's state.
type bbrState struct {
	// samples holds each round's highest delivery rate, in bits a second,
	// for the last bbrBandwidthRounds rounds.
	samples map[int]float64
	// startup and drain report the phase; full counts the round trips the
	// bandwidth has not grown a quarter, against fullBase.
	startup, drain bool
	full           int
	fullBase       float64
	fullRound      int
	// phase indexes bbrCycle, entered at phaseAt.
	phase   int
	phaseAt time.Time
	// nextSend is when the pace allows the next datagram.
	nextSend time.Time
	// The policer's search: the interval sampling since intervalAt, from
	// intervalRound, with the deliveries and losses counted at its start;
	// the last lossy interval's rate, zero for none; and the rate it paces
	// at from policedRound, zero while none.
	sampling                           bool
	intervalAt                         time.Time
	intervalRound                      int
	intervalDelivered, intervalLost    int
	lossyRate, policedRate             float64
	policedRound, totalLost, lastRound int
}

// newSender returns a sender that has sent nothing at now.
func newSender(cc Congestion, size int, now time.Time) *sender {
	return &sender{
		cc: cc, size: size, inflight: make(map[uint64]inFlight), gone: make(map[uint64]bool),
		deliveredAt: now, firstSent: now, window: elasticInitialWindow, threshold: math.Inf(1),
		bbr: bbrState{samples: make(map[int]float64), startup: true},
	}
}

// allows reports whether the control lets a datagram go at now, or else how
// long until it might.
func (s *sender) allows(now time.Time) (time.Duration, bool) {
	timeout := s.timeout()
	if len(s.inflight) >= s.windowDatagrams() {
		return timeout, false
	}
	if s.cc == BBRv1 && now.Before(s.bbr.nextSend) {
		return min(timeout, s.bbr.nextSend.Sub(now)), false
	}
	return 0, true
}

// timeout returns how long the sender waits on an acknowledgment before it
// takes its datagrams in flight as lost.
func (s *sender) timeout() time.Duration {
	return max(elasticMinTimeout, 2*s.srtt)
}

// sent records the next datagram sent at now and returns its sequence.
func (s *sender) sent(now time.Time) uint64 {
	seq := s.next
	s.next++
	if len(s.inflight) == 0 {
		s.firstSent, s.deliveredAt = now, now
	}
	s.inflight[seq] = inFlight{sent: now, delivered: s.delivered, deliveredAt: s.deliveredAt, firstSent: s.firstSent}
	if s.cc == BBRv1 {
		start := s.bbr.nextSend
		if start.Before(now) {
			start = now
		}
		s.bbr.nextSend = start.Add(time.Duration(float64(s.size*8) / s.paceRate() * float64(time.Second)))
	}
	return seq
}

// ack takes the acknowledgment of the datagram seq at now, reporting its
// size where it was in flight or taken as lost; one taken as lost restarts
// the timeout and moves nothing else, and one already acknowledged moves
// nothing.
func (s *sender) ack(seq uint64, now time.Time) (int, bool) {
	p, ok := s.inflight[seq]
	if !ok {
		if !s.gone[seq] {
			return 0, false
		}
		delete(s.gone, seq)
		s.lastAck = now
		return s.size, true
	}
	delete(s.inflight, seq)
	s.lastAck = now
	if p.sent.After(s.ackedSent) {
		s.ackedSent = p.sent
	}
	rtt := now.Sub(p.sent)
	if s.srtt == 0 {
		s.srtt = rtt
	} else {
		s.srtt = (7*s.srtt + rtt) / 8
	}
	if s.floor == 0 || rtt <= s.floor || now.Sub(s.floorAt) > bbrFloorSpan {
		s.floor, s.floorAt = rtt, now
	}
	s.delivered++
	s.deliveredAt, s.firstSent = now, p.sent
	if p.delivered >= s.roundEnd {
		s.rounds++
		s.roundEnd = s.delivered
	}
	switch s.cc {
	case Reno:
		if s.window < s.threshold {
			s.window++
		} else {
			s.window += 1 / s.window
		}
		s.window = min(s.window, elasticMaxWindow)
	case BBRv1:
		s.bbrAck(p, now)
	}
	s.detectLoss(now)
	return s.size, true
}

// detectLoss takes as lost every datagram in flight sent more than
// elasticReorder of the least round trip before the latest-sent datagram
// acknowledged.
func (s *sender) detectLoss(now time.Time) {
	window := time.Duration(elasticReorder * float64(s.floor))
	for seq, p := range s.inflight {
		if p.sent.Add(window).Before(s.ackedSent) {
			s.loseOne(seq, p, now)
		}
	}
}

// expire takes every datagram in flight as lost once the timeout has passed
// since both the oldest of them was sent and the latest acknowledgment
// arrived. Reno then shuts its window to one.
func (s *sender) expire(now time.Time) {
	if len(s.inflight) == 0 {
		return
	}
	var since time.Time
	for _, p := range s.inflight {
		if since.IsZero() || p.sent.Before(since) {
			since = p.sent
		}
	}
	if s.lastAck.After(since) {
		since = s.lastAck
	}
	if now.Sub(since) < s.timeout() {
		return
	}
	window := s.window
	for seq, p := range s.inflight {
		s.loseOne(seq, p, now)
	}
	if s.cc == Reno {
		s.threshold = max(2, window/2)
		s.window, s.recovery = 1, now
	}
}

// loseOne takes the datagram seq as lost at now.
func (s *sender) loseOne(seq uint64, p inFlight, now time.Time) {
	delete(s.inflight, seq)
	if len(s.gone) >= elasticGone {
		clear(s.gone)
	}
	s.gone[seq] = true
	s.lost++
	switch s.cc {
	case Reno:
		if p.sent.After(s.recovery) {
			s.threshold = max(2, s.window/2)
			s.window, s.recovery = s.threshold, now
		}
	case BBRv1:
		s.bbr.totalLost++
		if !s.bbr.sampling {
			s.bbr.sampling = true
			s.bbr.intervalAt, s.bbr.intervalRound = now, s.rounds
			s.bbr.intervalDelivered, s.bbr.intervalLost = s.delivered, s.bbr.totalLost-1
		}
	}
}

// takeLost returns the datagrams taken as lost since it last did.
func (s *sender) takeLost() int {
	n := s.lost
	s.lost = 0
	return n
}

// windowDatagrams returns how many datagrams the control allows in flight,
// within the receiver's window.
func (s *sender) windowDatagrams() int {
	if s.cc == Reno {
		return max(1, int(s.window))
	}
	bdp := s.bandwidth() * s.floor.Seconds() / float64(s.size*8)
	if bdp == 0 {
		return elasticInitialWindow
	}
	gain := float64(bbrWindowGain)
	if s.bbr.startup {
		gain = bbrHighGain
	}
	return min(elasticMaxWindow, max(bbrMinWindow, int(gain*bdp)))
}

// bandwidth returns BBR's bandwidth: the highest delivery rate of the last
// bbrBandwidthRounds rounds, in bits a second.
func (s *sender) bandwidth() float64 {
	var bw float64
	for _, r := range s.bbr.samples {
		bw = max(bw, r)
	}
	return bw
}

// paceRate returns the rate BBR paces at, in bits a second: the policer's
// while one stands, else the bandwidth at the phase's gain; before any
// sample, the initial window over a millisecond at the startup's gain.
func (s *sender) paceRate() float64 {
	if s.bbr.policedRate > 0 {
		return s.bbr.policedRate
	}
	bw := s.bandwidth()
	if bw == 0 {
		return bbrHighGain * float64(elasticInitialWindow*s.size*8) / time.Millisecond.Seconds()
	}
	switch {
	case s.bbr.startup:
		return bbrHighGain * bw
	case s.bbr.drain:
		return bw / bbrHighGain
	default:
		return bbrCycle[s.bbr.phase] * bw
	}
}

// bbrAck moves BBR's state on the acknowledgment of a datagram p at now.
func (s *sender) bbrAck(p inFlight, now time.Time) {
	b := &s.bbr
	elapsed := max(now.Sub(p.deliveredAt), p.sent.Sub(p.firstSent))
	if elapsed > 0 {
		rate := float64((s.delivered-p.delivered)*s.size*8) / elapsed.Seconds()
		b.samples[s.rounds] = max(b.samples[s.rounds], rate)
		for r := range b.samples {
			if r <= s.rounds-bbrBandwidthRounds {
				delete(b.samples, r)
			}
		}
	}
	bw := s.bandwidth()
	if b.startup && s.rounds > b.fullRound {
		b.fullRound = s.rounds
		if bw >= b.fullBase*bbrFullGrowth {
			b.fullBase, b.full = bw, 0
		} else if b.full++; b.full >= bbrFullRounds {
			b.startup, b.drain = false, true
		}
	}
	bdp := bw * s.floor.Seconds() / float64(s.size*8)
	if b.drain && float64(len(s.inflight)) <= bdp {
		b.drain = false
		// The probing starts in a phase of gain one, drawn at random, so
		// that flows do not probe in step.
		b.phase, b.phaseAt = 2+rand.IntN(len(bbrCycle)-2), now
	}
	if !b.startup && !b.drain && now.Sub(b.phaseAt) > s.floor {
		b.phase, b.phaseAt = (b.phase+1)%len(bbrCycle), now
	}
	s.bbrPolicer(now)
}

// bbrPolicer moves the policer's search once a round trip: an interval of
// bbrPolicerRounds round trips that lost more than bbrPolicerLoss of its
// datagrams is lossy, and a second lossy one in a row at a rate within
// bbrPolicerSpread of the first sets the policed rate to their mean, which
// stands for bbrPolicerHold round trips.
func (s *sender) bbrPolicer(now time.Time) {
	b := &s.bbr
	if s.rounds == b.lastRound {
		return
	}
	b.lastRound = s.rounds
	if b.policedRate > 0 {
		if s.rounds-b.policedRound >= bbrPolicerHold {
			b.policedRate, b.lossyRate, b.sampling = 0, 0, false
		}
		return
	}
	if !b.sampling || s.rounds-b.intervalRound < bbrPolicerRounds {
		return
	}
	delivered := s.delivered - b.intervalDelivered
	lost := b.totalLost - b.intervalLost
	span := now.Sub(b.intervalAt)
	if delivered+lost == 0 || span <= 0 {
		b.sampling = false
		return
	}
	rate := float64(delivered*s.size*8) / span.Seconds()
	if float64(lost)/float64(delivered+lost) < bbrPolicerLoss {
		b.lossyRate, b.sampling = 0, false
		return
	}
	if b.lossyRate > 0 && math.Abs(rate-b.lossyRate) <= b.lossyRate*bbrPolicerSpread {
		b.policedRate, b.policedRound = (rate+b.lossyRate)/2, s.rounds
		return
	}
	b.lossyRate = rate
	b.intervalAt, b.intervalRound = now, s.rounds
	b.intervalDelivered, b.intervalLost = s.delivered, b.totalLost
}
