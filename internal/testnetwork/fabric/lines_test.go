package fabric

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/fancl20/cion/pkg/libs/underlay"
)

// siteAddr is a host the uplink proofs draw beside the two plain ones.
var siteAddr = netip.MustParseAddr("127.0.1.18")

// The uplink proofs' line: a packet of wireSize bytes holds a line of
// proofRate for exactly a tenth of a second.
const (
	proofRate = 80_000
	wireSize  = 1000
	slot      = 100 * time.Millisecond
)

// payloadOf returns a payload that makes a UDP datagram of wireSize bytes on
// the wire, its IPv4 and UDP headers beside it, led by the label.
func payloadOf(label string) string {
	return payloadSized(label, wireSize)
}

// payloadSized returns a payload that makes a UDP datagram of size bytes on
// the wire, its IPv4 and UDP headers beside it, led by the label.
func payloadSized(label string, size int) string {
	return label + strings.Repeat(".", size-20-8-len(label))
}

// arrivals reads count datagrams within the wait and returns, by label, how
// long after start each arrived.
func arrivals(t *testing.T, c underlay.UDPConn, count int, start time.Time, wait time.Duration) map[string]time.Duration {
	t.Helper()
	out := make(map[string]time.Duration, count)
	for range count {
		got, _ := recv(t, c, wait)
		if got == "" {
			break
		}
		out[strings.TrimRight(got, ".")] = time.Since(start)
	}
	return out
}

// TestUplinkPacesAtItsRate checks the line: a burst leaves the uplink one
// packet after another, each holding the line for its size at the rate, in
// the order sent, and the window counts what it sent and how long each
// waited.
func TestUplinkPacesAtItsRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		u := f.Uplink(proofRate, time.Second, insideAddr)

		start := time.Now()
		for k := range 5 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		for k := range 5 {
			got, _ := recv(t, cb, time.Second)
			if label := strings.TrimRight(got, "."); label != strconv.Itoa(k) {
				t.Fatalf("datagram %d arrived as %q", k, label)
			}
			if held, want := time.Since(start), time.Duration(k+1)*slot; held != want {
				t.Errorf("datagram %d arrived after %v, want exactly %v", k, held, want)
			}
		}
		want := LineWindow{Sent: 5, Bytes: 5 * wireSize, Waited: 10 * slot, MaxWait: 4 * slot,
			MaxHeld: slot}
		if got := u.Window(); got != want {
			t.Errorf("the window counted %+v, want %+v", got, want)
		}
		if got := u.Window(); got != (LineWindow{}) {
			t.Errorf("the next window counted %+v before any packet", got)
		}
	})
}

// TestUplinkDropsWhatDoesNotFit checks the queue's bound: a packet that would
// leave the line past it is dropped and counted, a smaller packet after it
// still takes the room left, and the line falls free for the packets after
// them once its queue drains.
func TestUplinkDropsWhatDoesNotFit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		u := f.Uplink(proofRate, 5*slot/2, insideAddr)

		// Two full-size packets take two of the bound's two and a half
		// slots, and the two after them would leave past it. A half-size
		// packet takes the half slot left, leaving the line at the bound.
		start := time.Now()
		for k := range 4 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		send(t, ca, ab, payloadSized("half", wireSize/2))
		got := arrivals(t, cb, 5, start, time.Second)
		want := map[string]time.Duration{"0": slot, "1": 2 * slot, "half": 5 * slot / 2}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the burst's arrivals (-want +got):\n%s", diff)
		}
		if w := u.Window(); w.Sent != 3 || w.Dropped != 2 {
			t.Errorf("the window counted %+v, want 3 sent and 2 dropped", w)
		}

		// The line fell free once the queue drained: a packet sent then
		// holds it for its own size alone.
		time.Sleep(time.Second)
		start = time.Now()
		send(t, ca, ab, payloadOf("after"))
		if got := arrivals(t, cb, 1, start, time.Second); got["after"] != slot {
			t.Errorf("a datagram on the free line arrived as %v, want after exactly %v", got, slot)
		}
	})
}

// TestUplinkCarriesOnlyLeavingPackets checks what crosses an uplink: a
// node's packets to its own host and those between the hosts of one uplink
// pass at once, and those to any other host leave through the line.
func TestUplinkCarriesOnlyLeavingPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, site, b := f.Node(insideAddr), f.Node(siteAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		ownConn, own := listen(t, a)
		siteConn, sa := listen(t, site)
		cb, ab := listen(t, b)
		u := f.Uplink(proofRate, time.Second, insideAddr, siteAddr)

		for _, c := range []struct {
			name string
			conn underlay.UDPConn
			to   netip.AddrPort
			want time.Duration
		}{
			{"to its own host", ownConn, own, 0},
			{"to the site's other host", siteConn, sa, 0},
			{"to a host past the uplink", cb, ab, slot},
		} {
			start := time.Now()
			send(t, ca, c.to, payloadOf("x"))
			if got := arrivals(t, c.conn, 1, start, time.Second); len(got) != 1 || got["x"] != c.want {
				t.Errorf("a datagram %s arrived as %v, want after exactly %v", c.name, got, c.want)
			}
		}
		if w := u.Window(); w.Sent != 1 {
			t.Errorf("the uplink sent %d packets, want the one to the host past it", w.Sent)
		}
	})
}

// TestUplinkRateChangesFromTheNextPacket checks a rate change: the packets
// queued keep their departures, and the next packet holds the line for its
// size at the new rate. A packet takes its departure when the forwarder
// carries it, so the change waits for the bubble to park.
func TestUplinkRateChangesFromTheNextPacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		u := f.Uplink(proofRate, time.Second, insideAddr)

		start := time.Now()
		send(t, ca, ab, payloadOf("before"))
		synctest.Wait()
		u.SetRate(2 * proofRate)
		send(t, ca, ab, payloadOf("after"))
		got := arrivals(t, cb, 2, start, time.Second)
		if got["before"] != slot || got["after"] != slot+slot/2 {
			t.Errorf("the datagrams arrived as %v, want before after %v and after after %v",
				got, slot, slot+slot/2)
		}
	})
}

// TestUplinkHoldsTheTapsFromTheDeparture checks the taps behind an uplink:
// a packet's delay starts at its departure, and a jittered direction's burst
// arrives in the order sent.
func TestUplinkHoldsTheTapsFromTheDeparture(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		const oneWay = 30 * time.Millisecond
		f.Delay(insideAddr, upstreamAddr, oneWay)
		f.Uplink(proofRate, 10*time.Second, insideAddr)

		start := time.Now()
		send(t, ca, ab, payloadOf("delayed"))
		if got := arrivals(t, cb, 1, start, time.Second); got["delayed"] != slot+oneWay {
			t.Fatalf("the datagram arrived as %v, want after exactly %v", got, slot+oneWay)
		}

		f.Jitter(insideAddr, upstreamAddr, 20*time.Millisecond)
		start = time.Now()
		for k := range 50 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		for k := range 50 {
			got, _ := recv(t, cb, 10*time.Second)
			if label := strings.TrimRight(got, "."); label != strconv.Itoa(k) {
				t.Fatalf("datagram %d of the burst arrived as %q", k, label)
			}
			if held, least := time.Since(start), time.Duration(k+1)*slot+oneWay; held < least {
				t.Errorf("datagram %d arrived after %v, before its departure and delay at %v", k, held, least)
			}
		}
	})
}

// TestDownlinkPacesAtItsRate checks the downlink's line: a burst arrives at
// a host behind it one packet after another, each holding the line for its
// size at the rate, in the order sent, and the window counts what it carried
// and how long each waited.
func TestDownlinkPacesAtItsRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		d := f.Downlink(proofRate, time.Second, upstreamAddr)

		start := time.Now()
		for k := range 5 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		for k := range 5 {
			got, _ := recv(t, cb, time.Second)
			if label := strings.TrimRight(got, "."); label != strconv.Itoa(k) {
				t.Fatalf("datagram %d arrived as %q", k, label)
			}
			if held, want := time.Since(start), time.Duration(k+1)*slot; held != want {
				t.Errorf("datagram %d arrived after %v, want exactly %v", k, held, want)
			}
		}
		want := LineWindow{Sent: 5, Bytes: 5 * wireSize, Waited: 10 * slot, MaxWait: 4 * slot,
			MaxHeld: slot}
		if got := d.Window(); got != want {
			t.Errorf("the window counted %+v, want %+v", got, want)
		}
	})
}

// TestDownlinkDropsWhatDoesNotFit checks the downlink queue's bound: a
// packet that would leave the line past it is dropped and counted.
func TestDownlinkDropsWhatDoesNotFit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		d := f.Downlink(proofRate, 5*slot/2, upstreamAddr)

		start := time.Now()
		for k := range 6 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		got := arrivals(t, cb, 6, start, time.Second)
		want := map[string]time.Duration{"0": slot, "1": 2 * slot}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the burst's arrivals (-want +got):\n%s", diff)
		}
		if w := d.Window(); w.Sent != 2 || w.Dropped != 4 {
			t.Errorf("the window counted %+v, want 2 sent and 4 dropped", w)
		}
	})
}

// TestDownlinkCarriesOnlyArrivingPackets checks what crosses a downlink: the
// packets between the hosts of one downlink pass at once, and those from any
// other host arrive through the line.
func TestDownlinkCarriesOnlyArrivingPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, site, b := f.Node(insideAddr), f.Node(siteAddr), f.Node(upstreamAddr)
		ca, aa := listen(t, a)
		siteConn, _ := listen(t, site)
		cb, _ := listen(t, b)
		d := f.Downlink(proofRate, time.Second, insideAddr, siteAddr)

		for _, c := range []struct {
			name string
			from underlay.UDPConn
			want time.Duration
		}{
			{"from the site's other host", siteConn, 0},
			{"from a host past the downlink", cb, slot},
		} {
			start := time.Now()
			send(t, c.from, aa, payloadOf("x"))
			if got := arrivals(t, ca, 1, start, time.Second); len(got) != 1 || got["x"] != c.want {
				t.Errorf("a datagram %s arrived as %v, want after exactly %v", c.name, got, c.want)
			}
		}
		if w := d.Window(); w.Sent != 1 {
			t.Errorf("the downlink carried %d packets, want the one from the host past it", w.Sent)
		}
	})
}

// TestDownlinkTakesPacketsAfterTheUplinkAndTaps checks a path through both
// lines: a packet reaches the downlink after the sender's uplink and the
// pair's delay, and a burst the uplink spaced crosses a downlink of the same
// rate without waiting.
func TestDownlinkTakesPacketsAfterTheUplinkAndTaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		const oneWay = 30 * time.Millisecond
		f.Delay(insideAddr, upstreamAddr, oneWay)
		f.Uplink(proofRate, time.Second, insideAddr)
		d := f.Downlink(proofRate, time.Second, upstreamAddr)

		start := time.Now()
		for k := range 3 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		got := arrivals(t, cb, 3, start, time.Second)
		want := map[string]time.Duration{
			"0": slot + oneWay + slot, "1": 2*slot + oneWay + slot, "2": 3*slot + oneWay + slot,
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the burst's arrivals (-want +got):\n%s", diff)
		}
		if w := d.Window(); w.Waited != 0 {
			t.Errorf("the downlink held the spaced burst %v, want no wait", w.Waited)
		}
	})
}

// TestPathLinePacesOnlyItsDirection checks a path line: a burst from its
// source to its destination leaves it one packet after another at its rate,
// while a packet back to the source, and one to another host, pass at once,
// and the window counts the burst alone.
func TestPathLinePacesOnlyItsDirection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, site, b := f.Node(insideAddr), f.Node(siteAddr), f.Node(upstreamAddr)
		ca, aa := listen(t, a)
		siteConn, sa := listen(t, site)
		cb, ab := listen(t, b)
		p := f.PathLine(proofRate, time.Second, insideAddr, upstreamAddr)

		start := time.Now()
		for k := range 3 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		got := arrivals(t, cb, 3, start, time.Second)
		want := map[string]time.Duration{"0": slot, "1": 2 * slot, "2": 3 * slot}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the burst's arrivals (-want +got):\n%s", diff)
		}
		for _, c := range []struct {
			name     string
			from, at underlay.UDPConn
			to       netip.AddrPort
		}{
			{"back to the source", cb, ca, aa},
			{"to another host", ca, siteConn, sa},
		} {
			start := time.Now()
			send(t, c.from, c.to, payloadOf("x"))
			if got := arrivals(t, c.at, 1, start, time.Second); len(got) != 1 || got["x"] != 0 {
				t.Errorf("a datagram %s arrived as %v, want at once", c.name, got)
			}
		}
		if w := p.Window(); w.Sent != 3 || w.Waited != 3*slot {
			t.Errorf("the path line counted %+v, want the burst's 3 sent, waiting %v in all", w, 3*slot)
		}
	})
}

// TestPathLineTakesPacketsAfterTheUplink checks a path line behind its
// source's uplink, slower than it: a packet reaches the path line as it
// leaves the uplink, waits there for the one before it, and takes the pair's
// delay from its departure from both.
func TestPathLineTakesPacketsAfterTheUplink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		const oneWay = 30 * time.Millisecond
		f.Delay(insideAddr, upstreamAddr, oneWay)
		f.Uplink(proofRate, time.Second, insideAddr)
		p := f.PathLine(proofRate/2, time.Second, insideAddr, upstreamAddr)

		// The uplink lets the packets go a slot apart, from the first slot,
		// and the path line holds each for two: the first leaves it at the
		// third slot, and each after it two slots later.
		start := time.Now()
		for k := range 3 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		got := arrivals(t, cb, 3, start, time.Second)
		want := map[string]time.Duration{"0": 3*slot + oneWay, "1": 5*slot + oneWay, "2": 7*slot + oneWay}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the burst's arrivals (-want +got):\n%s", diff)
		}
		if w := p.Window(); w.Sent != 3 || w.Waited != 3*slot {
			t.Errorf("the path line counted %+v, want 3 sent, waiting %v in all", w, 3*slot)
		}
	})
}

// TestPathLineDropsWhatDoesNotFit checks a path line's queue bound: of a
// burst, the packets that would leave the line past it are dropped and
// counted.
func TestPathLineDropsWhatDoesNotFit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(t, UDPOnly())
		a, b := f.Node(insideAddr), f.Node(upstreamAddr)
		ca, _ := listen(t, a)
		cb, ab := listen(t, b)
		p := f.PathLine(proofRate, 5*slot/2, insideAddr, upstreamAddr)

		start := time.Now()
		for k := range 4 {
			send(t, ca, ab, payloadOf(strconv.Itoa(k)))
		}
		got := arrivals(t, cb, 4, start, time.Second)
		want := map[string]time.Duration{"0": slot, "1": 2 * slot}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the burst's arrivals (-want +got):\n%s", diff)
		}
		if w := p.Window(); w.Sent != 2 || w.Dropped != 2 {
			t.Errorf("the path line counted %+v, want 2 sent and 2 dropped", w)
		}
	})
}
