package dataplane

import (
	"bytes"
	"log/slog"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/util"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/onehop"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
)

// corpusPath is the benchmark transit shape with a varied info field: the
// SegID and timestamp move inside what the fast path accepts, while the
// current hop stays on the benchmark node's interfaces. The SegID is the
// free dimension — the MAC input's remaining bytes are fixed by the shape.
func corpusPath(tb testing.TB, key []byte, ts uint32, segID uint16) *scion.Decoded {
	tb.Helper()
	info := path.InfoField{SegID: segID, ConsDir: true, Timestamp: ts}
	ours := path.HopField{ConsIngress: 1, ConsEgress: 2, ExpTime: benchHopExpTime}
	ours.Mac = benchMAC(tb, key, info, ours)
	arrived := info
	arrived.UpdateSegID(ours.Mac)
	theirs := path.HopField{ConsIngress: 21, ConsEgress: 0, ExpTime: benchHopExpTime}
	theirs.Mac = benchMAC(tb, key, arrived, theirs)
	return &scion.Decoded{
		InfoFields: []path.InfoField{info},
		HopFields:  []path.HopField{ours, theirs},
		NumINF:     1,
		NumHops:    2,
		PathMeta:   scion.MetaHdr{SegLen: [3]uint8{2, 0, 0}},
	}
}

// corpusKey returns the MAC input the cache is keyed on for one corpus
// path — the same block verifyCurrentMAC stages.
func corpusKey(segID uint16, ts uint32) [path.MACBufferSize]byte {
	var key [path.MACBufferSize]byte
	path.MACInput(segID, ts, benchHopExpTime, 1, 2, key[:])
	return key
}

// corpusSlot is the cache slot one corpus path's MAC input maps to.
func corpusSlot(segID uint16, ts uint32) int {
	key := corpusKey(segID, ts)
	return macCacheSlot(&key)
}

// driveMACPacket pushes one filled template through the processor and
// returns the verdict, the slow-path request it raised (if any), and the
// full MAC the verification compared the packet's tag against (on
// pForward).
func driveMACPacket(
	proc *scionPacketProcessor, pool PacketPool, tmpl []byte, ingress Link,
) (disposition, slowPathRequest, []byte) {
	p := fillBenchPacket(pool.Get(), tmpl, ingress)
	disp := proc.processPkt(p)
	req := p.slowPathRequest
	var mac []byte
	if disp == pForward {
		mac = append([]byte(nil), proc.cachedMac...)
	}
	pool.Put(p)
	return disp, req, mac
}

// TestMACCacheVerdictEquivalence drives a randomized corpus of paths —
// valid and invalid tags — through a cold processor and a warm one: the
// cached verdict, and the full MAC its tag was compared against, equal the
// uncached computation. The warm processor's second pass over each packet
// reads the slot the first filled.
func TestMACCacheVerdictEquivalence(t *testing.T) {
	n := newBenchNode(t, benchRunConfig)
	pool := newTestPool(64, minHeadroom)
	warm := newPacketProcessor(n.d)

	rng := rand.New(rand.NewSource(1))
	now := util.TimeToSecs(time.Now())
	for i := range 128 {
		ts := now - uint32(rng.Intn(3600))
		segID := uint16(rng.Intn(1 << 16))
		p := corpusPath(t, n.key, ts, segID)
		badTag := i%4 == 0
		if badTag {
			p.HopFields[0].Mac[0] ^= 0xff
		}
		tmpl := serializeUDP(t, benchSrcAS, benchDstAS, p, benchFlow, benchPad)

		fresh := newPacketProcessor(n.d)
		dispCold, reqCold, macCold := driveMACPacket(fresh, pool, tmpl, n.if1)
		dispFill, reqFill, macFill := driveMACPacket(warm, pool, tmpl, n.if1)
		dispHit, reqHit, macHit := driveMACPacket(warm, pool, tmpl, n.if1)

		if dispFill != dispCold || dispHit != dispCold {
			t.Fatalf("corpus %d (segID %#x, ts %d, badTag %v): cached verdicts %v/%v, want the uncached %v",
				i, segID, ts, badTag, dispFill, dispHit, dispCold)
		}
		if reqFill != reqCold || reqHit != reqCold {
			t.Fatalf("corpus %d: cached slow-path request drifted from the uncached one", i)
		}
		if dispCold == pForward {
			if !bytes.Equal(macFill, macCold) || !bytes.Equal(macHit, macCold) {
				t.Fatalf("corpus %d: the MAC the tag was compared against drifted", i)
			}
		}

		key := corpusKey(segID, ts)
		entry := &warm.macCache.entries[macCacheSlot(&key)]
		if badTag {
			// A failed verification fills nothing, so an attacker who
			// cannot present valid tags cannot evict entries either.
			if entry.input == key {
				t.Fatalf("corpus %d: a failed verification filled the slot", i)
			}
		} else if entry.input != key || !bytes.Equal(entry.fullMac[:], macCold) {
			t.Fatalf("corpus %d: the slot does not hold this input's computed MAC", i)
		}
	}
}

// TestMACCacheCollision finds two MAC inputs that hash to one slot and
// checks that the full key disambiguates: neither borrows the other's MAC,
// and the slot ends up answering for whichever input filled it last.
func TestMACCacheCollision(t *testing.T) {
	n := newBenchNode(t, benchRunConfig)
	pool := newTestPool(64, minHeadroom)
	proc := newPacketProcessor(n.d)

	ts := util.TimeToSecs(time.Now())
	const a = uint16(1)
	b := a
	for {
		b++
		if corpusSlot(b, ts) == corpusSlot(a, ts) {
			break
		}
		if b == a {
			t.Fatal("no SegID shares SegID 1's cache slot")
		}
	}

	pkt := func(segID uint16) []byte {
		return serializeUDP(t, benchSrcAS, benchDstAS,
			corpusPath(t, n.key, ts, segID), benchFlow, benchPad)
	}

	// A fills the shared slot and verifies from it a second time.
	if disp, _, _ := driveMACPacket(proc, pool, pkt(a), n.if1); disp != pForward {
		t.Fatalf("first pass over A: disposition %v, want %v", disp, pForward)
	}
	if disp, _, _ := driveMACPacket(proc, pool, pkt(a), n.if1); disp != pForward {
		t.Fatalf("cached pass over A: disposition %v, want %v", disp, pForward)
	}
	// B hashes to the same slot. Borrowing A's MAC would fail B's valid
	// tag; the full key forces the recomputation.
	if disp, _, _ := driveMACPacket(proc, pool, pkt(b), n.if1); disp != pForward {
		t.Fatalf("B after A in one slot: disposition %v, want %v", disp, pForward)
	}
	keyA, keyB := corpusKey(a, ts), corpusKey(b, ts)
	entry := &proc.macCache.entries[macCacheSlot(&keyB)]
	if entry.input != keyB {
		t.Fatal("the shared slot does not hold B's input")
	}
	// A still verifies, by recomputation, and takes the slot back.
	if disp, _, _ := driveMACPacket(proc, pool, pkt(a), n.if1); disp != pForward {
		t.Fatalf("A after eviction: disposition %v, want %v", disp, pForward)
	}
	if entry.input != keyA {
		t.Fatal("the shared slot does not hold A's input after A refilled it")
	}
}

// TestMACCacheInvalidTagOnHit checks the hit path's failure branch: a
// packet presenting a remembered input with an invalid tag routes to the
// slow path with the invalid-hop-field-MAC code, and the failed
// verification leaves the slot as it found it.
func TestMACCacheInvalidTagOnHit(t *testing.T) {
	n := newBenchNode(t, benchRunConfig)
	pool := newTestPool(64, minHeadroom)
	proc := newPacketProcessor(n.d)

	ts := util.TimeToSecs(time.Now())
	valid := serializeUDP(t, benchSrcAS, benchDstAS,
		corpusPath(t, n.key, ts, 0x111), benchFlow, benchPad)
	if disp, _, _ := driveMACPacket(proc, pool, valid, n.if1); disp != pForward {
		t.Fatalf("filling the slot: disposition %v, want %v", disp, pForward)
	}

	key := corpusKey(0x111, ts)
	entry := &proc.macCache.entries[macCacheSlot(&key)]
	input, fullMac := entry.input, entry.fullMac

	// Same MAC input, corrupted tag.
	p := corpusPath(t, n.key, ts, 0x111)
	p.HopFields[0].Mac[3] ^= 0x80
	invalid := serializeUDP(t, benchSrcAS, benchDstAS, p, benchFlow, benchPad)
	disp, req, _ := driveMACPacket(proc, pool, invalid, n.if1)
	if disp != pSlowPath {
		t.Fatalf("invalid tag on a hit: disposition %v, want %v", disp, pSlowPath)
	}
	if req.code != slayers.SCMPCodeInvalidHopFieldMAC {
		t.Fatalf("slow-path code = %v, want %v", req.code, slayers.SCMPCodeInvalidHopFieldMAC)
	}
	if entry.input != input || entry.fullMac != fullMac {
		t.Fatal("the failed verification rewrote the slot")
	}

	// The remembered MAC still serves the next valid packet.
	if disp, _, _ := driveMACPacket(proc, pool, valid, n.if1); disp != pForward {
		t.Fatalf("valid tag after the failure: disposition %v, want %v", disp, pForward)
	}
}

// TestHopExpiryBatchClock checks the batch-staged clock: packets whose
// windows expire strictly before or strictly after the batch's reading
// verdict correctly, and a packet expiring inside the stale edge the
// reading leaves is accepted — the tolerance, made deliberate. The next
// batch's fresh reading expires it.
func TestHopExpiryBatchClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newBenchNode(t, benchRunConfig)
		pool := newTestPool(64, minHeadroom)
		proc := newPacketProcessor(n.d)

		// Date the transit template so its validity window ends on a whole
		// second — the finest the wire format can express.
		window := path.ExpTimeToDuration(benchHopExpTime)
		expiry := time.Now().Add(window).Truncate(time.Second)
		ts := util.TimeToSecs(expiry.Add(-window))
		tmpl := serializeUDP(t, benchSrcAS, benchDstAS,
			transitPath(t, n.key, ts), benchFlow, benchPad)

		drive := func() (disposition, slayers.SCMPCode) {
			p := fillBenchPacket(pool.Get(), tmpl, n.if1)
			disp := proc.processPkt(p)
			code := p.slowPathRequest.code
			pool.Put(p)
			return disp, code
		}

		// The window ends strictly after the reading: forwarded.
		proc.now = expiry.Add(-2 * time.Second)
		if disp, _ := drive(); disp != pForward {
			t.Fatalf("unexpired window: disposition %v, want %v", disp, pForward)
		}
		// Strictly before: expired, and named so.
		proc.now = expiry.Add(2 * time.Second)
		if disp, code := drive(); disp != pSlowPath || code != slayers.SCMPCodePathExpired {
			t.Fatalf("expired window: disposition %v, code %v, want %v/%v",
				disp, code, pSlowPath, slayers.SCMPCodePathExpired)
		}

		// The stale edge: the clock moves past the expiry while the batch's
		// reading stays the one taken before it.
		time.Sleep(time.Until(expiry.Add(500 * time.Millisecond)))
		proc.now = expiry.Add(-500 * time.Millisecond)
		if disp, _ := drive(); disp != pForward {
			t.Fatalf("window expiring inside the stale edge: disposition %v, want %v",
				disp, pForward)
		}
		// The next batch reads the clock again and the same packet expires.
		proc.now = time.Now()
		if disp, code := drive(); disp != pSlowPath || code != slayers.SCMPCodePathExpired {
			t.Fatalf("fresh reading after the stale edge: disposition %v, code %v, want %v/%v",
				disp, code, pSlowPath, slayers.SCMPCodePathExpired)
		}
	})
}

// TestErrorDiscardCapped checks the discard voice's window arithmetic: the
// level check comes first — a deployment not asking for debug hears nothing
// and pays no window — and past it the first ten discards of a second log,
// each line carrying the caller's reason, the eleventh is silent, and the
// next second's first logs again.
func TestErrorDiscardCapped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newBenchNode(t, benchRunConfig)
		proc := newPacketProcessor(n.d)

		prev := slog.Default()
		t.Cleanup(func() { slog.SetDefault(prev) })
		var lines bytes.Buffer
		hear := func(level slog.Level) {
			lines.Reset()
			slog.SetDefault(slog.New(slog.NewTextHandler(&lines,
				&slog.HandlerOptions{Level: level})))
		}

		// The level alone gates: an info handler hears the discard not, and
		// the window the later episodes count stays untouched by it.
		hear(slog.LevelInfo)
		proc.errorDiscard("error", errMalformedPath)
		if lines.Len() != 0 {
			t.Fatalf("an info-level deployment heard %q, want nothing", lines.String())
		}

		hear(slog.LevelDebug)
		for range discardCapPerSecond {
			proc.errorDiscard("error", errMalformedPath)
		}
		if got := strings.Count(lines.String(), "\n"); got != discardCapPerSecond {
			t.Fatalf("the second's first %d discards logged %d lines, want %d",
				discardCapPerSecond, got, discardCapPerSecond)
		}
		if !strings.Contains(lines.String(), errMalformedPath.Error()) {
			t.Fatalf("the discard lines carry no reason, want %q on each",
				errMalformedPath.Error())
		}

		// The eleventh of the same second is silent; the counter carries
		// the volume.
		lines.Reset()
		proc.errorDiscard("error", errMalformedPath)
		if lines.Len() != 0 {
			t.Fatalf("the eleventh discard logged %q, want silence", lines.String())
		}

		// The next second's window opens clean.
		time.Sleep(1100 * time.Millisecond)
		proc.errorDiscard("error", errMalformedPath)
		if got := strings.Count(lines.String(), "\n"); got != 1 {
			t.Fatalf("the next second's first discard logged %d lines, want 1", got)
		}
	})
}

// ohpSpec describes a one-hop UDP packet driven through TestProcessOHP.
type ohpSpec struct {
	src, dst    addr.IA
	srcHost     addr.Host
	dstHost     addr.Host
	consDir     bool
	expired     bool
	overlongHdr bool
	badLen      bool
	badMAC      bool
	egress      uint16
	ingressLink func(*benchNode) Link
}

// buildOHPPacket serializes one ohpSpec for the bench node.
func buildOHPPacket(t *testing.T, n *benchNode, now time.Time, s ohpSpec) []byte {
	t.Helper()
	tsAt := now
	if s.expired {
		tsAt = now.Add(-benchExpiredAge)
	}
	info := path.InfoField{SegID: 0x333, ConsDir: s.consDir, Timestamp: util.TimeToSecs(tsAt)}
	first := path.HopField{ConsEgress: s.egress, ExpTime: benchHopExpTime}
	first.Mac = benchMAC(t, n.key, info, first)
	if s.badMAC {
		first.Mac[0] ^= 0xff
	}
	scn := &slayers.SCION{
		FlowID:   benchFlow,
		NextHdr:  slayers.L4UDP,
		SrcIA:    s.src,
		DstIA:    s.dst,
		PathType: onehop.PathType,
		Path:     &onehop.Path{Info: info, FirstHop: first},
	}
	srcHost := s.srcHost
	if srcHost.Type() == addr.HostTypeNone {
		srcHost = benchHost
	}
	dstHost := s.dstHost
	if dstHost.Type() == addr.HostTypeNone {
		dstHost = benchHost
	}
	if srcHost.Type() == addr.HostTypeIP && srcHost.IP().Is4In6() {
		raw16 := srcHost.IP().As16()
		scn.SrcAddrType = slayers.T16Ip
		scn.RawSrcAddr = raw16[:]
	} else if err := scn.SetSrcAddr(srcHost); err != nil {
		t.Fatal(err)
	}
	if err := scn.SetDstAddr(dstHost); err != nil {
		t.Fatal(err)
	}
	udp := &slayers.UDP{SrcPort: 40000, DstPort: 40001}
	udp.SetNetworkLayerForChecksum(scn)
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		scn, udp, gopacket.Payload([]byte("one-hop payload")))
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(nil), buf.Bytes()...)
	if s.overlongHdr {
		hdrLen := int(raw[5]) * slayers.LineLen
		padded := make([]byte, 0, len(raw)+slayers.LineLen)
		padded = append(padded, raw[:hdrLen]...)
		padded = append(padded, 0, 0, 0, 0)
		padded = append(padded, raw[hdrLen:]...)
		padded[5]++
		raw = padded
	}
	if s.badLen {
		raw = append(raw, 0, 0, 0, 0)
	}
	return raw
}

// TestProcessOHP checks the one-hop processor's validation and forwarding:
// valid outbound packets verify the first hop's MAC, update SegID, and forward
// out the external egress interface as ttOut; valid inbound packets populate
// and MAC the second hop, resolve the local destination, and forward locally
// as ttIn; packets against construction direction, with an expired first hop,
// overlong header length, mismatched payload length, invalid or v4-mapped
// source host, wrong or self-looped SrcIA/DstIA, invalid MAC, non-external or
// missing egress, or unresolved local destination are discarded.
func TestProcessOHP(t *testing.T) {
	v4In6 := addr.HostIP(netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}))
	v6Host := addr.HostIP(netip.MustParseAddr("2001:db8::1"))
	tests := []struct {
		name    string
		spec    ohpSpec
		disp    disposition
		egress  uint16
		traffic trafficType
	}{
		{
			name:    "outbound valid",
			spec:    ohpSpec{src: benchLocal, dst: benchSrcAS, consDir: true, egress: 1, ingressLink: benchInternal},
			disp:    pForward,
			egress:  1,
			traffic: ttOut,
		},
		{
			name:    "inbound valid",
			spec:    ohpSpec{src: benchSrcAS, dst: benchLocal, consDir: true, egress: 2, ingressLink: benchIf1},
			disp:    pForward,
			egress:  0,
			traffic: ttIn,
		},
		{
			name:    "inbound valid IPv6 source",
			spec:    ohpSpec{src: benchSrcAS, dst: benchLocal, srcHost: v6Host, consDir: true, egress: 2, ingressLink: benchIf1},
			disp:    pForward,
			egress:  0,
			traffic: ttIn,
		},
		{
			name: "against construction direction",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, consDir: false, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "expired first hop",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, consDir: true, expired: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "overlong header length",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, consDir: true, overlongHdr: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "mismatched payload length",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, consDir: true, badLen: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "service source host",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, srcHost: addr.HostSVC(addr.SvcCS), consDir: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "v4-mapped source host",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, srcHost: v4In6, consDir: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "outbound foreign source IA",
			spec: ohpSpec{src: benchSrcAS, dst: benchDstAS, consDir: true, egress: 1, ingressLink: benchInternal},
			disp: pDiscard,
		},
		{
			name: "outbound local destination IA",
			spec: ohpSpec{src: benchLocal, dst: benchLocal, consDir: true, egress: 1, ingressLink: benchInternal},
			disp: pDiscard,
		},
		{
			name: "outbound invalid MAC",
			spec: ohpSpec{src: benchLocal, dst: benchSrcAS, consDir: true, badMAC: true, egress: 1, ingressLink: benchInternal},
			disp: pDiscard,
		},
		{
			name: "outbound internal egress",
			spec: ohpSpec{src: benchLocal, dst: benchSrcAS, consDir: true, egress: 0, ingressLink: benchInternal},
			disp: pDiscard,
		},
		{
			name: "outbound unknown egress",
			spec: ohpSpec{src: benchLocal, dst: benchSrcAS, consDir: true, egress: 99, ingressLink: benchInternal},
			disp: pDiscard,
		},
		{
			name: "inbound foreign destination IA",
			spec: ohpSpec{src: benchSrcAS, dst: benchDstAS, consDir: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "inbound local source IA",
			spec: ohpSpec{src: benchLocal, dst: benchLocal, consDir: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
		{
			name: "inbound unresolved destination",
			spec: ohpSpec{src: benchSrcAS, dst: benchLocal, dstHost: addr.HostSVC(addr.SvcCS), consDir: true, egress: 2, ingressLink: benchIf1},
			disp: pDiscard,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newBenchNode(t, benchRunConfig)
			pool := newTestPool(1, minHeadroom)
			proc := newPacketProcessor(n.d)
			now := time.Unix(1_700_000_000, 0)
			proc.now = now

			p := fillBenchPacket(pool.Get(), buildOHPPacket(t, n, now, tc.spec), tc.spec.ingressLink(n))
			defer pool.Put(p)

			if got := proc.processPkt(p); got != tc.disp {
				t.Fatalf("disposition = %v, want %v", got, tc.disp)
			}
			if tc.disp != pForward {
				return
			}
			if p.egress != tc.egress {
				t.Errorf("egress = %d, want %d", p.egress, tc.egress)
			}
			if p.trafficType != tc.traffic {
				t.Errorf("trafficType = %v, want %v", p.trafficType, tc.traffic)
			}
			var decoded slayers.SCION
			if err := decoded.DecodeFromBytes(p.RawPacket, gopacket.NilDecodeFeedback); err != nil {
				t.Fatal(err)
			}
			ohp := decoded.Path.(*onehop.Path)
			if tc.traffic == ttOut {
				wantInfo := path.InfoField{SegID: 0x333}
				wantInfo.UpdateSegID(ohp.FirstHop.Mac)
				if wantInfo.SegID == 0x333 || ohp.Info.SegID != wantInfo.SegID {
					t.Errorf("outbound SegID = %#x, want %#x (distinct from 0x333)", ohp.Info.SegID, wantInfo.SegID)
				}
			}
			if tc.traffic == ttIn {
				wantMAC := benchMAC(t, n.key, ohp.Info, path.HopField{
					ConsIngress: 1,
					ExpTime:     benchHopExpTime,
				})
				if ohp.SecondHop.ConsIngress != 1 || ohp.SecondHop.Mac != wantMAC {
					t.Errorf("inbound SecondHop = %+v, want ConsIngress 1 and MAC %x", ohp.SecondHop, wantMAC)
				}
			}
		})
	}
}

// TestValidateSrcHostOnSCIONPath checks source-host and header-length
// validation on SCION paths: a service or unassigned source address type is
// discarded ahead of slow-path checks without panicking or addressing an SCMP
// reply to a non-IP source, an overlong header length is discarded, a valid
// IPv6 source forwards, and a v4-mapped IPv6 source raises
// SCMPCodeInvalidSourceAddress on the slow path.
func TestValidateSrcHostOnSCIONPath(t *testing.T) {
	n := newBenchNode(t, benchRunConfig)
	pool := newTestPool(1, minHeadroom)
	proc := newPacketProcessor(n.d)
	now := time.Unix(1_700_000_000, 0)
	proc.now = now
	ts := util.TimeToSecs(now)
	expiredTS := util.TimeToSecs(now.Add(-benchExpiredAge))
	v4In6 := addr.HostIP(netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}))
	v6Host := addr.HostIP(netip.MustParseAddr("2001:db8::1"))

	build := func(src, dst addr.IA, srcHost addr.Host, unassigned bool, overlongHdr bool, sp *scion.Decoded) []byte {
		scn := &slayers.SCION{
			FlowID:   benchFlow,
			NextHdr:  slayers.L4UDP,
			SrcIA:    src,
			DstIA:    dst,
			PathType: scion.PathType,
			Path:     sp,
		}
		switch {
		case unassigned:
			scn.SrcAddrType = slayers.AddrType(0x08)
			scn.RawSrcAddr = make([]byte, 4)
		case srcHost.Type() == addr.HostTypeIP && srcHost.IP().Is4In6():
			raw16 := srcHost.IP().As16()
			scn.SrcAddrType = slayers.T16Ip
			scn.RawSrcAddr = raw16[:]
		default:
			if err := scn.SetSrcAddr(srcHost); err != nil {
				t.Fatal(err)
			}
		}
		if err := scn.SetDstAddr(benchHost); err != nil {
			t.Fatal(err)
		}
		udp := &slayers.UDP{SrcPort: 40000, DstPort: 40001}
		udp.SetNetworkLayerForChecksum(scn)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf,
			gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
			scn, udp, gopacket.Payload([]byte("scion payload"))); err != nil {
			t.Fatal(err)
		}
		raw := append([]byte(nil), buf.Bytes()...)
		if overlongHdr {
			hdrLen := int(raw[5]) * slayers.LineLen
			padded := make([]byte, 0, len(raw)+slayers.LineLen)
			padded = append(padded, raw[:hdrLen]...)
			padded = append(padded, 0, 0, 0, 0)
			padded = append(padded, raw[hdrLen:]...)
			padded[5]++
			raw = padded
		}
		return raw
	}

	for _, tc := range []struct {
		name    string
		raw     []byte
		ingress Link
		disp    disposition
		code    slayers.SCMPCode
	}{
		{
			name:    "local service source",
			raw:     build(benchLocal, benchSrcAS, addr.HostSVC(addr.SvcCS), false, false, outboundPath(t, n.key, ts)),
			ingress: n.internal,
			disp:    pDiscard,
		},
		{
			name:    "inbound service source",
			raw:     build(benchSrcAS, benchLocal, addr.HostSVC(addr.SvcCS), false, false, inboundPath(t, n.key, ts)),
			ingress: n.if1,
			disp:    pDiscard,
		},
		{
			name:    "inbound service source with expired hop",
			raw:     build(benchSrcAS, benchLocal, addr.HostSVC(addr.SvcCS), false, false, inboundPath(t, n.key, expiredTS)),
			ingress: n.if1,
			disp:    pDiscard,
		},
		{
			name:    "inbound unassigned source addr type",
			raw:     build(benchSrcAS, benchLocal, benchHost, true, false, inboundPath(t, n.key, ts)),
			ingress: n.if1,
			disp:    pDiscard,
		},
		{
			name:    "inbound unassigned source addr type with expired hop",
			raw:     build(benchSrcAS, benchLocal, benchHost, true, false, inboundPath(t, n.key, expiredTS)),
			ingress: n.if1,
			disp:    pDiscard,
		},
		{
			name:    "inbound overlong header length",
			raw:     build(benchSrcAS, benchLocal, benchHost, false, true, inboundPath(t, n.key, ts)),
			ingress: n.if1,
			disp:    pDiscard,
		},
		{
			name:    "inbound valid IPv6 source",
			raw:     build(benchSrcAS, benchLocal, v6Host, false, false, inboundPath(t, n.key, ts)),
			ingress: n.if1,
			disp:    pForward,
		},
		{
			name:    "inbound v4-mapped source",
			raw:     build(benchSrcAS, benchLocal, v4In6, false, false, inboundPath(t, n.key, ts)),
			ingress: n.if1,
			disp:    pSlowPath,
			code:    slayers.SCMPCodeInvalidSourceAddress,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fillBenchPacket(pool.Get(), tc.raw, tc.ingress)
			defer pool.Put(p)
			if got := proc.processPkt(p); got != tc.disp {
				t.Fatalf("disposition = %v, want %v", got, tc.disp)
			}
			if tc.disp == pSlowPath && p.slowPathRequest.code != tc.code {
				t.Errorf("slowPathRequest.code = %v, want %v", p.slowPathRequest.code, tc.code)
			}
		})
	}
}
