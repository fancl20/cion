package dataplane

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/util"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/onehop"
	"github.com/scionproto/scion/pkg/slayers/path/scion"

	"github.com/fancl20/cion/pkg/libs/evidence"
)

// markingPolicy is a congestion policy that marks every echo reply it is
// asked of, or none, and keeps the links and egress fills it was asked with;
// it paces nothing.
type markingPolicy struct {
	mark  bool
	asked []askedMark
}

// askedMark is one echo reply the data plane asked the policy to mark: the
// link it came back over and the fill of that link's egress queue.
type askedMark struct {
	ifID uint16
	fill float64
}

func (f *markingPolicy) Wrote(uint16, int, int, bool)    {}
func (f *markingPolicy) Rate(uint16) float64             { return 0 }
func (f *markingPolicy) Sampled(uint16, evidence.Sample) {}
func (f *markingPolicy) Requested(uint16, time.Time)     {}
func (f *markingPolicy) Echoed(uint16) time.Time         { return time.Time{} }

func (f *markingPolicy) Mark(ifID uint16, fill float64) bool {
	f.asked = append(f.asked, askedMark{ifID, fill})
	return f.mark
}

// echoSpec is an echo request or reply the tests drive through the bench
// node: its type, its source, destination, and optional destination host, the
// path it rides, and the link it enters by; a one-hop echo rides a one-hop
// path, its first hop the sender's, in place of path.
type echoSpec struct {
	typ      slayers.SCMPType
	src, dst addr.IA
	dstHost  addr.Host
	path     func(testing.TB, []byte, uint32) *scion.Decoded
	ingress  func(*benchNode) Link
	oneHop   bool
	bfd      bool
}

// The echoes and BFD frames the tests drive through the bench node: a reply in
// transit from interface 2 to 1, one to the node over interface 1, one to an
// unresolved service on the node (slow path), one from the node over interface
// 1, a request in transit from interface 1 to 2, replies over interface 1 on a
// one-hop path — one to the node, one naming another IA, and one naming an
// unresolved service — and a one-hop BFD frame on interface 1.
var (
	replyTransit            = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchDstAS, dst: benchSrcAS, path: revDirPath, ingress: benchIf2}
	replyToNode             = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchSrcAS, dst: benchLocal, path: inboundPath, ingress: benchIf1}
	replyToNodeUnresolved   = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchSrcAS, dst: benchLocal, dstHost: addr.HostSVC(addr.SvcCS), path: inboundPath, ingress: benchIf1}
	replyFromNode           = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchLocal, dst: benchSrcAS, path: outboundPath, ingress: benchInternal}
	requestTransit          = echoSpec{typ: slayers.SCMPTypeEchoRequest, src: benchSrcAS, dst: benchDstAS, path: transitPath, ingress: benchIf1}
	replyOverLink           = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchSrcAS, dst: benchLocal, ingress: benchIf1, oneHop: true}
	replyOverLinkWrongDst   = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchSrcAS, dst: benchDstAS, ingress: benchIf1, oneHop: true}
	replyOverLinkUnresolved = echoSpec{typ: slayers.SCMPTypeEchoReply, src: benchSrcAS, dst: benchLocal, dstHost: addr.HostSVC(addr.SvcCS), ingress: benchIf1, oneHop: true}
	bfdOverLink             = echoSpec{src: benchSrcAS, dst: benchLocal, ingress: benchIf1, oneHop: true, bfd: true}
)

// benchInternal, benchIf1, and benchIf2 return the bench node's links.
func benchInternal(n *benchNode) Link { return n.internal }
func benchIf1(n *benchNode) Link      { return n.if1 }
func benchIf2(n *benchNode) Link      { return n.if2 }

// echoPacket returns the spec's packet with the traffic class tc and every
// flow ID bit set, so a rewrite of the bits beside the ECN ones shows.
func echoPacket(t *testing.T, n *benchNode, s echoSpec, tc uint8) []byte {
	t.Helper()
	ts := util.TimeToSecs(time.Now())
	scn := &slayers.SCION{
		TrafficClass: tc,
		FlowID:       0xfffff,
		NextHdr:      slayers.L4SCMP,
		SrcIA:        s.src,
		DstIA:        s.dst,
	}
	if s.oneHop {
		scn.PathType = onehop.PathType
		scn.Path = &onehop.Path{
			Info:     path.InfoField{ConsDir: true, Timestamp: ts},
			FirstHop: path.HopField{ConsEgress: 2, ExpTime: benchHopExpTime},
		}
	} else {
		scn.PathType = scion.PathType
		scn.Path = s.path(t, n.key, ts)
	}
	if err := scn.SetSrcAddr(benchHost); err != nil {
		t.Fatal(err)
	}
	dstHost := s.dstHost
	if dstHost.Type() == addr.HostTypeNone {
		dstHost = benchHost
	}
	if err := scn.SetDstAddr(dstHost); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	if s.bfd {
		scn.NextHdr = slayers.L4BFD
		bfd := &layers.BFD{
			Version:               1,
			DetectMultiplier:      3,
			MyDiscriminator:       1,
			DesiredMinTxInterval:  1_000_000,
			RequiredMinRxInterval: 1_000_000,
		}
		if err := gopacket.SerializeLayers(buffer,
			gopacket.SerializeOptions{FixLengths: true},
			scn, bfd); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	scmp := &slayers.SCMP{TypeCode: slayers.CreateSCMPTypeCode(s.typ, 0)}
	scmp.SetNetworkLayerForChecksum(scn)
	err := gopacket.SerializeLayers(buffer,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		scn, scmp, &slayers.SCMPEcho{Identifier: 40123, SeqNumber: 7})
	if err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// TestArrivalsMarkedByTheirLinksQueue checks the marks: an ECN-capable
// packet that came in over an external link and the node forwards — in
// transit or to the node, on a one-hop path among them — asks the policy with
// that link and its egress queue's fill while that queue holds data, and
// carries CE when the policy marks it, the bits beside the ECN ones
// untouched; an arrival routed to the slow path, consumed by BFD, or
// discarded, a packet the node sends, one not ECN-capable or marked already,
// and one over a link whose queue is empty ask nothing; without a policy
// nothing is marked.
func TestArrivalsMarkedByTheirLinksQueue(t *testing.T) {
	tests := []struct {
		name      string
		echo      echoSpec
		policy    *markingPolicy
		empty     bool
		ecn, want byte
		disp      disposition
		asked     uint16
	}{
		{"reply in transit, marked", replyTransit, &markingPolicy{mark: true}, false, ecnECT0, ecnCE, pForward, 2},
		{"reply in transit, ECT(1)", replyTransit, &markingPolicy{mark: true}, false, ecnECT1, ecnCE, pForward, 2},
		{"reply in transit, unmarked", replyTransit, &markingPolicy{}, false, ecnECT0, ecnECT0, pForward, 2},
		{"reply to the node, marked", replyToNode, &markingPolicy{mark: true}, false, ecnECT0, ecnCE, pForward, 1},
		{"reply to an unresolved host, slow path", replyToNodeUnresolved, &markingPolicy{mark: true}, false, ecnECT0, ecnECT0, pSlowPath, 0},
		{"one-hop reply to the node, marked", replyOverLink, &markingPolicy{mark: true}, false, ecnECT0, ecnCE, pForward, 1},
		{"one-hop reply to another IA", replyOverLinkWrongDst, &markingPolicy{mark: true}, false, ecnECT0, ecnECT0, pDiscard, 0},
		{"one-hop reply to an unresolved host", replyOverLinkUnresolved, &markingPolicy{mark: true}, false, ecnECT0, ecnECT0, pDiscard, 0},
		{"one-hop BFD arrival", bfdOverLink, &markingPolicy{mark: true}, false, ecnECT0, ecnECT0, pDone, 0},
		{"request in transit, marked", requestTransit, &markingPolicy{mark: true}, false, ecnECT0, ecnCE, pForward, 1},
		{"reply from the node", replyFromNode, &markingPolicy{mark: true}, false, ecnECT0, ecnECT0, pForward, 0},
		{"reply not ECN-capable", replyTransit, &markingPolicy{mark: true}, false, 0, 0, pForward, 0},
		{"reply marked already", replyTransit, &markingPolicy{mark: true}, false, ecnCE, ecnCE, pForward, 0},
		{"reply over an empty queue", replyTransit, &markingPolicy{mark: true}, true, ecnECT0, ecnECT0, pForward, 0},
		{"without a policy", replyTransit, nil, false, ecnECT0, ecnECT0, pForward, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := newBenchNode(t, benchRunConfig)
			if tc.policy != nil {
				n.d.RunConfig.Congestion = tc.policy
			}
			if el, ok := tc.echo.ingress(n).(*externalLink); ok && !tc.empty {
				el.egressQ <- &Packet{}
			}
			proc := newPacketProcessor(n.d)
			// A DSCP whose low bits sit beside the ECN ones.
			const dscp = 0x2d << 2
			pool := newTestPool(1, minHeadroom)
			p := fillBenchPacket(pool.Get(), echoPacket(t, n, tc.echo, dscp|tc.ecn>>4), tc.echo.ingress(n))
			proc.now = time.Now()
			if disp := proc.processPkt(p); disp != tc.disp {
				t.Fatalf("disposition = %d, want %d", disp, tc.disp)
			}
			raw := p.RawPacket
			if got := raw[1] & ecnMask; got != tc.want {
				t.Errorf("ECN bits = %#x, want %#x", got, tc.want)
			}
			if raw[0]&0x0f != dscp>>4 || raw[1]&^ecnMask != (dscp<<4)&0xc0|0x0f {
				t.Errorf("header bytes %#x %#x moved beside the ECN bits", raw[0], raw[1])
			}
			if tc.policy == nil {
				return
			}
			var want []askedMark
			if tc.asked != 0 {
				want = []askedMark{{tc.asked, n.d.interfaces[tc.asked].EgressFill()}}
			}
			if diff := cmp.Diff(want, tc.policy.asked, cmp.AllowUnexported(askedMark{})); diff != "" {
				t.Errorf("marks asked (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFullEgressQueueDropsItsOldest checks a full egress queue: it drops its
// oldest packet to take a new one, which leaves after the rest, and an empty
// queue drops nothing.
func TestFullEgressQueueDropsItsOldest(t *testing.T) {
	q := make(chan *Packet, 2)
	packet := func(tag byte) *Packet { return &Packet{RawPacket: []byte{tag}} }
	for _, tag := range []byte{'a', 'b'} {
		if dropped, ok := enqueueOverOldest(q, packet(tag)); dropped != nil || !ok {
			t.Fatalf("queueing %q: dropped %v, taken %v; want nothing dropped and taken", tag, dropped, ok)
		}
	}
	dropped, ok := enqueueOverOldest(q, packet('c'))
	if !ok || dropped == nil || dropped.RawPacket[0] != 'a' {
		t.Fatalf("queueing past the bound: dropped %v, taken %v; want the oldest dropped and taken", dropped, ok)
	}
	var left []byte
	for range 2 {
		left = append(left, (<-q).RawPacket[0])
	}
	if string(left) != "bc" {
		t.Errorf("the queue then holds %q, want %q", left, "bc")
	}
}
