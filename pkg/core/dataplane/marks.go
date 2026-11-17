package dataplane

// The ECN bits of the SCION common header: the low two bits of its traffic
// class, which are bits 5 and 4 of the header's second byte. No checksum
// covers them.
const (
	ecnMask = 0x30
	ecnECT1 = 0x10
	ecnECT0 = 0x20
	ecnCE   = 0x30
)

// markArrival sets CE on an ECN-capable packet that came in over an
// external link, once its path has validated: on every one over a passive
// link while the congestion policy finds the node hot, so the paths across
// the link read hot and a lease takes one only where every path does; and
// otherwise when the policy marks it given the fill of that link's data
// egress queue. A packet that comes back over a link most often answers
// traffic that left by it — an echo reply always does — so that queue is the
// one the traffic it answers waits in. A link whose queue is empty asks the
// policy nothing.
func (p *scionPacketProcessor) markArrival() {
	policy := p.d.RunConfig.Congestion
	if policy == nil || p.ingressFromLink == 0 {
		return
	}
	raw := p.pkt.RawPacket
	if ecn := raw[1] & ecnMask; ecn != ecnECT0 && ecn != ecnECT1 {
		return
	}
	link := p.d.interfaces[p.ingressFromLink]
	if link.Passive() && policy.Hot(p.now) {
		raw[1] |= ecnCE
		return
	}
	if fill := link.EgressFill(); fill > 0 && policy.Mark(p.ingressFromLink, fill) {
		raw[1] |= ecnCE
	}
}

// noteData records a data packet crossing the external links it came in by
// and leaves by, the egress zero where it leaves by none; a control packet
// records nothing.
func (p *scionPacketProcessor) noteData(egress uint16) {
	if p.pkt.control {
		return
	}
	if p.ingressFromLink != 0 {
		p.d.interfaces[p.ingressFromLink].Carried(p.now)
	}
	if egress != 0 {
		p.d.interfaces[egress].Carried(p.now)
	}
}
