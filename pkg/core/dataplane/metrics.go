// Copyright 2020 Anapaya Systems
// Copyright 2025 SCION Association
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Modified for CION from metrics.go in
// github.com/scionproto/scion@v0.15.1/router.

package dataplane

import (
	"context"
	"maps"
	"math/bits"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/scionproto/scion/pkg/addr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// trafficType labels traffic as being of either of the following types: in, out, inTransit,
// outTransit, brTransit. inTransit or outTransit means that traffic is crossing the local AS via
// two routers. If the router being observed is the one receiving the packet from the outside, then
// the type is inTransit; else it is outTransit. brTransit means that traffic is crossing only the
// observed router. Non-scion traffic or somehow malformed traffic has type Other.
// Do not change this type's length without checking the effect it has on router.packet
type trafficType uint8

const (
	ttOther trafficType = iota
	ttIn
	ttOut
	ttInTransit
	ttOutTransit
	ttBrTransit
	ttMax
)

// Returns a human-friendly representation of the given traffic type.
func (t trafficType) String() string {
	switch t {
	case ttIn:
		return "in"
	case ttOut:
		return "out"
	case ttInTransit:
		return "in_transit"
	case ttOutTransit:
		return "out_transit"
	case ttBrTransit:
		return "br_transit"
	}
	return "other"
}

// sizeClass is the number of bits needed to represent some given size. This is quicker than
// computing Log2 and serves the same purpose.
type sizeClass uint8

// maxSizeClass is the smallest NOT-supported sizeClass. This must be enough to support the largest
// valid packet size (defined by bufSize). Since this must be a constant (to allow efficient
// fixed-sized arrays), we have to assert it's large enough for bufSize. Just in case we do get
// packets larger than bufSize, they are simply put in the last class.
const maxSizeClass sizeClass = 15

// This will fail to compile if bufSize cannot fit in (maxSizeClass - 1) bits.
const _ = uint(1<<(maxSizeClass-1) - 1 - bufSize)

// minSizeClass is the smallest sizeClass that we care about.
// All smaller classes are conflated with this one.
const minSizeClass sizeClass = 6

func ClassOfSize(pktSize int) sizeClass {
	cs := sizeClass(bits.Len32(uint32(pktSize)))
	if cs > maxSizeClass-1 {
		return maxSizeClass - 1
	}
	if cs <= minSizeClass {
		return minSizeClass
	}
	return cs
}

// Returns a human-friendly representation of the given size class. Avoid bracket notation to make
// the values possibly easier to use in monitoring queries.
func (sc sizeClass) String() string {
	low := strconv.Itoa((1 << sc) >> 1)
	high := strconv.Itoa((1 << sc) - 1)
	if sc == minSizeClass {
		low = "0"
	}
	return low + "_" + high
}

// UpdateOutputMetrics accounts for the given packets in the output metrics,
// aggregated by traffic type and size class.
func UpdateOutputMetrics(metrics *InterfaceMetrics, packets []*Packet) {
	// We need to collect stats by traffic type and size class.
	// Try to reduce the metrics lookup penalty by using some
	// simpler staging data structure.
	writtenPkts := [ttMax][maxSizeClass]int{}
	writtenBytes := [ttMax][maxSizeClass]int{}
	for _, p := range packets {
		s := len(p.RawPacket)
		sc := ClassOfSize(s)
		tt := p.trafficType
		writtenPkts[tt][sc]++
		writtenBytes[tt][sc] += s
	}
	for t := range ttMax {
		for sc := minSizeClass; sc < maxSizeClass; sc++ {
			if writtenPkts[t][sc] > 0 {
				metrics[sc].Output[t].OutputPacketsTotal.Add(int64(writtenPkts[t][sc]))
				metrics[sc].Output[t].OutputBytesTotal.Add(int64(writtenBytes[t][sc]))
			}
		}
	}
}

// inputMetricsStaging stages the input counters of one receive batch:
// packets and bytes accumulated per size class, recorded once per non-zero
// cell when the batch flushes — the input-side counterpart of the staging
// UpdateOutputMetrics carries for output. A connection's receive loop owns
// the batch boundary and one link's metrics.
type inputMetricsStaging struct {
	packets [maxSizeClass]int
	bytes   [maxSizeClass]int
}

// add stages one received packet of the given size.
func (s *inputMetricsStaging) add(size int) {
	sc := ClassOfSize(size)
	s.packets[sc]++
	s.bytes[sc] += size
}

// flush records the staged counts and clears the staging for the next batch.
func (s *inputMetricsStaging) flush(metrics *InterfaceMetrics) {
	for sc := minSizeClass; sc < maxSizeClass; sc++ {
		if packets := s.packets[sc]; packets > 0 {
			metrics[sc].InputPacketsTotal.Add(int64(packets))
			metrics[sc].InputBytesTotal.Add(int64(s.bytes[sc]))
			s.packets[sc] = 0
			s.bytes[sc] = 0
		}
	}
}

// processedStaging stages the processed counter of one ingress link over a
// drained batch. A batch mixes the links the dispatch hash spread it over,
// and the counter is labeled by ingress interface, so the processor keeps
// one entry per link that appears in its batches — found by a pointer scan,
// which the handful of links a plane carries keeps short — and flushes them
// all at the batch's end.
type processedStaging struct {
	metrics *InterfaceMetrics
	packets [maxSizeClass]int
}

// stageProcessed bumps the staged processed count for the given metrics,
// growing the staging the first time a link appears. It returns the staging
// slice, possibly extended.
func stageProcessed(
	staging []processedStaging, metrics *InterfaceMetrics, sc sizeClass,
) []processedStaging {
	for i := range staging {
		if staging[i].metrics == metrics {
			staging[i].packets[sc]++
			return staging
		}
	}
	staging = append(staging, processedStaging{metrics: metrics})
	staging[len(staging)-1].packets[sc]++
	return staging
}

// flush records the staged counts and clears them for the next batch.
func (s *processedStaging) flush() {
	for sc := minSizeClass; sc < maxSizeClass; sc++ {
		if packets := s.packets[sc]; packets > 0 {
			s.metrics[sc].ProcessedPackets.Add(int64(packets))
			s.packets[sc] = 0
		}
	}
}

// InterfaceMetrics counts one interface's traffic by size class. Each count
// is a total since the interface was first served.
type InterfaceMetrics [maxSizeClass]trafficMetrics

// trafficMetrics counts the traffic of one interface and size class: what
// it received, processed, and dropped by reason, and by traffic type what it
// sent.
type trafficMetrics struct {
	InputBytesTotal             atomic.Int64
	InputPacketsTotal           atomic.Int64
	DroppedPacketsInvalid       atomic.Int64
	DroppedPacketsBusyProcessor atomic.Int64
	DroppedPacketsBusyForwarder atomic.Int64
	DroppedPacketsBusySlowPath  atomic.Int64
	ProcessedPackets            atomic.Int64
	Output                      [ttMax]outputMetrics
}

// outputMetrics counts the traffic of one interface, size class, and traffic
// type that reached the output stage.
type outputMetrics struct {
	OutputBytesTotal   atomic.Int64
	OutputPacketsTotal atomic.Int64
}

// zeroIA is the neighbor_as label every interface's series carry.
var zeroIA = addr.IA(0).String()

// Metrics reports the counters of a data plane's interfaces on observable
// counters of the global meter provider, which observe nothing if none is
// configured. A collection observes the interfaces the last Serve served,
// so a retired interface's series end with the last generation that served
// it.
type Metrics struct {
	localAS          string
	inputBytes       metric.Int64ObservableCounter
	inputPackets     metric.Int64ObservableCounter
	processedPackets metric.Int64ObservableCounter
	droppedPackets   metric.Int64ObservableCounter
	outputBytes      metric.Int64ObservableCounter
	outputPackets    metric.Int64ObservableCounter
	registration     metric.Registration

	// mu guards interfaces, the served interfaces' counters by interface ID.
	mu         sync.Mutex
	interfaces map[uint16]*InterfaceMetrics
}

// NewMetrics returns the metrics of the local IA's data plane, serving no
// interface until Serve.
func NewMetrics(localIA addr.IA) (*Metrics, error) {
	meter := otel.GetMeterProvider().Meter("github.com/fancl20/cion/pkg/core/dataplane")
	m := &Metrics{localAS: localIA.String()}
	var err error
	if m.inputBytes, err = meter.Int64ObservableCounter("dataplane.input_bytes_total"); err != nil {
		return nil, err
	}
	if m.inputPackets, err = meter.Int64ObservableCounter("dataplane.input_packets_total"); err != nil {
		return nil, err
	}
	if m.processedPackets, err = meter.Int64ObservableCounter("dataplane.processed_packets"); err != nil {
		return nil, err
	}
	if m.droppedPackets, err = meter.Int64ObservableCounter("dataplane.dropped_packets_total"); err != nil {
		return nil, err
	}
	if m.outputBytes, err = meter.Int64ObservableCounter("dataplane.output_bytes_total"); err != nil {
		return nil, err
	}
	if m.outputPackets, err = meter.Int64ObservableCounter("dataplane.output_packets_total"); err != nil {
		return nil, err
	}
	m.registration, err = meter.RegisterCallback(m.observe, m.inputBytes, m.inputPackets,
		m.processedPackets, m.droppedPackets, m.outputBytes, m.outputPackets)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Serve returns the counters of the given interfaces, from then on the ones
// a collection observes: an interface the last call served keeps its
// counters, and any other counts from zero.
func (m *Metrics) Serve(ifIDs ...uint16) map[uint16]*InterfaceMetrics {
	m.mu.Lock()
	defer m.mu.Unlock()
	served := make(map[uint16]*InterfaceMetrics, len(ifIDs))
	for _, ifID := range ifIDs {
		im := m.interfaces[ifID]
		if im == nil {
			im = new(InterfaceMetrics)
		}
		served[ifID] = im
	}
	m.interfaces = served
	return maps.Clone(served)
}

// Close stops the collections observing the interfaces.
func (m *Metrics) Close() error {
	return m.registration.Unregister()
}

// observe observes the served interfaces' counts, labeled by interface,
// local IA, neighbor IA, size class, and the drop reason or the traffic
// type.
func (m *Metrics) observe(_ context.Context, o metric.Observer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ifID, im := range m.interfaces {
		labels := []attribute.KeyValue{
			attribute.String("interface", strconv.Itoa(int(ifID))),
			attribute.String("local_as", m.localAS),
			attribute.String("neighbor_as", zeroIA),
			{}, // the size class
			{}, // the drop reason or the traffic type
		}
		for sc := minSizeClass; sc < maxSizeClass; sc++ {
			tm := &im[sc]
			labels[3] = attribute.String("sizeclass", sc.String())
			observeCount(o, m.inputBytes, &tm.InputBytesTotal, labels[:4])
			observeCount(o, m.inputPackets, &tm.InputPacketsTotal, labels[:4])
			observeCount(o, m.processedPackets, &tm.ProcessedPackets, labels[:4])
			for _, drop := range []struct {
				reason string
				count  *atomic.Int64
			}{
				{"invalid", &tm.DroppedPacketsInvalid},
				{"busy_processor", &tm.DroppedPacketsBusyProcessor},
				{"busy_forwarder", &tm.DroppedPacketsBusyForwarder},
				{"busy_slow_path", &tm.DroppedPacketsBusySlowPath},
			} {
				labels[4] = attribute.String("reason", drop.reason)
				observeCount(o, m.droppedPackets, drop.count, labels)
			}
			for t := range ttMax {
				labels[4] = attribute.String("type", t.String())
				observeCount(o, m.outputBytes, &tm.Output[t].OutputBytesTotal, labels)
				observeCount(o, m.outputPackets, &tm.Output[t].OutputPacketsTotal, labels)
			}
		}
	}
	return nil
}

// observeCount observes the count under the labels unless it is zero: an
// interface's series start with its first count.
func observeCount(
	o metric.Observer, instrument metric.Int64Observable, count *atomic.Int64,
	labels []attribute.KeyValue,
) {
	if n := count.Load(); n != 0 {
		o.ObserveInt64(instrument, n, metric.WithAttributes(labels...))
	}
}
