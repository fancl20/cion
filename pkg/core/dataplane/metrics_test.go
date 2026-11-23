package dataplane

import (
	"context"
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/scionproto/scion/pkg/addr"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// collectSeries reads the reader and returns each collected series' value
// by its name and labels.
func collectSeries(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collecting metrics: %v", err)
	}
	series := make(map[string]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality {
				t.Fatalf("%s collects as %T, want a cumulative monotonic sum", m.Name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				series[m.Name+"{"+dp.Attributes.Encoded(attribute.DefaultEncoder())+"}"] = dp.Value
			}
		}
	}
	return series
}

// servedMetrics returns the counters of the given interfaces, served by new
// metrics of the IA that close as the test ends.
func servedMetrics(tb testing.TB, ia addr.IA, ifIDs ...uint16) map[uint16]*InterfaceMetrics {
	tb.Helper()
	m, err := NewMetrics(ia)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := m.Close(); err != nil {
			tb.Errorf("closing the metrics: %v", err)
		}
	})
	return m.Serve(ifIDs...)
}

// TestMetricsObserveTheServedInterfaces checks what a collection observes:
// each count of the served interfaces once it has counted, in the
// instruments' labels. An interface served again keeps its counters, one
// left out loses its series, and one served once more counts from zero;
// closed metrics observe nothing.
func TestMetricsObserveTheServedInterfaces(t *testing.T) {
	reader := newTestReader(t)
	m, err := NewMetrics(addr.MustIAFrom(1, 0xff0000000110))
	if err != nil {
		t.Fatal(err)
	}
	small, large := ClassOfSize(40), ClassOfSize(1200)

	first := m.Serve(0, 1)
	first[0][small].InputPacketsTotal.Add(2)
	first[0][small].InputBytesTotal.Add(80)
	first[1][large].ProcessedPackets.Add(3)
	first[1][large].DroppedPacketsBusyForwarder.Add(1)
	first[1][large].Output[ttOut].OutputPacketsTotal.Add(4)
	want := map[string]int64{
		"dataplane.input_packets_total{interface=0,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=0_63}":                              2,
		"dataplane.input_bytes_total{interface=0,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=0_63}":                                80,
		"dataplane.processed_packets{interface=1,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=1024_2047}":                           3,
		"dataplane.dropped_packets_total{interface=1,local_as=1-ff00:0:110,neighbor_as=0-0,reason=busy_forwarder,sizeclass=1024_2047}": 1,
		"dataplane.output_packets_total{interface=1,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=1024_2047,type=out}":               4,
	}
	if diff := cmp.Diff(want, collectSeries(t, reader)); diff != "" {
		t.Errorf("the first serving's collection (-want +got):\n%s", diff)
	}

	second := m.Serve(1, 2)
	if second[1] != first[1] {
		t.Error("interface 1, served again, has fresh counters")
	}
	second[1][large].ProcessedPackets.Add(2)
	second[2][small].DroppedPacketsInvalid.Add(1)
	want = map[string]int64{
		"dataplane.processed_packets{interface=1,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=1024_2047}":                           5,
		"dataplane.dropped_packets_total{interface=1,local_as=1-ff00:0:110,neighbor_as=0-0,reason=busy_forwarder,sizeclass=1024_2047}": 1,
		"dataplane.output_packets_total{interface=1,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=1024_2047,type=out}":               4,
		"dataplane.dropped_packets_total{interface=2,local_as=1-ff00:0:110,neighbor_as=0-0,reason=invalid,sizeclass=0_63}":             1,
	}
	if diff := cmp.Diff(want, collectSeries(t, reader)); diff != "" {
		t.Errorf("the collection once interface 0 left (-want +got):\n%s", diff)
	}

	third := m.Serve(0, 1, 2)
	third[0][small].InputPacketsTotal.Add(1)
	want["dataplane.input_packets_total{interface=0,local_as=1-ff00:0:110,neighbor_as=0-0,sizeclass=0_63}"] = 1
	if diff := cmp.Diff(want, collectSeries(t, reader)); diff != "" {
		t.Errorf("the collection once interface 0 returned (-want +got):\n%s", diff)
	}

	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if got := collectSeries(t, reader); len(got) != 0 {
		t.Errorf("closed metrics collect %v, want nothing", got)
	}
}

// TestMetricsLetRetiredInterfacesGo checks what retirement frees: over many
// interfaces, the metrics and the meter hold less than a quarter as much
// once a collection followed the interfaces' retirement as they held while
// the interfaces served, read from the heap two collections leave.
func TestMetricsLetRetiredInterfacesGo(t *testing.T) {
	reader := newTestReader(t)
	m, err := NewMetrics(addr.MustIAFrom(1, 0xff0000000110))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	ifIDs := make([]uint16, 256)
	for i := range ifIDs {
		ifIDs[i] = uint16(i + 1)
	}
	sc := ClassOfSize(1200)

	base := heap()
	for _, im := range m.Serve(ifIDs...) {
		im[sc].InputPacketsTotal.Add(1)
		im[sc].ProcessedPackets.Add(1)
		im[sc].Output[ttBrTransit].OutputPacketsTotal.Add(1)
	}
	if got := len(collectSeries(t, reader)); got != 3*len(ifIDs) {
		t.Fatalf("the serving interfaces collect %d series, want %d", got, 3*len(ifIDs))
	}
	serving := heap() - base

	m.Serve()
	if got := collectSeries(t, reader); len(got) != 0 {
		t.Fatalf("the retired interfaces collect %v, want nothing", got)
	}
	kept := heap() - base
	if kept*4 >= serving {
		t.Errorf("the retired interfaces leave %d bytes held, want less than a quarter of the %d they held",
			kept, serving)
	}
}
