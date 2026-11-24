package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/core/controlplane"
	"github.com/fancl20/cion/pkg/core/dataplane"
	"github.com/fancl20/cion/pkg/libs/peeria"
	"github.com/fancl20/cion/pkg/libs/scionrpc"
)

// TestMetricsMountServesTheDataPlane checks the mount end to end through
// the assembled server: the provider installed ahead of the instruments —
// the order boot guarantees the daemon — so the instruments NewMetrics
// builds observe its counters where the no-op answered nothing, and the mux
// the endpoint's assembly serves answers /metrics — the mount wrapped by the
// peer-identity middleware with every other mount — with the counted
// families in the instruments' own labels.
func TestMetricsMountServesTheDataPlane(t *testing.T) {
	if err := installMeterProvider(); err != nil {
		t.Fatal(err)
	}
	metrics, err := dataplane.NewMetrics(addr.MustIAFrom(20, 0xff0000000301))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := metrics.Close(); err != nil {
			t.Errorf("closing the metrics: %v", err)
		}
	})
	im := metrics.Serve(7)[7]
	im[dataplane.ClassOfSize(200)].InputPacketsTotal.Add(3)
	im[dataplane.ClassOfSize(200)].ProcessedPackets.Add(7)
	im[dataplane.ClassOfSize(200)].DroppedPacketsInvalid.Add(5)

	mount, err := metricsMount()
	if err != nil {
		t.Fatal(err)
	}
	srv := controlplane.NewServer(&controlplane.Services{
		Mounts: []scionrpc.Mount{mount},
	})
	// Unauthenticated and bootstrap/unpinned muxes must refuse /metrics.
	for _, h := range []http.Handler{srv.Handler, srv.Bootstrap, srv.Unpinned} {
		unauth := httptest.NewRecorder()
		h.ServeHTTP(unauth, httptest.NewRequest("GET", "/metrics", nil))
		if unauth.Code == http.StatusOK {
			t.Fatalf("unauthenticated GET /metrics answered 200")
		}
	}
	req := httptest.NewRequest("GET", "/metrics", nil)
	req = req.WithContext(context.WithValue(req.Context(),
		peeria.AuthenticatedIAContextKey(), addr.MustIAFrom(20, 0xff0000000302)))
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, series := range []struct{ name, tail string }{
		{"dataplane_dropped_packets_total", `reason="invalid",sizeclass="128_255"} 5`},
		{"dataplane_input_packets_total", `sizeclass="128_255"} 3`},
		{"dataplane_processed_packets_total", `sizeclass="128_255"} 7`},
	} {
		labels := `interface="7",local_as="20-ff00:0:301",neighbor_as="0-0",`
		if !strings.Contains(body, series.name+"{"+labels) ||
			!strings.Contains(body, labels+`otel_scope_name="`+
				`github.com/fancl20/cion/pkg/core/dataplane",otel_scope_schema_url="",`+
				`otel_scope_version="",`+series.tail) {
			t.Errorf("the scrape omits %s in the instrument's own labels (%s %s)",
				series.name, labels, series.tail)
		}
	}
}
