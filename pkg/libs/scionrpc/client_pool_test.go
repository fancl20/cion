package scionrpc

import (
	"context"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/quic-go/quic-go"
)

// fakeConn is a connection double whose context ends as it closes.
type fakeConn struct {
	ctx   context.Context
	close context.CancelFunc
}

func newFakeConn() *fakeConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &fakeConn{ctx: ctx, close: cancel}
}

func (c *fakeConn) Context() context.Context { return c.ctx }

func (c *fakeConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	c.close()
	return nil
}

// fakeTransport is an authority's transport double: each round trip dials a
// connection and answers over it, and it counts its idle closes.
type fakeTransport struct {
	dialed func(pooledConn) bool
	idle   int
}

func (t *fakeTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.dialed(newFakeConn())
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func (t *fakeTransport) CloseIdleConnections() { t.idle++ }

// TestAuthorityPoolsDropClosedConnections checks the pools' bookkeeping: an
// authority's transport stays while its connection is open or a request
// rides it, and goes once its connection closed with no request riding; a
// superseded connection's close leaves the transport its redial holds, and
// once that transport went, the authority's next one; a dial that outlived
// its request is refused and closed, the pools holding the authority as they
// did; requests to one authority ride one transport; and an idle close
// reaches every transport.
func TestAuthorityPoolsDropClosedConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var made []*fakeTransport
		pools := newAuthorityPools(func(dialed func(pooledConn) bool) connPool {
			tr := &fakeTransport{dialed: dialed}
			made = append(made, tr)
			return tr
		})
		held := func(key string) *authorityPool {
			pools.mtx.Lock()
			defer pools.mtx.Unlock()
			return pools.pools[key]
		}
		closeConn := func(c *fakeConn) {
			_ = c.CloseWithError(0, "")
			synctest.Wait()
		}

		p := pools.ride("idle")
		conn := newFakeConn()
		pools.dialed("idle", p, conn)
		pools.leave("idle", p)
		if held("idle") != p {
			t.Fatal("the pools dropped a transport whose connection is open")
		}
		closeConn(conn)
		if held("idle") != nil {
			t.Error("the pools kept a transport whose connection closed, no request riding")
		}

		p = pools.ride("ridden")
		conn = newFakeConn()
		pools.dialed("ridden", p, conn)
		closeConn(conn)
		if held("ridden") != p {
			t.Error("the pools dropped a transport a request rides")
		}
		pools.leave("ridden", p)
		if held("ridden") != nil {
			t.Error("the pools kept a transport whose connection closed once its request left")
		}

		p = pools.ride("redialed")
		superseded := newFakeConn()
		pools.dialed("redialed", p, superseded)
		pools.dialed("redialed", p, newFakeConn())
		pools.leave("redialed", p)
		closeConn(superseded)
		if held("redialed") != p {
			t.Error("a superseded connection's close dropped the transport its redial holds")
		}

		p = pools.ride("lingering")
		lingering, latest := newFakeConn(), newFakeConn()
		pools.dialed("lingering", p, lingering)
		pools.dialed("lingering", p, latest)
		pools.leave("lingering", p)
		closeConn(latest)
		current := pools.ride("lingering")
		pools.dialed("lingering", current, newFakeConn())
		pools.leave("lingering", current)
		closeConn(lingering)
		if held("lingering") != current {
			t.Error("a dropped transport's lingering connection, closing, dropped the authority's current transport")
		}

		p = pools.ride("late")
		pools.leave("late", p)
		if held("late") != nil {
			t.Fatal("the pools kept a transport that dialed nothing, no request riding")
		}
		alone, beside := newFakeConn(), newFakeConn()
		keptAlone := pools.dialed("late", p, alone)
		other := pools.ride("late")
		keptBeside := pools.dialed("late", p, beside)
		if keptAlone || keptBeside || alone.ctx.Err() == nil || beside.ctx.Err() == nil {
			t.Error("a dial that outlived its request kept its connection")
		}
		if held("late") != other {
			t.Error("a dial that outlived its request displaced the authority's transport")
		}
		pools.leave("late", other)

		before := len(made)
		for range 2 {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://shared:443/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := pools.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}
		if got := len(made) - before; got != 1 {
			t.Errorf("two requests to one authority made %d transports, want 1", got)
		}
		if p := held("shared"); p == nil || p.riders != 0 {
			t.Error("the pools did not hold the authority's transport, its requests gone")
		}

		live := map[string]*authorityPool{
			"redialed":  held("redialed"),
			"lingering": held("lingering"),
			"shared":    held("shared"),
		}
		pools.CloseIdleConnections()
		for key, p := range live {
			if p == nil || p.connPool.(*fakeTransport).idle != 1 {
				t.Errorf("the idle close reached %s's transport %v, want once", key, p)
			}
		}
	})
}

// TestSCIONClientForgetsAConnectionGoneDark checks the client's pools over
// QUIC: once the endpoint's socket closes, the idle timeout that closes the
// connection takes the authority's transport with it.
func TestSCIONClientForgetsAConnectionGoneDark(t *testing.T) {
	fx := newLeaseFixture(t)
	if err := fx.fetch(); err != nil {
		t.Fatal(err)
	}
	pools := fx.hclt.Transport.(*chainTransport).pool.(*authorityPools)
	held := func() int {
		pools.mtx.Lock()
		defer pools.mtx.Unlock()
		return len(pools.pools)
	}
	if got := held(); got != 1 {
		t.Fatalf("the pools hold %d authorities after a request, want 1", got)
	}
	_ = fx.endpoint.Close()
	waitFor(t, "the closed connection's transport to leave the pools", func() bool { return held() == 0 })
}
