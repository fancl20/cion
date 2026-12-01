package liveness

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gopacket/gopacket/layers"
	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/modules/links"
	"github.com/fancl20/cion/pkg/modules/links/impl/memory"
)

// newTestMonitor returns a monitor over a memory store at the production
// timers' cadence.
func newTestMonitor(t *testing.T) (*HealthMonitor, *memory.DB) {
	t.Helper()
	store := memory.New()
	m, err := NewHealthMonitor(HealthMonitorConfig{
		IA:     bfdIA,
		MACKey: []byte("0123456789abcdef"),
		Store:  store,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, store
}

// servingEntry is a serving store entry: both link addresses, established.
func servingEntry(neighbor addr.IA) *links.Link {
	return &links.Link{
		NeighborIA: neighbor,
		Local:      netip.MustParseAddrPort("127.0.0.1:40001"),
		Remote:     netip.MustParseAddrPort("127.0.0.1:40002"),
		State:      links.StateEstablished,
	}
}

// TestMonitorSessionsFollowTheStore checks the reconcile: a session for
// every serving entry — the file provider's links included, the monitor
// reading the store, not the provider — and none for the departed ones.
func TestMonitorSessionsFollowTheStore(t *testing.T) {
	m, store := newTestMonitor(t)
	ctx := context.Background()

	entry := servingEntry(bfdPeer)
	if err := store.Insert(ctx, entry); err != nil {
		t.Fatal(err)
	}
	m.reconcile()
	if s := m.Session(entry); s == nil {
		t.Fatal("no session for the serving entry")
	}
	if !m.Up(entry.IfID) {
		t.Error("a fresh session's verdict is down")
	}
	got := false
	for ifID, up := range m.Verdicts() {
		if ifID == entry.IfID && up {
			got = true
		}
	}
	if !got {
		t.Error("the verdicts map omits the serving link")
	}

	// A retired entry departs the serving set: its session stops.
	retired := *entry
	retired.State = links.StateRetired
	retired.Retired = time.Now()
	if err := store.CompareAndSwap(ctx, entry, &retired); err != nil {
		t.Fatal(err)
	}
	m.reconcile()
	if m.sessionsOf() != 0 {
		t.Error("the departed link kept a session")
	}
	// An interface the monitor has not seen is up: a node restarts with
	// every link up.
	if !m.Up(9999) {
		t.Error("an unknown interface's verdict is down")
	}
}

// TestMonitorSessionSurvivesSwap checks the generation swap: the session is
// keyed by interface ID, so the generation that rebinds the link's stable
// local address re-attaches its writer through the same session — state and
// timers untouched, the verdict continuous.
func TestMonitorSessionSurvivesSwap(t *testing.T) {
	m, store := newTestMonitor(t)
	ctx := context.Background()
	entry := servingEntry(bfdPeer)
	if err := store.Insert(ctx, entry); err != nil {
		t.Fatal(err)
	}
	m.reconcile()
	s := m.Session(entry)

	// The first generation attaches its writer and the session runs.
	first := &fakeWriter{}
	s.SetRawWriter(first)
	s.tick(time.Time{})
	if s.Transmitted() == 0 {
		t.Fatal("the session never transmitted")
	}
	s.ReceiveMessage(peerMessage(layers.BFDStateDown, 0x11223344, 0))

	// The swap: the store's entry is served again by a new generation, whose
	// link attaches a fresh writer to the same session.
	rebound := servingEntry(bfdPeer)
	rebound.IfID = entry.IfID
	second := &fakeWriter{}
	s.SetRawWriter(second)
	before := s.Transmitted()
	s.tick(time.Time{})
	if s != m.Session(rebound) {
		t.Fatal("the swap minted a second session for the interface")
	}
	if s.Transmitted() != before+1 {
		t.Error("the session did not transmit on the new writer")
	}
	if len(second.packets) != 1 || len(first.packets) != 1 {
		t.Errorf("transmissions after the swap = %d/%d, want the new writer carrying them",
			len(second.packets), len(first.packets))
	}
	if s.localStateOf() != layers.BFDStateInit {
		t.Error("the swap reset the session's state")
	}
	if !m.Up(entry.IfID) {
		t.Error("the swap disturbed the verdict")
	}
}

// TestMonitorTransmitsOncePerInterval checks the monitor's cadence: every
// session transmits once per interval, the first at once — reconciling the
// sessions transmits nothing of its own. The intervals are fake time in the
// bubble.
func TestMonitorTransmitsOncePerInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, store := newTestMonitor(t)
		entry := servingEntry(bfdPeer)
		if err := store.Insert(context.Background(), entry); err != nil {
			t.Fatal(err)
		}
		s := m.Session(entry)
		s.SetRawWriter(&fakeWriter{})
		ctx, cancel := context.WithCancel(context.Background())
		go m.Run(ctx)

		synctest.Wait()
		for want := uint64(1); want <= 4; want++ {
			if got := s.Transmitted(); got != want {
				t.Fatalf("transmissions after %d intervals = %d, want %d", want-1, got, want)
			}
			time.Sleep(BFDTransmissionInterval)
			synctest.Wait()
		}
		cancel()
		synctest.Wait()
	})
}

// TestMonitorReportsVerdictChanges checks the change hook: a new session,
// up for its startup grace, reports nothing; the verdict's fall at the
// grace's end reports once; the handshake's rise reports once; and the
// departed link's stopped session reports once. The grace is fake time in
// the bubble.
func TestMonitorReportsVerdictChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		changes := 0
		store := memory.New()
		m, err := NewHealthMonitor(HealthMonitorConfig{
			IA:       bfdIA,
			MACKey:   []byte("0123456789abcdef"),
			Store:    store,
			OnChange: func() { changes++ },
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		entry := servingEntry(bfdPeer)
		if err := store.Insert(ctx, entry); err != nil {
			t.Fatal(err)
		}
		m.reconcile()
		s := m.Session(entry)
		s.SetRawWriter(&fakeWriter{})
		if changes != 0 {
			t.Fatalf("changes after the session started = %d, want 0", changes)
		}

		time.Sleep(time.Duration(BFDDetectMultiplier) * BFDTransmissionInterval)
		m.tickAll()
		if s.IsUp() || changes != 1 {
			t.Fatalf("after the grace: up = %v, changes = %d, want down and 1", s.IsUp(), changes)
		}
		s.ReceiveMessage(peerMessage(layers.BFDStateInit, 0x2a2a2a2a, s.myDisc))
		m.tickAll()
		if !s.IsUp() || changes != 2 {
			t.Fatalf("after the handshake: up = %v, changes = %d, want up and 2", s.IsUp(), changes)
		}

		retired := *entry
		retired.State = links.StateRetired
		retired.Retired = time.Now()
		if err := store.CompareAndSwap(ctx, entry, &retired); err != nil {
			t.Fatal(err)
		}
		m.reconcile()
		if changes != 3 {
			t.Fatalf("changes after the departed session stopped = %d, want 3", changes)
		}
	})
}

// TestMonitorRetargetsSession checks that the session's frames follow the
// entry's current addresses — the store's entry, not the construction-time
// snapshot, is the truth.
func TestMonitorRetargetsSession(t *testing.T) {
	m, store := newTestMonitor(t)
	ctx := context.Background()
	entry := servingEntry(bfdPeer)
	if err := store.Insert(ctx, entry); err != nil {
		t.Fatal(err)
	}
	m.reconcile()
	w := &fakeWriter{}
	s := m.Session(entry)
	s.SetRawWriter(w)

	// The peer's link address changed; the session's next frame carries it,
	// read from the store by the reconcile alone: the entry the session was
	// built from still names the old address.
	moved := *entry
	moved.Remote = netip.MustParseAddrPort("127.0.0.9:40009")
	if err := store.CompareAndSwap(ctx, entry, &moved); err != nil {
		t.Fatal(err)
	}
	m.reconcile()
	s.tick(time.Time{})
	scn, _ := decodeControl(t, lastPacket(t, w))
	dst, err := scn.DstAddr()
	if err != nil {
		t.Fatal(err)
	}
	if got := dst.IP().String(); got != "127.0.0.9" {
		t.Errorf("frame destination = %s, want the retargeted 127.0.0.9", got)
	}
}

// sessionsOf counts the monitor's live sessions.
func (m *HealthMonitor) sessionsOf() int {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	return len(m.sessions)
}

// TestMonitorHandsEachSessionItsEchoes checks that each interval hands a
// session when an echo last crossed its own link: at the detection time,
// the session whose link carried an echo within the interval switches to
// demand mode, and the one whose link carried none goes Down. Fake time in
// the bubble holds still between the ticks.
func TestMonitorHandsEachSessionItsEchoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		echoed := make(map[uint16]time.Time)
		store := memory.New()
		m, err := NewHealthMonitor(HealthMonitorConfig{
			IA:     bfdIA,
			MACKey: []byte("0123456789abcdef"),
			Store:  store,
			Echoed: func(ifID uint16) time.Time { return echoed[ifID] },
		})
		if err != nil {
			t.Fatal(err)
		}
		echoing, silent := servingEntry(bfdPeer), servingEntry(addr.MustIAFrom(20, 0xfd00000000a3))
		silent.Local = netip.MustParseAddrPort("127.0.0.1:40003")
		silent.Remote = netip.MustParseAddrPort("127.0.0.1:40004")
		writers := make(map[uint16]*fakeWriter)
		for _, e := range []*links.Link{echoing, silent} {
			if err := store.Insert(context.Background(), e); err != nil {
				t.Fatal(err)
			}
			m.reconcile()
			s := m.Session(e)
			writers[e.IfID] = &fakeWriter{}
			s.SetRawWriter(writers[e.IfID])
			for _, remote := range []layers.BFDState{
				layers.BFDStateDown, layers.BFDStateInit, layers.BFDStateUp,
			} {
				s.ReceiveMessage(peerMessage(remote, 0x2a2a2a2a, s.myDisc))
			}
		}

		time.Sleep(time.Duration(BFDDetectMultiplier) * BFDTransmissionInterval)
		echoed[echoing.IfID] = time.Now()
		m.tickAll()
		if _, bfd := decodeControl(t, lastPacket(t, writers[echoing.IfID])); bfd.State != layers.BFDStateUp ||
			!bfd.Demand {
			t.Errorf("the echoing link's session: state %v, Demand bit %v, want Up in demand mode",
				bfd.State, bfd.Demand)
		}
		if _, bfd := decodeControl(t, lastPacket(t, writers[silent.IfID])); bfd.State != layers.BFDStateDown {
			t.Errorf("the silent link's session: state %v, want Down", bfd.State)
		}
	})
}
