// Package apps is the applications roof's root: the closed table of the
// node's resident applications, the seam they assemble through, and the
// environment their constructors adapt. Each entry carries its name, the
// registration of its own run arguments, its role bounds, the
// applications it requires beside it, the admission method it pairs with,
// and its constructor; the --applications run argument selects among the
// entries — unset to keep the inference the run arguments practice, empty
// to run the deliberate core, given to load exactly the names it lists.
// The application packages sit one beneath the roof and import the core,
// the libraries, and the siblings their entries require — never the
// assembly, the harness, the commands, or this root; the table imports
// them, and the assembly imports the table.
package apps

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/fancl20/cion/pkg/apps/gateway/intake"
	"github.com/fancl20/cion/pkg/apps/voting"
	"github.com/fancl20/cion/pkg/core/trust"
	"github.com/fancl20/cion/pkg/libs/bus"
	"github.com/fancl20/cion/pkg/libs/scion"
	"github.com/fancl20/cion/pkg/modules/enrollauth"
	"github.com/fancl20/cion/pkg/modules/membership"
)

// Application is the seam a resident application assembles through: Run
// launches its loops under the node's supervision, and Close releases it in
// the node's reverse-order release walk. Its surfaces mount through the
// environment as its constructor builds them. The concrete applications
// satisfy it without importing this package.
type Application interface {
	// Run runs the application's loops until the context is canceled,
	// each in its own goroutine with a panic absorbed and logged, and
	// returns once every goroutine it started has returned. It may close
	// what nothing borrows to end a loop; what a borrower uses stays for
	// Close.
	Run(ctx context.Context) error
	// Close releases what the constructor bound, once Run has returned, or
	// alone when Run never ran — a failed boot releases applications whose
	// Run never started. A second call releases nothing again.
	Close()
}

// Environment is the node's facts the entries' constructors adapt into
// their applications' own configurations: everything the assembly's
// phases produced that a resident consumes, built once when the
// applications assemble.
type Environment struct {
	// Arguments are the resident applications' own run arguments; each
	// constructor reads its own entry's block.
	Arguments Arguments
	// IA is the node's ISD-AS; Core marks the founding core's role.
	IA   addr.IA
	Core bool
	// StateRoot is the state directory's root; each application keeps its
	// own state beneath.
	StateRoot string
	// HostConn is the shared host-facing UDP socket the node bound before
	// any other, on the control address's host at the port the serving
	// entry's HostPort names; nil when no selected application serves
	// hosts. The application that serves hosts takes it and closes it as it
	// closes.
	HostConn *net.UDPConn
	// Domain is the core's WebPKI identity — the founding core's own when
	// Core is set, the network's core identity otherwise.
	Domain string
	// HTTPSOrigin is the origin the founding core's HTTPS server answers
	// on: https:// and the domain, with the harness's port when its
	// placement binds one other than HTTPS's own.
	HTTPSOrigin string
	// Resolvers are the DNS resolvers the node's applications resolve
	// names through, as --dns.resolvers names them; empty names none.
	Resolvers []netip.Addr
	// Engine provides the node's chain for the directory channel; Paths
	// leases the paths the mesh datagrams ride.
	Engine *trust.Engine
	Paths  Paths
	// Memberships lists the memberships the node's membership method holds
	// that have not lapsed — on the founding core, every node's.
	Memberships func(ctx context.Context) ([]membership.Membership, error)
	// NewConn binds the node's sending conn on an ephemeral port: the
	// socket the application's own services ride.
	NewConn func() (*scion.Conn, error)
	// Bus is the node's bus, the topics of the state the node's components
	// share.
	Bus *bus.Bus
	// RegisterSvc and UnregisterSvc register and retire one of the
	// application's sockets as a SCION service in this AS, on the serving
	// data plane generation and on every one to come.
	RegisterSvc   func(svc addr.SVC, port uint16) error
	UnregisterSvc func(svc addr.SVC, port uint16) error
	// Authorizer is the selected admission policy the applications ask —
	// open where none loads. The coordination application's registrations
	// ask its verdict, and the portal application decides through it.
	Authorizer enrollauth.AdmissionAuthorizer
	// TRCDecision is the control plane's decision on the TRC updates the
	// cores submit: the founder's own gates, the pin of what verifies as
	// submitted, and the sensitive vote it casts on its admission policy's
	// allow. Nil on every node but the founding core, the one role the
	// voting application loads on; the application refuses to load
	// without it.
	TRCDecision voting.Decider
	// RemoveNode removes a node from the network: from the TRC at once
	// where it names the node a core, then its membership by the
	// membership method's rule. Nil on every node but the founding core,
	// the one role the portal loads on.
	RemoveNode func(ctx context.Context, ia addr.IA) error
	// MountControlEndpoint mounts one of the application's handlers on the
	// node's control endpoint, behind the peer-identity middleware, beside
	// the drafts' services.
	MountControlEndpoint func(pattern string, handler http.Handler)
	// MountHTTPS mounts one of the application's handlers on the founding
	// core's HTTPS server, beside the ACME challenge, at a pattern no other
	// application mounts — a pattern mounted twice refuses the boot.
	MountHTTPS func(pattern string, handler http.Handler)
	// FounderRoute resolves the route to the founding core the directory's
	// publish and fetch ride on every other node; the founding core needs
	// none, serving the directory itself.
	FounderRoute func() *scion.Addr
	// Relay carries the relay derivation's inputs: the production form
	// derives from the domain, and the harness's placement — its loopback
	// address and pinned certificate — stands in for the domain and the
	// WebPKI. The zero value derives everything from Domain.
	Relay RelayPlacement
	// Internet is the integration harness's stand-in for the internet: the
	// address the egress's outbound legs reach for each IPv4 destination a
	// packet names. Nil reaches each destination itself.
	Internet func(netip.AddrPort) netip.AddrPort
	// Intake is the integration harness's stand-in for the helper's
	// hand-over: the intake the gateway application serves as the helper had
	// handed it over. Nil takes the descriptor the helper handed the node,
	// which the application's own argument names.
	Intake intake.Device
	// DirectoryPacing overrides the directory's publish and fetch cadence;
	// zero keeps the production constants.
	DirectoryPacing time.Duration
}

// Paths is the node's path resolution as the residents call it: each
// destination's lease.
type Paths interface {
	Lease(dst addr.IA) *scion.Lease
}

// RelayPlacement is the harness's stand-in for the production relay
// derivation: the relay's URL as the presences dial it and the
// advertisements carry, the address that dials it without DNS, the pinned
// certificate's name, and the relay-only posture that forces the relay
// leg in the netmap.
type RelayPlacement struct {
	URL       string
	IPv4      string
	CertName  string
	RelayOnly bool
}

// Arguments holds the resident applications' own run arguments, one block
// per entry: the commands register the blocks from the table, and each
// constructor adapts its own. The zero value refuses every
// argument-gated application.
type Arguments struct {
	// Wireguard is the WireGuard application's block.
	Wireguard WireguardArguments
	// Gateway is the gateway application's block.
	Gateway GatewayArguments
}

// GatewayArguments is the gateway application's own run arguments.
type GatewayArguments struct {
	// Exit names the exit every flow of the site is carried through, by
	// ISD-AS.
	Exit string
	// Site lists the site's addresses, as IPv4 prefixes.
	Site []string
	// Intake is the number of the descriptor the helper handed the node
	// with the intake, inherited; zero names none.
	Intake int
}

// namesDescriptor reports whether the argument names a descriptor the node
// inherited: the standard streams are never an intake, so the first one
// that can be is the inherited descriptor's own number.
func (a GatewayArguments) namesDescriptor() bool {
	return a.Intake >= intake.Descriptor
}

// WireguardArguments is the WireGuard application's own run arguments.
type WireguardArguments struct {
	// HostPort is the shared host-facing UDP port every host dials. It
	// alone decides whether the node serves hosts: zero runs no WireGuard
	// application, nor any application requiring it.
	HostPort uint16
}
