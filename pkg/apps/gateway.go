package apps

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/spf13/pflag"

	"github.com/fancl20/cion/pkg/apps/gateway"
	"github.com/fancl20/cion/pkg/apps/gateway/intake"
	"github.com/fancl20/cion/pkg/apps/wireguard"
)

// gatewayEntry is the gateway application: a site's devices reaching the
// network through the node with no client and no key of their own, on the
// router the WireGuard application lends. Any node loads it beside the
// WireGuard application once its three arguments stand — the exit its flows
// are carried through, the site's addresses, and the helper that hands the
// intake over; with none of them the node serves no site.
var gatewayEntry = Entry{
	Name:     "gateway",
	Requires: []string{"wireguard"},
	RegisterFlags: func(flags *pflag.FlagSet, args *Arguments) {
		flags.StringVar(&args.Gateway.Exit, "gateway.exit", "",
			"the exit every flow of the site is carried through, by ISD-AS: "+
				"another node, or this node with the egress application beside it")
		flags.StringSliceVar(&args.Gateway.Site, "gateway.site", nil,
			"the site's addresses, comma-separated IPv4 prefixes and repeatable: "+
				"the devices of the site hold them, and a packet from one of them "+
				"alone enters the network; none may overlap the tailnet range "+
				"100.64.0.0/10, whose addresses name hosts, nor a range no device "+
				"of a site holds")
		// A flag's name carries no dashes, where the argument the helper
		// appends to the node's command line carries them.
		flags.IntVar(&args.Gateway.Intake, strings.TrimPrefix(intake.DescriptorFlag, "--"), 0,
			"the descriptor the site's helper handed the node with the intake, the "+
				"interface it made for the packets bound for the network, inherited as "+
				"this number; 'cion gateway' names it for the node")
	},
	MissingArg: func(args *Arguments) string {
		if args.Gateway.Exit == "" && len(args.Gateway.Site) == 0 &&
			!args.Gateway.namesDescriptor() {
			return fmt.Sprintf("--gateway.exit and --gateway.site are unset and "+
				"%s names no descriptor — give all three, the descriptor from %d up",
				intake.DescriptorFlag, intake.Descriptor)
		}
		return ""
	},
	New: newGateway,
}

// newGateway assembles the gateway beside the WireGuard application whose
// router it borrows: the exit and the site's addresses read from the
// application's own arguments — refused here when malformed or half given,
// the inference having loaded the entry on their presence alone — and the
// intake taken from the descriptor they name, inherited from the helper
// that started the node, or the harness's stand-in, where it stands; the
// interface's shape is the seam's to check. The requirement's check has
// already made the missing owner a refused boot, and table order has already
// constructed it.
func newGateway(env *Environment, loaded []Loaded) (Application, error) {
	args := env.Arguments.Gateway
	exit, err := addr.ParseIA(args.Exit)
	if err != nil {
		return nil, fmt.Errorf("parsing --gateway.exit %q: %w", args.Exit, err)
	}
	if len(args.Site) == 0 {
		return nil, fmt.Errorf("--gateway.site names no address: " +
			"give the site's prefixes, comma-separated")
	}
	site := make([]netip.Prefix, 0, len(args.Site))
	for _, s := range args.Site {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("parsing --gateway.site %q: %w", s, err)
		}
		site = append(site, prefix)
	}
	device := env.Intake
	if device == nil {
		if !args.namesDescriptor() {
			return nil, fmt.Errorf("%s names no descriptor: `cion gateway` names the "+
				"intake's for the node", intake.DescriptorFlag)
		}
		if device, err = gateway.TakeIntake(args.Intake); err != nil {
			return nil, err
		}
	}
	wg := AppOf(loaded, "wireguard").(*wireguard.App)
	app, err := gateway.New(gateway.Config{
		IA:     env.IA,
		Router: wg.Router(),
		Intake: device,
		Site:   site,
		Exit:   exit,
	})
	if err != nil {
		if env.Intake == nil {
			_ = device.Close()
		}
		return nil, err
	}
	return app, nil
}
