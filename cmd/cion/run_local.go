package main

import (
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/fancl20/cion/internal/services"
)

// addLocalNodeFlags registers the joining node's arguments: the bootstrap
// neighbor and the network's core domain. The local role is the
// configuration's zero value.
func addLocalNodeFlags(flags *pflag.FlagSet, opts *services.NodeConfig) {
	flags.StringSliceVar(&opts.Neighbors, "topology.neighbor", nil,
		"an existing node's rendezvous underlay address, host or host:30043; repeatable "+
			"(when omitted on first start, auto-filled via LAN broadcast or --trust.domain)")
	flags.StringVar(&opts.Domain, "trust.domain", "",
		"the network's core identity, the WebPKI identity of the enrollment and TRC fetch "+
			"(required)")
}

// newRunLocalCommand builds `cion run local`: a node joining an existing
// network through its core.
func newRunLocalCommand() *cobra.Command {
	opts := &services.NodeConfig{}
	tuning := &services.DataplaneOptions{}
	cmd := &cobra.Command{
		Use:   "local",
		Short: "Run a local node, joining an existing network through its core",
		Long: "Run a local node, joining an existing network through its core: enrollment " +
			"and the measured join. Identity and links come from the state directory; " +
			"a first start needs the network's core --trust.domain and auto-fills a " +
			"bootstrap --topology.neighbor via local-network broadcast or " +
			"--trust.domain resolution when omitted (or uses a --topology.link-set " +
			"file under the static provider).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDaemon(cmd.Context(), *opts, *tuning)
		},
	}
	cmd.Flags().SortFlags = false
	addSharedNodeFlags(cmd.Flags(), opts)
	addLocalNodeFlags(cmd.Flags(), opts)
	addApplicationFlags(cmd.Flags(), opts)
	addTuningFlags(cmd.Flags(), tuning)
	return cmd
}
