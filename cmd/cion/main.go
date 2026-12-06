// Command cion runs a CION node: a SCION router with a collapsed data plane
// for a one-node AS. The command tree lives here; the node assembly it
// drives lives in internal/services.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
)

// newRootCommand builds the cion command tree: the run daemon's two roles,
// the ping client, and the site's helper. The root itself has no run
// function, so a bare invocation prints the usage instead of starting a
// node by accident.
func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "cion",
		Short: "Run a CION node: a SCION router with a collapsed data plane for a one-node AS",
		Long: "CION runs a one-node SCION AS: data plane, control plane, and applications " +
			"in one process.\n\nRun 'cion run core' to found a network; 'cion run local' " +
			"to join one; 'cion ping' to probe a destination over the node's own assembly; " +
			"'cion gateway' to serve a site, starting the node as an unprivileged user.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.CompletionOptions.DisableDefaultCmd = true
	var level string
	root.PersistentFlags().StringVar(&level, "log.level", "info",
		"the node's log level: debug, info, warn, or error")
	root.PersistentPreRunE = func(*cobra.Command, []string) error {
		return setLogLevel(level)
	}
	root.AddCommand(newRunCommand(), newPingCommand(), newGatewayCommand())
	return root
}

// setLogLevel applies --log.level to the default handler in place, keeping
// the format every log line already carries: a debug level uncovers the
// diagnostics the node logs below info, the rendezvous refusals among them.
func setLogLevel(s string) error {
	var level slog.Level
	if err := level.UnmarshalText([]byte(s)); err != nil {
		return fmt.Errorf("parsing --log.level %q: %w", s, err)
	}
	slog.SetLogLoggerLevel(level)
	return nil
}

// main runs the cion command line. It prints failures the way the flag-era
// binary did — one slog error, exit code 1 — so logs and scripts survive
// the refactor; usage lives in --help, not in error output. The signal
// context turns an interrupt into the services' shutdown path.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRootCommand().ExecuteContext(ctx); err != nil {
		slog.Error("CION terminated", "err", err)
		os.Exit(1)
	}
}
