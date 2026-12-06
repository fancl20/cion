package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/fancl20/cion/pkg/apps/gateway/helper"
)

// self is the node's binary as the helper re-enters it: the running
// executable itself, whatever path started it or was replaced since.
const self = "/proc/self/exe"

// gatewayHalves are the helper's two halves as `cion gateway` runs them: the
// making of the intake, and the starting of the node with its descriptor.
// The command's tests stand doubles in.
type gatewayHalves struct {
	lock   func() error
	create func(name string) (*os.File, string, error)
	start  func(ctx context.Context, self string, intake *os.File, node helper.Node, out, errw io.Writer) error
}

// newGatewayCommand builds `cion gateway`: the site's helper, which holds
// the privilege the node does not.
func newGatewayCommand() *cobra.Command {
	return newGatewayCommandWith(gatewayHalves{lock: lockPrivileges, create: helper.Create, start: helper.Run})
}

// newGatewayCommandWith is newGatewayCommand over the halves given.
func newGatewayCommandWith(halves gatewayHalves) *cobra.Command {
	var name, nodeUserName string
	cmd := &cobra.Command{
		Use:   "gateway [flags] -- run <role> [the node's arguments]",
		Short: "Serve a site: make the intake, and start the node as an unprivileged user",
		Long: "Run a site's helper: it makes the intake, the virtual interface the packets a " +
			"site's devices send toward the network enter, and starts the node with the " +
			"interface's descriptor inherited, as the user --node-user names, the node's " +
			"command line following -- verbatim; it then waits on the node and ends as the " +
			"node did. The helper holds the privilege the node never does, never gains one " +
			"it lacks, and runs none of the node's work.\n\nRun it as root, with the node's user named:\n\n" +
			"  cion gateway --node-user cion -- run local --trust.domain <core> \\\n" +
			"      --gateway.exit <ISD-AS> --gateway.site 192.168.1.0/24\n\n" +
			"The host does the rest by its own means. The interface is brought up, the " +
			"packets are forwarded, the packets a site's devices send toward the network " +
			"are routed into the interface — with a rule per the site's own line before " +
			"them — and both interfaces take loose reverse-path filtering: the kernel " +
			"looks a forwarded packet's reverse path up through the rules, as a packet's " +
			"leaving by where it is bound, and the rule for the intake answers from cion0 " +
			"for all that leaves eth0. Strict filtering holds that answer to the interface " +
			"a packet arrived on: it drops a device's packets for the site's own line when " +
			"the line stands on the LAN, so that they leave by eth0 as they arrived, and " +
			"passes the answers to the devices, which arrive by cion0, by that answer " +
			"alone. A line's rule takes the destinations the line serves to the table " +
			"holding its route. Every rule names its priority, for a rule added with none " +
			"takes precedence over every rule added before it. For a site whose LAN is " +
			"eth0 and whose own line serves 203.0.113.0/24 by the main table's route:\n\n" +
			"  ip link set cion0 up\n" +
			"  sysctl -w net.ipv4.ip_forward=1\n" +
			"  sysctl -w net.ipv4.conf.cion0.rp_filter=2\n" +
			"  sysctl -w net.ipv4.conf.eth0.rp_filter=2\n" +
			"  ip rule add pref 1000 iif eth0 to 203.0.113.0/24 lookup main\n" +
			"  ip rule add pref 2000 iif eth0 lookup 100\n" +
			"  ip route add default dev cion0 table 100",
		Args: func(cmd *cobra.Command, args []string) error {
			at := cmd.ArgsLenAtDash()
			if at < 0 {
				return errors.New("the node's command line follows --: " +
					"cion gateway [flags] -- run <role> [the node's arguments]")
			}
			if at != 0 {
				return errors.New("nothing stands between the helper's flags and --: " +
					"the node's command line follows -- alone")
			}
			if at >= len(args) || args[at] != "run" {
				return errors.New("the node's command line starts with run: " +
					"cion gateway [flags] -- run <role> [the node's arguments]")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			// The lock is a thread's: the kernel keeps it per thread, and a
			// start hands the node the state of the thread that starts it. So
			// this goroutine keeps one thread from the lock to the start, a
			// free goroutine being the scheduler's to move between the two.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			// First, before the interface is made or the node is started:
			// neither the helper nor the node may ever gain a privilege.
			if err := halves.lock(); err != nil {
				return err
			}
			at := cmd.ArgsLenAtDash()
			err := runGateway(cmd.Context(), self, name, nodeUserName, args[at:], halves)
			if code, ended := nodeEnded(err); ended {
				// The node's end is the helper's: whatever watches the site
				// reads the node's own status.
				os.Exit(code)
			}
			return err
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&name, "interface", "cion0", "the intake's interface, fifteen letters at most")
	flags.StringVar(&nodeUserName, "node-user", "",
		"the user the node runs as: the helper holds root to make the interface, "+
			"and the node never does, so name it")
	return cmd
}

// runGateway is the helper's body: the node's user is read first, so a name
// that is no user leaves nothing behind; the intake is made; and the node is
// started with the intake's descriptor, the helper ending as the node did.
func runGateway(ctx context.Context, self, name, nodeUserName string, args []string,
	halves gatewayHalves) error {
	var nodeUser *user.User
	if nodeUserName != "" {
		found, err := user.Lookup(nodeUserName)
		if err != nil {
			return fmt.Errorf("the node's user %q: %w", nodeUserName, err)
		}
		nodeUser = found
	}
	intake, made, err := halves.create(name)
	if err != nil {
		return err
	}
	defer func() { _ = intake.Close() }()
	slog.Info("Made the intake", "interface", made)
	return halves.start(ctx, self, intake, helper.Node{Args: args, User: nodeUser},
		os.Stdout, os.Stderr)
}

// nodeEnded reports whether err is the node's own end, and the status to end
// the helper with: a node that fails hands its status back, and one that a
// signal ended ends the helper failing.
func nodeEnded(err error) (code int, ended bool) {
	var status *exec.ExitError
	if !errors.As(err, &status) {
		return 0, false
	}
	if code = status.ExitCode(); code < 0 {
		code = 1
	}
	return code, true
}
