package main

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/fancl20/cion/internal/services"
	"github.com/fancl20/cion/pkg/apps/gateway/intake"
)

// parseNodeArgs parses one run command's arguments the way the command
// registers them, reporting the node configuration they build.
func parseNodeArgs(t *testing.T, use string, args ...string) (*services.NodeConfig, error) {
	t.Helper()
	opts := &services.NodeConfig{}
	tuning := &services.DataplaneOptions{}
	flags := pflag.NewFlagSet(use, pflag.ContinueOnError)
	addSharedNodeFlags(flags, opts)
	if use == "core" {
		addCoreNodeFlags(flags, opts)
	} else {
		addLocalNodeFlags(flags, opts)
	}
	addApplicationFlags(flags, opts)
	addTuningFlags(flags, tuning)
	err := flags.Parse(args)
	return opts, err
}

// TestRunArgumentsParse checks the run commands' surfaces: the shared
// arguments parse on both, the role's arguments on theirs, and the commands
// themselves register the partitions.
func TestRunArgumentsParse(t *testing.T) {
	opts, err := parseNodeArgs(t, "core",
		"--trust.domain", "core.example.org",
		"--trust.acme-email", "admin@example.org",
		"--trust.cert-file", "/tmp/cert.pem",
		"--trust.key-file", "/tmp/key.pem",
		"--trust.enroll-auth", "cidrs=192.0.2.0/24",
		"--wireguard.host-port", "51820",
		"--dataplane.processors", "2",
	)
	if err != nil {
		t.Fatalf("parsing the core's arguments: %v", err)
	}
	if opts.Domain != "core.example.org" {
		t.Errorf("--trust.domain = %q", opts.Domain)
	}
	if opts.AcmeEmail != "admin@example.org" {
		t.Errorf("--trust.acme-email = %q", opts.AcmeEmail)
	}
	if opts.CertFile != "/tmp/cert.pem" || opts.KeyFile != "/tmp/key.pem" {
		t.Errorf("the certificate pair = %q, %q", opts.CertFile, opts.KeyFile)
	}
	if opts.EnrollAuth != "cidrs=192.0.2.0/24" {
		t.Errorf("--trust.enroll-auth = %q", opts.EnrollAuth)
	}
	if opts.AppArguments.Wireguard.HostPort != 51820 {
		t.Errorf("--wireguard.host-port = %d",
			opts.AppArguments.Wireguard.HostPort)
	}
	if opts.State != services.DefaultState {
		t.Errorf("--state = %q, want the default %q", opts.State, services.DefaultState)
	}
	if len(opts.Neighbors) != 0 {
		t.Errorf("the core's --topology.neighbor = %v, want none passed", opts.Neighbors)
	}

	opts, err = parseNodeArgs(t, "local",
		"--trust.domain", "core.example.org",
		"--topology.neighbor", "192.0.2.7:30043",
		"--state", "/var/lib/cion2",
	)
	if err != nil {
		t.Fatalf("parsing the local command's arguments: %v", err)
	}
	if opts.Domain != "core.example.org" {
		t.Errorf("--trust.domain = %q", opts.Domain)
	}
	if len(opts.Neighbors) != 1 || opts.Neighbors[0] != "192.0.2.7:30043" {
		t.Errorf("--topology.neighbor = %v", opts.Neighbors)
	}
	if opts.State != "/var/lib/cion2" {
		t.Errorf("--state = %q", opts.State)
	}
	// The unpassed arguments hold their defaults: the host port's 51820, the
	// addresses the swapped block's.
	if opts.AppArguments.Wireguard.HostPort != 51820 {
		t.Errorf("the host port's default = %d, want 51820",
			opts.AppArguments.Wireguard.HostPort)
	}
	if opts.Internal != services.DefaultInternal || opts.Control != services.DefaultControl {
		t.Errorf("the address defaults = %q, %q", opts.Internal, opts.Control)
	}

	// A bare host flows as spelled: the default port is resolve's to add.
	opts, err = parseNodeArgs(t, "local",
		"--trust.domain", "core.example.org",
		"--topology.neighbor", "192.0.2.7",
	)
	if err != nil {
		t.Fatalf("parsing a bare-host neighbor: %v", err)
	}
	if len(opts.Neighbors) != 1 || opts.Neighbors[0] != "192.0.2.7" {
		t.Errorf("the bare-host --topology.neighbor = %v", opts.Neighbors)
	}

	// The commands themselves carry their role's partition.
	if err := newRunCoreCommand().Flags().Parse([]string{
		"--trust.domain", "core.example.org",
		"--trust.enroll-auth", "cidrs=192.0.2.0/24",
	}); err != nil {
		t.Errorf("parsing run core's own surface: %v", err)
	}
	if err := newRunLocalCommand().Flags().Parse([]string{
		"--trust.domain", "core.example.org",
		"--topology.neighbor", "192.0.2.7:30043",
	}); err != nil {
		t.Errorf("parsing run local's own surface: %v", err)
	}
}

// TestRunCommandsHelpReadsInParts checks the surface each command's help
// reads: the placement flags print first, then each part's block, in the
// registration order the commands compose — the deliberate overrides
// hidden from it.
func TestRunCommandsHelpReadsInParts(t *testing.T) {
	for _, command := range []struct {
		name   string
		cmd    *cobra.Command
		want   []string
		hidden []string
	}{
		{"run core", newRunCoreCommand(), []string{
			"--state", "--internal", "--control",
			"--topology.neighbor",
			"--trust.domain", "--trust.acme-email", "--trust.enroll-auth",
		}, []string{
			"--topology.link-set", "--applications", "--dns.resolvers",
			"--trust.cert-file", "--trust.key-file",
			"--wireguard.host-port",
			"--dataplane.processors", "--dataplane.batch-size",
			"--dataplane.queue-size",
		}},
		{"run local", newRunLocalCommand(), []string{
			"--state", "--internal", "--control",
			"--topology.neighbor",
			"--trust.domain",
		}, []string{
			"--topology.link-set", "--applications", "--dns.resolvers",
			"--wireguard.host-port",
			"--dataplane.processors", "--dataplane.batch-size",
			"--dataplane.queue-size",
		}},
		{"ping", newPingCommand(), []string{
			"--state", "--internal", "--control",
			"--topology.neighbor",
			"--trust.domain",
			"--count", "--interval", "--wait",
		}, []string{
			"--topology.link-set", "--applications", "--dns.resolvers",
			"--wireguard.host-port",
		}},
	} {
		usage := command.cmd.Flags().FlagUsages()
		rest := usage
		for _, flag := range command.want {
			i := strings.Index(rest, flag)
			if i < 0 {
				t.Errorf("%s's help omits %s", command.name, flag)
				break
			}
			rest = rest[i:]
		}
		for _, flag := range command.hidden {
			if strings.Contains(usage, flag) {
				t.Errorf("%s's help shows the hidden %s", command.name, flag)
			}
		}
	}
}

// refuse asserts the flag set rejects the flag as an unknown flag naming it.
func refuse(t *testing.T, command, flag string, flags *pflag.FlagSet) {
	t.Helper()
	err := flags.Parse([]string{flag, "x"})
	if err == nil {
		t.Errorf("%s parsed %s, want the unknown-flag refusal", command, flag)
		return
	}
	if name := strings.TrimPrefix(flag, "--"); !strings.Contains(err.Error(), name) {
		t.Errorf("%s's refusal of %s = %v, want it to name the flag", command, flag, err)
	}
}

// TestRunCommandsRefuseForeignArguments checks the partition's bookkeeping
// the parse performs: each command refuses a foreign argument as an
// unknown flag naming the argument.
func TestRunCommandsRefuseForeignArguments(t *testing.T) {
	for _, command := range []struct {
		name string
		cmd  *cobra.Command
	}{
		{"run core", newRunCoreCommand()},
		{"run local", newRunLocalCommand()},
		{"ping", newPingCommand()},
	} {
		for _, flag := range []string{
			"--core", "--wireguard-config", "--behind-nat", "--slice",
			"--link-set", "--neighbor", "--domain", "--acme-email",
			"--cert-file", "--key-file", "--enroll-auth", "--host-port",
			"--processors", "--batch-size", "--queue-size",
		} {
			refuse(t, command.name, flag, command.cmd.Flags())
		}
	}
	for _, flag := range []string{
		"--trust.acme-email", "--trust.cert-file",
		"--trust.key-file", "--trust.enroll-auth",
	} {
		refuse(t, "run local", flag, newRunLocalCommand().Flags())
	}
}

// TestRunCommandsPresetRole checks the role each command presets in the
// node configuration it assembles: run past the founder's required policy
// but bare of a domain, each fails on its role's missing-domain refusal —
// the core's own on the core, the network's core domain on the local node.
func TestRunCommandsPresetRole(t *testing.T) {
	for _, tc := range []struct {
		args []string
		cmd  *cobra.Command
		want string
	}{
		{[]string{"--trust.enroll-auth", "cidrs=192.0.2.0/24"},
			newRunCoreCommand(), "--trust.domain is required: the founding core's own"},
		{nil, newRunLocalCommand(), "--trust.domain is required: the network's core identity"},
	} {
		tc.cmd.SilenceUsage = true
		tc.cmd.SilenceErrors = true
		tc.cmd.SetArgs(tc.args)
		err := tc.cmd.ExecuteContext(context.Background())
		if err == nil {
			t.Errorf("bare %s ran, want the missing-domain refusal", tc.cmd.Name())
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s's missing-domain error = %q, want the refusal %q",
				tc.cmd.Name(), err, tc.want)
		}
	}
}

// TestRunCoreRequiresEnrollAuth checks the founder's gate requirement: the
// core command without a neighbor refuses to run without a policy, for
// unset is open enrollment and registration.
func TestRunCoreRequiresEnrollAuth(t *testing.T) {
	cmd := newRunCoreCommand()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--trust.domain", "core.example.org"})
	err := cmd.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--trust.enroll-auth is required") {
		t.Errorf("the founder without a policy = %v, want the enroll-auth refusal", err)
	}
}

// TestRunCommandsRefuseTheProviderMixture checks the exclusivity the
// namespace carries: one topology provider per process, the refusal naming
// both namespaced forms.
func TestRunCommandsRefuseTheProviderMixture(t *testing.T) {
	cmd := newRunLocalCommand()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{
		"--trust.domain", "core.example.org",
		"--topology.link-set", "/tmp/link-set.json",
		"--topology.neighbor", "192.0.2.7:30043",
	})
	err := cmd.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(),
		"--topology.link-set refuses --topology.neighbor") {
		t.Errorf("the provider mixture's refusal = %v, want both namespaced forms", err)
	}
}

// TestRunTuningChecksNameTheSurface checks the tuning sanity checks' error
// texts: each names the namespaced spelling it refuses, before any assembly
// runs.
func TestRunTuningChecksNameTheSurface(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  string
	}{
		{"--dataplane.processors=0", "--dataplane.processors must be at least 1"},
		{"--dataplane.batch-size=0", "--dataplane.batch-size must be at least 1"},
		{"--dataplane.queue-size=0", "--dataplane.queue-size must be at least 1"},
	} {
		cmd := newRunLocalCommand()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs([]string{tc.value})
		err := cmd.ExecuteContext(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("the tuning check's refusal of %s = %v, want %q", tc.value, err, tc.want)
		}
	}
}

// TestApplicationsArgumentParses checks the composition's list on every
// assembling command: nil is the inference, the empty value the deliberate
// none — the distinction the flag's documentation carries — and a list
// parses repeatable and comma-separated.
func TestApplicationsArgumentParses(t *testing.T) {
	parse := func(t *testing.T, flags *pflag.FlagSet, args ...string) []string {
		t.Helper()
		opts := &services.NodeConfig{}
		addSharedNodeFlags(flags, opts)
		if err := flags.Parse(args); err != nil {
			t.Fatalf("parsing %v: %v", args, err)
		}
		return opts.Applications
	}
	t.Run("run core", func(t *testing.T) {
		if got := parse(t, pflag.NewFlagSet("core", pflag.ContinueOnError)); got != nil {
			t.Errorf("the unpassed list = %v, want nil", got)
		}
	})
	t.Run("run local", func(t *testing.T) {
		got := parse(t, pflag.NewFlagSet("local", pflag.ContinueOnError),
			"--applications=")
		if got == nil || len(got) != 0 {
			t.Errorf("the empty list = %v, want the deliberate none", got)
		}
	})
	t.Run("ping", func(t *testing.T) {
		got := parse(t, pflag.NewFlagSet("ping", pflag.ContinueOnError),
			"--applications", "egress,wireguard", "--applications", "coordination")
		if len(got) != 3 || got[0] != "egress" || got[1] != "wireguard" ||
			got[2] != "coordination" {

			t.Errorf("the repeated list = %v, want the spelled order kept", got)
		}
	})
}

// TestResolversArgumentParses checks the resolvers' list on every
// assembling command: unpassed, it holds Google's public resolvers; passed,
// the addresses as spelled, comma-separated and repeatable.
func TestResolversArgumentParses(t *testing.T) {
	defaults := []string{"8.8.8.8", "8.8.4.4"}
	for _, command := range []struct {
		name string
		cmd  *cobra.Command
	}{
		{"run core", newRunCoreCommand()},
		{"run local", newRunLocalCommand()},
		{"ping", newPingCommand()},
	} {
		flag := command.cmd.Flags().Lookup("dns.resolvers")
		if flag == nil {
			t.Errorf("%s registers no --dns.resolvers", command.name)
			continue
		}
		if got := flag.Value.(pflag.SliceValue).GetSlice(); !slices.Equal(got, defaults) {
			t.Errorf("%s's unpassed --dns.resolvers = %v, want %v", command.name, got, defaults)
		}
	}

	opts := &services.NodeConfig{}
	flags := pflag.NewFlagSet("run", pflag.ContinueOnError)
	addSharedNodeFlags(flags, opts)
	args := []string{"--dns.resolvers", "1.1.1.1,2606:4700:4700::1111", "--dns.resolvers", "9.9.9.9"}
	if err := flags.Parse(args); err != nil {
		t.Fatalf("parsing %v: %v", args, err)
	}
	if want := []string{"1.1.1.1", "2606:4700:4700::1111", "9.9.9.9"}; !slices.Equal(opts.Resolvers, want) {
		t.Errorf("the passed --dns.resolvers = %v, want %v", opts.Resolvers, want)
	}
}

// TestGatewayArgumentParses checks the gateway's block on the run commands,
// across the seam the helper and the node share: the helper ends the node's
// command line with the intake's descriptor as an argument, and the commands
// register that argument's name — which carries no dashes, where the
// argument carries them — so the argument parses to the number it names on
// either role, and unpassed it names none.
func TestGatewayArgumentParses(t *testing.T) {
	argument := intake.DescriptorFlag + "=" + strconv.Itoa(intake.Descriptor)
	for _, role := range []string{"core", "local"} {
		opts, err := parseNodeArgs(t, role, argument)
		if err != nil {
			t.Errorf("run %s refused the helper's argument %s: %v", role, argument, err)
			continue
		}
		if got := opts.AppArguments.Gateway.Intake; got != intake.Descriptor {
			t.Errorf("run %s read %s as descriptor %d, want %d", role, argument, got,
				intake.Descriptor)
		}
	}

	opts, err := parseNodeArgs(t, "local")
	if err != nil {
		t.Fatalf("parsing run local's bare surface: %v", err)
	}
	if opts.AppArguments.Gateway.Intake != 0 {
		t.Errorf("the unpassed %s names descriptor %d, want zero, which names none",
			intake.DescriptorFlag, opts.AppArguments.Gateway.Intake)
	}
}
