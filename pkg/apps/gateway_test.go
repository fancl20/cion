package apps

import (
	"strings"
	"testing"
)

// sited is the gateway's argument block, all three given and sound.
func sited() GatewayArguments {
	return GatewayArguments{
		Exit:   "1-ff00:0:110",
		Site:   []string{"192.168.1.0/24"},
		Intake: 3,
	}
}

// TestGatewayRefusesItsArguments checks the constructor's refusals, each
// naming the argument to fix: the inference loads the gateway on its
// arguments' presence alone, so an exit that is no ISD-AS, a site address
// that is no prefix, and a block half given refuse here, at the assembly.
// Each refuses before the borrowed application is looked up, so no
// WireGuard application stands beside them.
func TestGatewayRefusesItsArguments(t *testing.T) {
	for _, tc := range []struct {
		name string
		args GatewayArguments
		want string
	}{
		{
			"an exit that is no ISD-AS",
			func() GatewayArguments { a := sited(); a.Exit = "nowhere"; return a }(),
			`parsing --gateway.exit "nowhere"`,
		},
		{
			"a site address that is no prefix",
			func() GatewayArguments { a := sited(); a.Site = []string{"192.168.1.7"}; return a }(),
			`parsing --gateway.site "192.168.1.7"`,
		},
		{
			"no site address",
			func() GatewayArguments { a := sited(); a.Site = nil; return a }(),
			"--gateway.site names no address",
		},
		{
			"the exit alone",
			GatewayArguments{Exit: "1-ff00:0:110"},
			"--gateway.site names no address",
		},
		{
			"a standard stream named as the intake",
			func() GatewayArguments { a := sited(); a.Intake = 2; return a }(),
			"--gateway.intake-fd names no descriptor",
		},
		{
			"no descriptor named",
			func() GatewayArguments { a := sited(); a.Intake = 0; return a }(),
			"--gateway.intake-fd names no descriptor",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := &Environment{Arguments: Arguments{Gateway: tc.args}}
			app, err := newGateway(env, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("the gateway assembled from %v returned %v, %v; want a refusal carrying %q",
					tc.args, app, err, tc.want)
			}
		})
	}
}
