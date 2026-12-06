//go:build linux

package gateway

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/fancl20/cion/pkg/apps/gateway/intake"
)

// TakeIntake takes the intake as the helper handed it over when it started
// the node: the descriptor the node inherited, which the gateway reads
// through. The interface must be one the node serves, and another refuses
// the boot, naming the descriptor; the node keeps no privilege of it, the
// interface standing as the helper made it.
func TakeIntake(fd int) (intake.Device, error) {
	if err := intake.Served(fd); err != nil {
		return nil, fmt.Errorf("the intake's descriptor %d is no intake the node "+
			"serves, %w: the helper makes a TUN interface whose packets are bare "+
			"IP datagrams", fd, err)
	}
	device, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		// The descriptor stays the node's, inherited: nothing closes it but
		// the boot's own failure.
		return nil, fmt.Errorf("the intake's descriptor %d: %w", fd, err)
	}
	return device, nil
}
