//go:build !linux

package gateway

import (
	"errors"

	"github.com/fancl20/cion/pkg/apps/gateway/intake"
)

// TakeIntake takes the intake the helper handed over; offered on Linux
// alone, the one system whose kernel a site's packets are split in.
func TakeIntake(int) (intake.Device, error) {
	return nil, errors.New("the intake is offered on Linux alone")
}
