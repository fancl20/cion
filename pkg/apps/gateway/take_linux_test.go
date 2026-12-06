//go:build linux

package gateway

import (
	"os"
	"strings"
	"testing"
)

// pipeHands returns the two ends of a pipe, closed when the test ends.
func pipeHands(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	return reader, writer
}

// TestTakeIntakeRefusesWhatIsNoIntake checks the node's side of the seam: the
// descriptor the helper handed over is held to the shape the gateway serves,
// and one that is no interface at all refuses the boot, naming the
// descriptor and the shape to make.
func TestTakeIntakeRefusesWhatIsNoIntake(t *testing.T) {
	reader, _ := pipeHands(t)
	fd := int(reader.Fd())
	if intake, err := TakeIntake(fd); err == nil ||
		!strings.Contains(err.Error(), "is no intake the node serves, no TUN interface") ||
		!strings.Contains(err.Error(), "the helper makes a TUN interface") {
		t.Errorf("TakeIntake returned %v, %v, want a refusal naming the descriptor no intake and the shape to make", intake, err)
	}
}
