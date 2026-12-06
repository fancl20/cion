//go:build linux

package helper

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/fancl20/cion/pkg/apps/gateway/intake"
)

// nodeProcess marks a run of the test binary as the node's stand-in, which
// TestRunStartsTheNodeWithTheDescriptor starts.
const nodeProcess = "CION_HELPER_TEST_NODE"

// TestNodeProcess is the node's stand-in: started by the helper as the node,
// it takes the inherited descriptor the way the node does — by the argument
// the helper appends — and reports on its output the user it runs as, what
// the descriptor reads, and whether a descriptor the helper was started with
// reached it, then ends as its command line tells it. Told `--waiting`, it
// says first that it waits, the word a test stops it by. Run on its own it
// is no test at all.
func TestNodeProcess(t *testing.T) {
	if os.Getenv(nodeProcess) != "1" {
		return
	}
	descriptor, exit, leaked, waiting := -1, 0, -1, false
	for i, arg := range os.Args {
		switch {
		case strings.HasPrefix(arg, intake.DescriptorFlag+"="):
			descriptor, _ = strconv.Atoi(strings.TrimPrefix(arg, intake.DescriptorFlag+"="))
		case arg == "--exit":
			exit, _ = strconv.Atoi(os.Args[i+1])
		case arg == "--leaked":
			leaked, _ = strconv.Atoi(os.Args[i+1])
		case arg == "--waiting":
			waiting = true
		}
	}
	if descriptor != intake.Descriptor {
		fmt.Fprintf(os.Stderr, "the node's stand-in found the descriptor at %d, want %d\n",
			descriptor, intake.Descriptor)
		os.Exit(99)
	}
	// A stand-in told to end does so once it holds the descriptor.
	if exit != 0 {
		os.Exit(exit)
	}
	if waiting {
		fmt.Println("waiting")
	}
	// One line, as a node reads packets as they come: the descriptor's end
	// comes only when the helper's own side of it closes.
	line, err := bufio.NewReader(os.NewFile(uintptr(descriptor), "the intake")).ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "the node's stand-in reading its descriptor: %v\n", err)
		os.Exit(98)
	}
	reached := "none"
	if leaked >= 0 {
		reached = "closed"
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(leaked),
			syscall.F_GETFD, 0); errno == 0 {
			reached = "open"
		}
	}
	_, _ = fmt.Fprintf(os.Stdout, "%d %q %s\n", os.Getuid(), strings.TrimSuffix(line, "\n"), reached)
	os.Exit(0)
}

// handed is what the node's stand-in reports of itself: the user it runs
// as, what the inherited descriptor reads, and whether a descriptor the
// helper was started with reached it — closed, open, or none asked of.
type handed struct {
	uid    uint32
	read   string
	leaked string
}

// runStandIn runs the node's stand-in over the descriptor with the command line
// given — the stand-in's own, and what the test adds after it — as the user
// given, and returns what the stand-in reported, beside Run's result.
func runStandIn(t *testing.T, device *os.File, args []string, node Node) (handed, error) {
	t.Helper()
	t.Setenv(nodeProcess, "1")
	var out, errw bytes.Buffer
	// Bounded: a stand-in that never ends is stopped, and fails the test.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := Run(ctx, os.Args[0], device, Node{Args: args, User: node.User}, &out, &errw)
	if errw.Len() != 0 {
		t.Fatalf("the node's stand-in wrote %q to its errors", errw.String())
	}
	got := handed{leaked: "none"}
	_, _ = fmt.Sscanf(out.String(), "%d %q %s", &got.uid, &got.read, &got.leaked)
	return got, err
}

// standIn is the node's stand-in's command line as the helper passes it on,
// with what the test adds after it.
func standIn(extra ...string) []string {
	return append([]string{"-test.run=^TestNodeProcess$", "--", "serve"}, extra...)
}

// TestRunStartsTheNodeWithTheDescriptor checks the helper's starting of the
// node: the node takes the intake's descriptor where the helper's argument
// names it, and reads through it the same open file the helper holds, the
// user it was named; the node's end is the helper's, a failing node handing
// its exit status back; a command line with nothing to start, or naming the
// descriptor the helper's to name, refuses before any node starts; and a
// descriptor the helper itself was started with, unmarked to close on a
// start, reaches no node. This container holds no privilege, so the node is
// started as the helper's own user: a root helper's making the node another
// user stands on the reading alone.
func TestRunStartsTheNodeWithTheDescriptor(t *testing.T) {
	asTheHelperServes(t)
	device, writer := pipeHands(t)
	self, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, err := idOf(self.Uid)
	if err != nil {
		t.Fatal(err)
	}
	node := Node{User: self}

	// Twice: the helper holds the descriptor for the node's life, and a
	// node started again takes the same one — each reading what the
	// helper's side wrote for it, the two sides being one open file.
	for i := range 2 {
		written := fmt.Sprintf("the site's packets, %d", i)
		if _, err := fmt.Fprintln(writer, written); err != nil {
			t.Fatal(err)
		}
		got, err := runStandIn(t, device, standIn(), node)
		if err != nil {
			t.Fatalf("the node's stand-in failed: %v", err)
		}
		if got.uid != *uid || got.read != written || got.leaked != "none" {
			t.Errorf("the node's stand-in runs as %d, read %q, and was asked of no descriptor but says %q; "+
				"want user %d reading %q", got.uid, got.read, got.leaked, *uid, written)
		}
	}
	if _, err := runStandIn(t, device, standIn("--exit", "7"), node); err == nil ||
		!errors.As(err, new(*exec.ExitError)) || err.(*exec.ExitError).ExitCode() != 7 {
		t.Errorf("Run returned %v for a node ending in 7, want the node's own status", err)
	}
	if _, err := runStandIn(t, device, standIn(intake.DescriptorFlag+"=3"), node); err == nil ||
		!strings.Contains(err.Error(), "names "+intake.DescriptorFlag+" already") {
		t.Errorf("Run with the node naming the descriptor returned %v, want it refused", err)
	}
	if _, err := runStandIn(t, device, nil, node); err == nil ||
		!strings.Contains(err.Error(), "no command line") {
		t.Errorf("Run with no command line returned %v, want it refused", err)
	}

	// A descriptor the helper was started with, as a service manager hands
	// one over: open in the helper, since nothing marked it to close on a
	// start — and closed in the node, the intake's being the only one that
	// passes.
	handedOver, err := syscall.Open(filepath.Join(t.TempDir(), "handed over"),
		syscall.O_RDWR|syscall.O_CREAT, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(handedOver) })
	written := "the site's packets, handed over"
	if _, err := fmt.Fprintln(writer, written); err != nil {
		t.Fatal(err)
	}
	got, err := runStandIn(t, device, standIn("--leaked", strconv.Itoa(handedOver)), node)
	if err != nil {
		t.Fatalf("the node's stand-in failed: %v", err)
	}
	if got.leaked != "closed" || got.read != written {
		t.Errorf("in the node, a descriptor the helper was started with is %s and the intake reads %q; "+
			"want that descriptor closed and the intake still reading %q", got.leaked, got.read, written)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
}

// asTheHelperServes skips the test where the helper holds a privilege, as
// its runner accounts for it: a root helper is refused until it names the
// node's user, and one holding a capability as a user other than root
// refuses, so neither starts the node here — a root helper's making the node
// another user stands on the reading alone.
func asTheHelperServes(t *testing.T) {
	t.Helper()
	if own, err := held(); err != nil {
		t.Fatal(err)
	} else if own.caps != 0 || own.securebits != 0 || own.user.holds(0) ||
		own.group.holds(0) || slices.Contains(own.groups, 0) {
		t.Skip("the helper holds a privilege here: a root helper's making the node " +
			"another user stands on the reading alone, and one holding a capability " +
			"as a user other than root refuses")
	}
}

// TestRunStopsTheNodeWhenTold checks the helper's orderly end: the node
// serving, waiting on its descriptor, the helper told to stop stops it — by
// the signal a node takes as its own to shut down — and ends with the node's
// end by that signal.
func TestRunStopsTheNodeWhenTold(t *testing.T) {
	asTheHelperServes(t)
	t.Setenv(nodeProcess, "1")
	// The writer stays open, so the node's wait on its descriptor has no
	// end but the helper's stop.
	device, _ := pipeHands(t)
	words, word := pipeHands(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		ended <- Run(ctx, os.Args[0], device, Node{Args: standIn("--waiting")}, word, word)
	}()
	if err := words.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if said, err := bufio.NewReader(words).ReadString('\n'); err != nil || said != "waiting\n" {
		t.Fatalf("the node's stand-in said %q, %v; want its word that it waits on its descriptor",
			said, err)
	}
	cancel()
	select {
	case err := <-ended:
		var status *exec.ExitError
		if !errors.As(err, &status) {
			t.Fatalf("Run returned %v for a node stopped, want its end by a signal", err)
		}
		if wait := status.Sys().(syscall.WaitStatus); !wait.Signaled() || wait.Signal() != syscall.SIGTERM {
			t.Errorf("the node ended as %v; want the helper's %s", status.ProcessState, syscall.SIGTERM)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return in 30 s: the node was left waiting on its descriptor")
	}
}

// TestStart checks what the node starts as, on identities of the test's own
// and on privileges the test hands over, so that the reading holds whoever
// runs the test: a helper holding root names the node's user and makes the
// node that user, its groups beside, its capabilities no matter, for root's
// start takes them from the node — by its effective user alone as much as
// outright, a set-user-id binary run by a user; root is no user to name and
// root's group no group to put the node in, whoever the helper is; a helper
// that is not root yet holds a capability refuses, for the node would
// inherit it; and one holding no privilege at all leaves the node as itself
// and cannot start it as another, unless something it is belongs to root —
// a group it holds, its real, effective, or saved, or one it belongs to, as
// the kernel has its groups, or a real or saved user it may return to; and
// a root helper whose securebits would keep its capabilities through the
// change of user refuses too.
func TestStart(t *testing.T) {
	cion := &identity{uid: 1234, gid: 1234, groups: []uint32{1234, 5678}}
	// Root's ids are zero: a helper holding root outright is the zero value
	// of them beside its capabilities and its group, and a helper running as
	// one unprivileged user and group holds the three ids of each. Each
	// case's helper bends one of the two.
	rootHelper := privileges{caps: ^uint64(0), groups: []uint32{0}}
	plainHelper := privileges{
		user: ids{1234, 1234, 1234}, group: ids{1234, 1234, 1234}, groups: []uint32{1234},
	}
	capableHelper := plainHelper
	capableHelper.caps = 1 << 12
	keeper, noFixup := rootHelper, rootHelper
	keeper.securebits, noFixup.securebits = securebitKeepCaps, securebitNoSetuidFixup
	inRootsGroup := plainHelper
	inRootsGroup.group.real = 0
	ofRootsGroup := plainHelper
	ofRootsGroup.groups = []uint32{0, 1234}
	setuidRoot := rootHelper
	setuidRoot.user.real = 1234
	// A helper whose real or saved user is root while it runs as another, a
	// set-user-id binary partway through dropping root; and one whose
	// effective or saved group is root's while its real one is not.
	realRoot, savedRoot := plainHelper, plainHelper
	realRoot.user.real, savedRoot.user.saved = 0, 0
	effectiveRootsGroup, savedRootsGroup := plainHelper, plainHelper
	effectiveRootsGroup.group.effective, savedRootsGroup.group.saved = 0, 0
	for _, tc := range []struct {
		name    string
		helper  privileges
		named   *identity
		made    *syscall.Credential
		refused string
	}{
		{"a root helper with no user named", rootHelper, nil, nil, "--node-user"},
		{"a root helper naming root", rootHelper, &identity{uid: 0, gid: 0}, nil,
			"never runs as root"},
		{"a root helper naming the node's user", rootHelper, cion,
			&syscall.Credential{Uid: 1234, Gid: 1234, Groups: []uint32{1234, 5678}}, ""},
		{"a root helper naming a user of root's group", rootHelper,
			&identity{uid: 1234, gid: 0, groups: []uint32{1234}}, nil, "root's group"},
		{"a root helper naming a user that belongs to root's group", rootHelper,
			&identity{uid: 1234, gid: 1234, groups: []uint32{0, 5678}}, nil, "root's group"},
		{"a helper with a capability and no user named", capableHelper, nil, nil,
			"would inherit them"},
		{"a helper with a capability naming itself", capableHelper, cion, nil,
			"would inherit them"},
		{"a helper with no privilege and no user named", plainHelper, nil, nil, ""},
		{"a helper with no privilege naming itself", plainHelper, cion, nil, ""},
		{"a helper with no privilege naming another", plainHelper,
			&identity{uid: 1235, gid: 1235}, nil, "cannot start the node as user 1235"},
		{"a helper with no privilege naming root", plainHelper,
			&identity{uid: 0, gid: 0}, nil, "never runs as root"},
		{"a helper with no privilege naming a user of root's group", plainHelper,
			&identity{uid: 1234, gid: 0}, nil, "root's group"},
		{"a root helper whose securebits keep capabilities, no user named",
			keeper, nil, nil, "securebits"},
		{"a root helper whose securebits keep capabilities, naming the node's user",
			keeper, cion, nil, "securebits"},
		{"a root helper whose securebits skip the fixup, naming the node's user",
			noFixup, cion, nil, "securebits"},
		{"a helper with no privilege sitting in root's group, no user named",
			inRootsGroup, nil, nil, "sits in it"},
		{"a helper with no privilege sitting in root's group, naming itself",
			inRootsGroup, &identity{uid: 1234, gid: 0}, nil, "root's group"},
		{"a helper with no privilege belonging to root's group, no user named",
			ofRootsGroup, nil, nil, "sits in it"},
		{"a helper with no privilege belonging to root's group, naming itself",
			ofRootsGroup, cion, nil, "sits in it"},
		{"a helper holding root by its effective user alone, naming the node's user",
			setuidRoot, cion,
			&syscall.Credential{Uid: 1234, Gid: 1234, Groups: []uint32{1234, 5678}}, ""},
		{"a helper with no privilege whose real user is root, no user named",
			realRoot, nil, nil, "real or saved user is root"},
		{"a helper with no privilege whose real user is root, naming itself",
			realRoot, cion, nil, "real or saved user is root"},
		{"a helper with no privilege whose saved user is root, naming itself",
			savedRoot, cion, nil, "real or saved user is root"},
		{"a helper with no privilege whose effective group is root's, no user named",
			effectiveRootsGroup, nil, nil, "sits in it"},
		{"a helper with no privilege whose saved group is root's, naming itself",
			savedRootsGroup, cion, nil, "sits in it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := start(tc.helper, tc.named)
			if tc.refused != "" {
				if err == nil || got != nil || !strings.Contains(err.Error(), tc.refused) {
					t.Errorf("start made %v, %v; want a refusal carrying %q", got, err, tc.refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("start refused: %v", err)
			}
			if diff := cmp.Diff(tc.made, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("the node's start (-want +got):\n%s", diff)
			}
		})
	}
}

// TestCredentials checks the reading the rule rests on: the user's identity
// comes from the user database as it is spelled, so a helper holding root
// starts the node as the user named with its group, and one holding no
// privilege with no user named leaves the node as itself. The users are of
// the test's own, so the reading holds whoever runs the test.
func TestCredentials(t *testing.T) {
	node := &user.User{Username: "cion", Uid: "1234", Gid: "1234"}
	// A helper holding root outright, root's ids being the zero value.
	got, err := credentials(privileges{caps: ^uint64(0)}, node)
	if err != nil {
		t.Fatal(err)
	}
	if got.Uid != 1234 || got.Gid != 1234 || !slices.Contains(got.Groups, 1234) {
		t.Errorf("a root helper starting the node as %s made %v; want user and group 1234 with its groups",
			node.Username, got)
	}
	plain := privileges{
		user: ids{1234, 1234, 1234}, group: ids{1234, 1234, 1234}, groups: []uint32{1234},
	}
	if got, err := credentials(plain, nil); err != nil || got != nil {
		t.Errorf("a helper with no privilege and no user named made %v, %v; want the node left as itself", got, err)
	}
}

// TestHeld checks the helper's privileges as the kernel accounts for them:
// the user ids, the group ids, the groups, and the securebits are the
// runner's own, each read from the kernel's account a second way — and this
// runner holds no capability, no keeping securebit, and nothing of root's,
// the state the start-of-the-node test needs, for a helper holding one
// refuses.
func TestHeld(t *testing.T) {
	got, err := held()
	if err != nil {
		t.Fatal(err)
	}
	// The ids are comparable as whole values, unexported fields and all.
	asIDs := cmpopts.EquateComparable(ids{})
	if diff := cmp.Diff(resIDs(t, syscall.SYS_GETRESUID), got.user, asIDs); diff != "" {
		t.Errorf("held() reads the user ids (-the kernel's +held):\n%s", diff)
	}
	if diff := cmp.Diff(resIDs(t, syscall.SYS_GETRESGID), got.group, asIDs); diff != "" {
		t.Errorf("held() reads the group ids (-the kernel's +held):\n%s", diff)
	}
	if len(got.groups) != len(mustGroups(t)) {
		t.Errorf("held() reads %d groups; the runner belongs to %d",
			len(got.groups), len(mustGroups(t)))
	}
	if bits, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetSecurebits, 0, 0); errno != 0 ||
		uint32(bits) != got.securebits {
		t.Errorf("held() reads securebits %x; the kernel's account says %x, %v",
			got.securebits, bits, errno)
	}
	if got.user.effective != 0 && (got.caps != 0 || got.securebits != 0 || got.user.holds(0) ||
		got.group.holds(0) || slices.Contains(got.groups, 0)) {
		t.Skip("the runner holds a privilege as a user other than root: the " +
			"helper refuses here, as it should")
	}
}

// resIDs reads the runner's user ids, or its group ids, as the kernel names
// them to the call given — getresuid or getresgid — for TestHeld's
// comparison.
func resIDs(t *testing.T, call uintptr) ids {
	t.Helper()
	var real, effective, saved int
	if _, _, errno := syscall.Syscall(call, uintptr(unsafe.Pointer(&real)),
		uintptr(unsafe.Pointer(&effective)), uintptr(unsafe.Pointer(&saved))); errno != 0 {
		t.Fatal(errno)
	}
	return ids{uint32(real), uint32(effective), uint32(saved)}
}

// mustGroups reads the runner's groups, for TestHeld's comparison.
func mustGroups(t *testing.T) []int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	return groups
}

// TestCapabilities checks the reading of the kernel's account on a fabricated
// one: the four sets a child would inherit are read and joined, and the
// bounding set — which grants nothing by itself — is not mistaken for them;
// a set that is no number refuses.
func TestCapabilities(t *testing.T) {
	status := "Name:\tcion\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n" +
		"CapInh:\t0000000000000001\nCapPrm:\t0000000000000002\nCapEff:\t0000000000000004\n" +
		"CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000008\nNoNewPrivs:\t0\n"
	caps, err := capabilities(status)
	if err != nil || caps != 0xf {
		t.Errorf("capabilities of a fabricated account = %x, %v; want the four sets joined, %x, "+
			"the bounding set apart", caps, err, uint64(0xf))
	}
	if _, err := capabilities("CapEff:\tnot a number\n"); err == nil {
		t.Error("a malformed set was read without error")
	}
}

// TestReadIDs checks the reading of the kernel's account on a fabricated
// one: under its name, the real, the effective, and the saved user ids or
// group ids are read and the filesystem one is not; an account naming fewer
// than three or no number, and one naming no such line refuse.
func TestReadIDs(t *testing.T) {
	status := "Name:\tcion\nUid:\t1000\t1001\t1002\t1003\nGid:\t10\t11\t12\t13\n"
	if got, err := readIDs(status, "Uid"); err != nil || got != (ids{1000, 1001, 1002}) {
		t.Errorf("readIDs of a fabricated account's users = %v, %v; want 1000, 1001, and 1002, "+
			"the filesystem one apart", got, err)
	}
	if got, err := readIDs(status, "Gid"); err != nil || got != (ids{10, 11, 12}) {
		t.Errorf("readIDs of a fabricated account's groups = %v, %v; want 10, 11, and 12", got, err)
	}
	for _, tc := range []struct{ name, status, refused string }{
		{"fewer than three ids named", "Uid:\t1000\t1001\n", "reading the helper's Uid"},
		{"an id that is no number", "Uid:\t1000\t1001\tzero\n", "reading the helper's Uid"},
		{"no such line", "Gid:\t0\t0\t0\n", "names none"},
	} {
		if _, err := readIDs(tc.status, "Uid"); err == nil || !strings.Contains(err.Error(), tc.refused) {
			t.Errorf("%s: readIDs returned %v, want a refusal carrying %q", tc.name, err, tc.refused)
		}
	}
}

// TestEnviron checks the node's environment: the helper's own throughout,
// with the node's home where a user is named — in place of the helper's,
// or added where the helper's has none — and the helper's where no user is.
func TestEnviron(t *testing.T) {
	// home reads a environment's home, "" where it has none; theRest is
	// the environment without any.
	home := func(env []string) string {
		for _, v := range env {
			if strings.HasPrefix(v, "HOME=") {
				return v
			}
		}
		return ""
	}
	theRest := func(env []string) []string {
		return slices.DeleteFunc(slices.Clone(env), func(v string) bool {
			return strings.HasPrefix(v, "HOME=")
		})
	}
	cion := &user.User{Username: "cion", Uid: "1234", Gid: "1234", HomeDir: "/home/cion"}
	t.Setenv("HOME", "/root")
	helper := os.Environ()

	if got := environ(Node{User: cion}); home(got) != "HOME=/home/cion" ||
		!slices.Equal(theRest(got), theRest(helper)) || len(got) != len(helper) {
		t.Errorf("with a user named, the home is %q and the rest of the environment differs by %d entries; "+
			"want the node's home in place of the helper's and nothing else changed", home(got), len(got)-len(helper))
	}
	if got := environ(Node{}); !slices.Equal(got, helper) {
		t.Errorf("with no user named, the environment changed: %v", got)
	}

	// A helper whose environment has no home: the node's is added.
	if err := os.Unsetenv("HOME"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Setenv("HOME", "/root") })
	if got := environ(Node{User: cion}); home(got) != "HOME=/home/cion" ||
		!slices.Equal(theRest(got), theRest(os.Environ())) || len(got) != len(os.Environ())+1 {
		t.Errorf("with a user named and no home to replace, the home is %q; want the node's home added alone", home(got))
	}
}

// TestCreateRefusesALongName checks the one refusal before any privilege is
// taken: an interface's name is fifteen letters at most.
func TestCreateRefusesALongName(t *testing.T) {
	if file, name, err := Create("0123456789abcdef"); err == nil ||
		!strings.Contains(err.Error(), "longer than fifteen letters") || file != nil || name != "" {
		t.Errorf("Create of a sixteen-letter name returned %v, %q, %v; want it refused before any interface is made", file, name, err)
	}
}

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
