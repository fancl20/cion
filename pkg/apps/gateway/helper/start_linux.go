//go:build linux

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/fancl20/cion/pkg/apps/gateway/intake"
)

// Node is the node the helper starts.
type Node struct {
	// Args is the node's command line after the binary's own name, passed on
	// verbatim: the role it runs and the node's arguments.
	Args []string
	// User is the user the node runs as; nil leaves it the helper's own,
	// where the helper holds no privilege to choose.
	User *user.User
}

// Run starts the node: the binary at self with the node's command line and
// the intake's descriptor inherited where the node's own argument, the one
// the helper appends, names it — as the node's user, never as root. It
// takes the helper's environment, its home its own where a user is named.
// A start hands the node the state of the thread that makes it — a lock
// against gaining a privilege among it, which the kernel keeps per thread —
// so the caller that takes such a lock takes it on this goroutine's thread
// and keeps the goroutine there to the start. It returns when the node
// ends, with how: a node that fails hands its exit status back. A command
// line naming the descriptor already refuses, the helper's being to name.
// The node's output goes to out and to errw, and the helper's orderly end
// stops the node; a helper killed outright leaves the node serving, as any
// supervisor's crash would, the service manager's taking both with it.
func Run(ctx context.Context, self string, device *os.File, node Node, out, errw io.Writer) error {
	if len(node.Args) == 0 {
		return errors.New("no command line to start the node with")
	}
	if slices.ContainsFunc(node.Args, namesDescriptor) {
		return fmt.Errorf("the node's command line names %s already: "+
			"the helper names the intake's descriptor for the node", intake.DescriptorFlag)
	}
	helper, err := held()
	if err != nil {
		return err
	}
	credential, err := credentials(helper, node.User)
	if err != nil {
		return err
	}
	descriptor, err := descriptorOf(device)
	if err != nil {
		return fmt.Errorf("the intake's descriptor: %w", err)
	}
	// The intake's descriptor is all the node takes: every other the helper
	// was started with stays the helper's.
	if err := sealDescriptors(descriptor); err != nil {
		return err
	}
	cmd := exec.Command(self, node.Args...)
	// The node's command line stands as given; the descriptor's argument
	// follows it, last.
	cmd.Args = append(cmd.Args, intake.DescriptorFlag+"="+strconv.Itoa(intake.Descriptor))
	cmd.Env = environ(node)
	cmd.ExtraFiles = []*os.File{device}
	cmd.Stdout, cmd.Stderr = out, errw
	if credential != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting the node: %w", err)
	}
	// The helper is the node's supervisor: told to stop, it stops the node
	// too, so the two end together.
	go func() {
		<-ctx.Done()
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}()
	return cmd.Wait()
}

// sealDescriptors marks every descriptor the helper holds but the intake's
// to close on the node's start, so the node inherits that one alone: a
// descriptor the helper's own starter handed over without the mark would
// otherwise be the node's too.
func sealDescriptors(keep int) error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("reading the helper's descriptors: %w", err)
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if fd == keep {
			continue
		}
		_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd),
			syscall.F_SETFD, syscall.FD_CLOEXEC)
		// A descriptor that closed while the directory was read — the
		// directory's own among them — is nothing to mark.
		if errno != 0 && errno != syscall.EBADF {
			return fmt.Errorf("keeping descriptor %d from the node: %w", fd, errno)
		}
	}
	return nil
}

// descriptorOf reads the file's descriptor without touching how it blocks.
func descriptorOf(file *os.File) (int, error) {
	raw, err := file.SyscallConn()
	if err != nil {
		return -1, err
	}
	descriptor := -1
	err = raw.Control(func(fd uintptr) { descriptor = int(fd) })
	return descriptor, err
}

// environ is the node's environment: the helper's own, with the home of the
// node's user where a user is named — the node runs as that user, and its
// home is not the helper's.
func environ(node Node) []string {
	env := os.Environ()
	if node.User == nil || node.User.HomeDir == "" {
		return env
	}
	home := "HOME=" + node.User.HomeDir
	if i := slices.IndexFunc(env, func(v string) bool { return strings.HasPrefix(v, "HOME=") }); i >= 0 {
		return slices.Replace(env, i, i+1, home)
	}
	return append(env, home)
}

// namesDescriptor reports whether an argument is the node's naming of the
// intake's descriptor.
func namesDescriptor(arg string) bool {
	return arg == intake.DescriptorFlag || strings.HasPrefix(arg, intake.DescriptorFlag+"=")
}

// privileges are what the helper holds, as the node would come to hold it:
// its user ids and its group ids as the kernel keeps the three of each —
// the real, the effective, and the saved — the groups it belongs to beside,
// the capabilities Linux hands a process's children on a start — effective,
// permitted, inheritable, and ambient — unless the start takes them from
// it, and the securebits that decide whether a change of user takes them
// from it.
type privileges struct {
	user, group ids
	groups      []uint32
	caps        uint64
	// securebits are the kernel's securebits of the process; the ones that
	// keep capabilities through a change of user are what matters.
	securebits uint32
}

// ids are a process's user ids, or its group ids, as the kernel keeps them:
// the real, the effective, and the saved. A process takes any of the three
// back as its effective one without a privilege, so a child handed all
// three can return to whichever of them it was.
type ids struct {
	real, effective, saved uint32
}

// holds reports whether id is one of the three.
func (i ids) holds(id uint32) bool {
	return i.real == id || i.effective == id || i.saved == id
}

// The securebits that keep a process's capabilities through a change of user
// (linux/securebits.h's SECBIT_NO_SETUID_FIXUP and SECBIT_KEEP_CAPS), and the
// kernel's prctl option that reads them (PR_GET_SECUREBITS); the standard
// library's syscall package names neither.
const (
	securebitNoSetuidFixup = 1 << 0
	securebitKeepCaps      = 1 << 2
	prGetSecurebits        = 27
)

// held reads the helper's privileges from the kernel's own account of it.
func held() (privileges, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return privileges{}, fmt.Errorf("reading the helper's privileges: %w", err)
	}
	caps, err := capabilities(string(status))
	if err != nil {
		return privileges{}, err
	}
	groups, err := os.Getgroups()
	if err != nil {
		return privileges{}, fmt.Errorf("reading the helper's groups: %w", err)
	}
	held := make([]uint32, 0, len(groups))
	for _, group := range groups {
		held = append(held, uint32(group))
	}
	// The kernel's account lists the helper's users and its groups three
	// times over: the real, the effective, and the saved.
	user, err := readIDs(string(status), "Uid")
	if err != nil {
		return privileges{}, err
	}
	group, err := readIDs(string(status), "Gid")
	if err != nil {
		return privileges{}, err
	}
	securebits, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetSecurebits, 0, 0)
	if errno != 0 {
		return privileges{}, fmt.Errorf("reading the helper's securebits: %w", errno)
	}
	return privileges{
		user: user, group: group, groups: held,
		caps: caps, securebits: uint32(securebits),
	}, nil
}

// readIDs reads from the kernel's account of a process the user ids or the
// group ids it lists under the name given, `Uid` or `Gid`: the real, the
// effective, and the saved, the filesystem one apart.
func readIDs(status, name string) (ids, error) {
	for line := range strings.Lines(status) {
		key, value, _ := strings.Cut(line, ":")
		if key != name {
			continue
		}
		var read ids
		if _, err := fmt.Sscanf(value, "%d %d %d", &read.real, &read.effective, &read.saved); err != nil {
			return ids{}, fmt.Errorf("reading the helper's %s: %w", name, err)
		}
		return read, nil
	}
	return ids{}, fmt.Errorf("reading the helper's %s: the kernel's account names none", name)
}

// capabilities reads from the kernel's account of a process the capabilities
// its children would inherit on a start — effective, permitted,
// inheritable, and ambient — as one set.
func capabilities(status string) (uint64, error) {
	var caps uint64
	for line := range strings.Lines(status) {
		name, value, _ := strings.Cut(line, ":")
		switch name {
		case "CapEff", "CapPrm", "CapInh", "CapAmb":
			set, err := strconv.ParseUint(strings.TrimSpace(value), 16, 64)
			if err != nil {
				return 0, fmt.Errorf("reading the helper's %s: %w", name, err)
			}
			caps |= set
		}
	}
	return caps, nil
}

// identity is a user as the user database spells it: its id, its group,
// and the groups it belongs to beside.
type identity struct {
	uid, gid uint32
	groups   []uint32
}

// credentials is what the node starts as: the rule applied to the privileges
// the helper holds and the user named, nil where none is, the user's
// identity read from the user database.
func credentials(helper privileges, node *user.User) (*syscall.Credential, error) {
	if node == nil {
		return start(helper, nil)
	}
	uid, gid, err := idsOf(node)
	if err != nil {
		return nil, err
	}
	spelled, err := node.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("the node's user %s: %w", node.Username, err)
	}
	groups := make([]uint32, 0, len(spelled))
	for _, group := range spelled {
		id, err := idOf(group)
		if err != nil {
			return nil, fmt.Errorf("the node's user %s: %w", node.Username, err)
		}
		groups = append(groups, *id)
	}
	return start(helper, &identity{uid: *uid, gid: *gid, groups: groups})
}

// start is what the node starts as, read for the privileges the helper holds
// and the identity named. The node never runs as root, never in root's
// group, and never holds a capability: root is no user to name it and
// root's group no group to put it in, whoever the helper is, and a helper
// that is not root yet holds a capability refuses, for Linux would hand the
// node what the helper holds, and only root's start takes it from the node.
// A helper holding root names the node's user and makes the node that user,
// its groups beside — unless its launcher kept its capabilities through
// that change, which refuses too; the start takes the node every capability
// the helper holds but its inheritable set, which follows the node and
// raises nothing there under the lock against gaining a privilege. One
// holding no privilege at all leaves the node as itself, its users, its
// groups, and the groups it belongs to as the kernel has them, for changing
// a user or its groups is root's; so none of those is root's — the real and
// the saved beside the effective, for a process returns to either without a
// privilege.
func start(helper privileges, named *identity) (*syscall.Credential, error) {
	if helper.user.effective != 0 && helper.caps != 0 {
		return nil, errors.New("the helper holds capabilities as a user other than root, " +
			"and the node would inherit them: run the helper as root, and name " +
			"the node's user with --node-user")
	}
	if helper.user.effective == 0 &&
		helper.securebits&(securebitNoSetuidFixup|securebitKeepCaps) != 0 {
		return nil, errors.New("the helper's securebits keep capabilities through a " +
			"change of user, and the node would keep the helper's: run the helper " +
			"with the default securebits")
	}
	if named == nil {
		if helper.user.effective == 0 {
			return nil, errors.New("the helper holds root: name the user the node " +
				"runs as, with --node-user")
		}
		return asTheHelper(helper)
	}
	if named.uid == 0 {
		return nil, errors.New("the node never runs as root: name another " +
			"user, with --node-user")
	}
	if named.gid == 0 || slices.Contains(named.groups, 0) {
		return nil, errors.New("the node never runs in root's group: name a user " +
			"of another group, with --node-user")
	}
	if helper.user.effective != 0 {
		if helper.user.effective != named.uid {
			return nil, fmt.Errorf("the helper runs as user %d and cannot start the node "+
				"as user %d: root alone changes the user", helper.user.effective, named.uid)
		}
		return asTheHelper(helper)
	}
	return &syscall.Credential{
		Uid: named.uid, Gid: named.gid,
		Groups: slices.Clone(named.groups),
	}, nil
}

// asTheHelper leaves the node as the helper itself, where the helper holds no
// privilege to make it another: sound only while nothing the helper is
// belongs to root — no group it holds or belongs to, as the kernel has them
// rather than as the user database spells them, and no user it may return
// to.
func asTheHelper(helper privileges) (*syscall.Credential, error) {
	if helper.group.holds(0) || slices.Contains(helper.groups, 0) {
		return nil, errors.New("the node never runs in root's group, and the helper " +
			"sits in it: run the helper under a user of another group")
	}
	if helper.user.holds(0) {
		return nil, errors.New("the node never runs as root, and the helper's real or " +
			"saved user is root though it runs as another, which the node could return " +
			"to without a privilege: run the helper as root and name the node's user, " +
			"or as that other user outright")
	}
	return nil, nil
}

// idsOf reads the user's and the group's ids.
func idsOf(node *user.User) (uid, gid *uint32, err error) {
	if uid, err = idOf(node.Uid); err != nil {
		return nil, nil, fmt.Errorf("the node's user %s: %w", node.Username, err)
	}
	if gid, err = idOf(node.Gid); err != nil {
		return nil, nil, fmt.Errorf("the node's user %s: %w", node.Username, err)
	}
	return uid, gid, nil
}

// idOf reads an id as the user database spells it.
func idOf(spelled string) (*uint32, error) {
	id, err := strconv.ParseUint(spelled, 10, 32)
	if err != nil {
		return nil, err
	}
	value := uint32(id)
	return &value, nil
}
