//go:build linux

package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/fancl20/cion/pkg/apps/gateway/helper"
)

// TestLockPrivileges checks the helper's lock where the kernel keeps it: on
// the thread that takes it, read back by the kernel's own option, and on a
// child that thread starts — the lock being per thread, and a start handing
// a child the state of the thread that starts it. This goroutine is held to
// one thread from the lock to the start, as the gateway command holds its.
func TestLockPrivileges(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := lockPrivileges(); err != nil {
		t.Fatal(err)
	}
	if taken, _, errno := syscall.Syscall(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0); errno != 0 || taken != 1 {
		t.Errorf("the kernel accounts the thread's lock as %d, %v; want locked", taken, errno)
	}
	out, err := exec.Command("/bin/sh", "-c", "grep NoNewPrivs /proc/self/status").Output()
	if err != nil || !strings.Contains(string(out), "NoNewPrivs:\t1") {
		t.Errorf("a child started from the locked thread reads its own account as %q, %v; "+
			"want the lock inherited", strings.TrimSpace(string(out)), err)
	}
}

// threadID is the thread the calling goroutine runs on.
func threadID() int { return syscall.Gettid() }

// elsewhere carries the calling goroutine to another thread where it is free
// to go, and returns the thread it ran on before and after. With one P, a
// system call that outstays the scheduler's patience loses its thread's P
// to the next runnable goroutine — a spinner started before the call, still
// on the P at the return — and the caller resumes wherever that one yields,
// on another thread. A goroutine locked to its thread returns on it.
func elsewhere() (before, after int) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				runtime.Gosched()
			}
		}
	}()
	before = threadID()
	_ = syscall.Nanosleep(&syscall.Timespec{Nsec: 50_000_000}, nil)
	after = threadID()
	close(done)
	return before, after
}

// TestGatewayCommandKeepsTheLockToTheNode checks that the lock reaches the
// node. The command takes it as its first act and starts the node later from
// the same goroutine; the kernel keeps the lock per thread and a start hands
// a child the state of the thread that starts it, so the command holds that
// goroutine to one thread from the lock to the start. Between the two, the
// test moves a goroutine free to move to another thread, as the scheduler
// may, and the node's stand-in reads its own account.
func TestGatewayCommandKeepsTheLockToTheNode(t *testing.T) {
	var threads [2]int
	var account []byte
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})
	err = runGatewayCommandWith(t, []string{"--", "run", "local"}, gatewayHalves{
		lock: func() error {
			threads[0] = threadID()
			return lockPrivileges()
		},
		create: func(name string) (*os.File, string, error) {
			elsewhere()
			return reader, "made-" + name, nil
		},
		start: func(context.Context, string, *os.File, helper.Node, io.Writer, io.Writer) error {
			threads[1] = threadID()
			account, err = exec.Command("/bin/sh", "-c", "grep NoNewPrivs /proc/self/status").Output()
			return err
		},
	})
	if err != nil {
		t.Fatalf("the gateway command returned %v", err)
	}
	if threads[0] != threads[1] {
		t.Errorf("the command took the lock on thread %d and started the node on %d; "+
			"want one thread from the lock to the start", threads[0], threads[1])
	}
	if !strings.Contains(string(account), "NoNewPrivs:\t1") {
		t.Errorf("the node's stand-in reads its own account as %q; want the helper's lock inherited",
			strings.TrimSpace(string(account)))
	}
}
