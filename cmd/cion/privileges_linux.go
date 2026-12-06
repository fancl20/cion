//go:build linux

package main

import (
	"fmt"
	"syscall"
)

// prSetNoNewPrivs and prGetNoNewPrivs are the kernel's prctl options that
// set a thread's lock against ever gaining a privilege and read it back
// (linux/prctl.h's PR_SET_NO_NEW_PRIVS and PR_GET_NO_NEW_PRIVS), which the
// standard library's syscall package does not name.
const (
	prSetNoNewPrivs = 38
	prGetNoNewPrivs = 39
)

// lockPrivileges keeps the helper from ever gaining a privilege, and the
// node it starts with it: a child inherits the lock across a start, so no
// program the node runs can raise it, a binary carrying file capabilities
// among them. What the helper already holds it keeps, and makes the intake
// with; what it hands the node is the start's to decide, and the helper's
// package refuses a start that would hand it a capability.
//
// The kernel keeps the lock per thread, and a start hands a child the state
// of the thread that starts it: the caller holds its goroutine to one
// thread from the lock to the start, for a free goroutine takes the lock on
// one thread and may start the node on another.
func lockPrivileges() error {
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL,
		prSetNoNewPrivs, 1, 0); errno != 0 {
		return fmt.Errorf("keeping the helper from gaining a privilege: %w", errno)
	}
	return nil
}
