//go:build !linux

package main

// lockPrivileges keeps the helper from gaining a privilege; the helper is
// offered on Linux alone, where its interface's making refuses first.
func lockPrivileges() error { return nil }
