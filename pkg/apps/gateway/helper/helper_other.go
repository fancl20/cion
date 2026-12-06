//go:build !linux

package helper

import (
	"context"
	"errors"
	"io"
	"os"
	"os/user"
)

// errOffered names where the helper is offered: on Linux alone, the one
// system whose kernel a site's packets are split in.
var errOffered = errors.New("the helper is offered on Linux alone")

// Node is the node the helper starts; offered on Linux alone.
type Node struct {
	Args []string
	User *user.User
}

// Create opens the intake; offered on Linux alone.
func Create(string) (*os.File, string, error) {
	return nil, "", errOffered
}

// Run starts the node with the intake's descriptor inherited; offered on
// Linux alone.
func Run(context.Context, string, *os.File, Node, io.Writer, io.Writer) error {
	return errOffered
}
