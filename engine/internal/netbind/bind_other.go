//go:build !darwin

package netbind

import (
	"context"
	"errors"
	"syscall"
)

func RoutingBootID() (string, error) { return "", errors.New("macOS routing table required") }

func FallbackBlocks() (FallbackRoutes, error) {
	return FallbackRoutes{}, errors.New("macOS routing table required")
}

func Control(string) func(context.Context, string, string, syscall.RawConn) error {
	return func(context.Context, string, string, syscall.RawConn) error {
		return errors.New("macOS interface binding required")
	}
}
