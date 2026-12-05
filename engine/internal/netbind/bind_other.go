//go:build !darwin

package netbind

import (
	"context"
	"errors"
	"syscall"
)

func FallbackBlocks() ([2]bool, error) { return [2]bool{}, errors.New("macOS routing table required") }

func Control(string) func(context.Context, string, string, syscall.RawConn) error {
	return func(context.Context, string, string, syscall.RawConn) error {
		return errors.New("macOS interface binding required")
	}
}
