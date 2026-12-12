//go:build !darwin

package netbind

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
)

func RoutingBootID() (string, error) { return "", errors.New("macOS routing table required") }

func FallbackBlocks() (FallbackRoutes, error) {
	return FallbackRoutes{}, errors.New("macOS routing table required")
}

func StaticPrefixes(Route) (map[netip.Prefix]bool, error) {
	return nil, errors.New("macOS routing table required")
}

func IPv4Fingerprint(string) (string, error) {
	return "", errors.New("macOS interface binding required")
}

func Control(string) func(context.Context, string, string, syscall.RawConn) error {
	return func(context.Context, string, string, syscall.RawConn) error {
		return errors.New("macOS interface binding required")
	}
}
