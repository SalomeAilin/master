//go:build rustproxy && darwin && cgo

package main

/*
#cgo LDFLAGS: -lnetwork_proxy -framework CoreFoundation -framework Security -framework SystemConfiguration -liconv
int network_proxy_main(int stop_fd);
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// Rust owns the listener and every connection. The cancellation pipe lets
// the Go runtime keep its signal handlers without polling across the ABI.
func proxyMain() int {
	read, write, err := os.Pipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer read.Close()
	defer write.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cancel := context.AfterFunc(ctx, func() { write.Close() })
	defer cancel()
	return int(C.network_proxy_main(C.int(read.Fd())))
}
