//go:build !rustproxy

package main

import "os"

func proxyMain() int {
	return exitCode(command(os.Args[1:]))
}
