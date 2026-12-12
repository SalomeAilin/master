package dnsobserver

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"

	"network-owned-engine/internal/healthcheck"
	"network-owned-engine/internal/netbind"
	"network-owned-engine/internal/runtimecheck"
)

// CommandFunc runs a program and returns its output and exit status. Its error
// is reserved for a program that could not start or did not finish in time; a
// non-zero exit status alone is not an error.
type CommandFunc func(timeout time.Duration, name string, args ...string) (stdout, stderr string, code int, err error)

// RunCommand is the production CommandFunc.
func RunCommand(timeout time.Duration, name string, args ...string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, name, args...)
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	if ctx.Err() != nil {
		return stdout.String(), stderr.String(), -1, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return stdout.String(), stderr.String(), exit.ExitCode(), nil
	}
	return stdout.String(), stderr.String(), 0, err
}

// Router binds authorized addresses to the Ethernet gateway with host routes.
type Router struct {
	LockBindings func() (func(), error)
	Policy       interface{ Allowed(string) bool }
	Command      CommandFunc
	Log          *Logger
	Gateway      string
	Interface    string
}

// Bind enforces the address policy before any route lookup or change.
func (r *Router) Bind(domain, ip string) {
	if r.LockBindings != nil {
		unlock, err := r.LockBindings()
		if err != nil {
			if !errors.Is(err, healthcheck.ErrBusy) {
				r.Log.Error("DNS route lock failed: %v", err)
			}
			return
		}
		defer unlock()
	}
	if !r.Policy.Allowed(ip) {
		return
	}
	changed, err := netbind.EnsureHostRoute(r.run, ip, netbind.Route{Gateway: r.Gateway, Interface: r.Interface})
	if err != nil {
		r.Log.Error("route bind failed domain=%s ip=%s error=%v", domain, ip, err)
	} else if changed {
		r.Log.Info("route bound domain=%s ip=%s", domain, ip)
	}
}

func (r *Router) run(args ...string) (string, error) {
	stdout, stderr, code, err := r.Command(time.Second, args[0], args[1:]...)
	if err == nil && code != 0 {
		err = &runtimecheck.CommandError{Args: args, Code: code, Output: stdout + stderr}
	}
	return stdout, err
}
