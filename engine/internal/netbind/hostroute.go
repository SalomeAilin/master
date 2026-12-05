package netbind

import (
	"errors"
	"fmt"
	"strings"

	"network-owned-engine/internal/runtimecheck"
)

func LookupRoute(run func(...string) (string, error), target string) (Route, error) {
	out, err := run("/sbin/route", "-n", "get", target)
	if err != nil {
		return Route{}, fmt.Errorf("read route for %s: %w", target, err)
	}
	r, complete := ParseRoute(out)
	if !complete || (target == "default" && r.Gateway == "") {
		return Route{}, fmt.Errorf("incomplete route for %s", target)
	}
	return r, nil
}

func routeReply(err error, suffix string) bool {
	var ce *runtimecheck.CommandError
	return errors.As(err, &ce) && ce.Code == 1 && strings.HasSuffix(strings.TrimSpace(ce.Output), ": "+suffix)
}

func RouteAbsent(err error) bool {
	return routeReply(err, "not in table") || routeReply(err, "No such process")
}

// Install a more specific route first. An existing host entry can be changed
// in place, so a failed replacement never requires dropping the old entry.
func EnsureHostRoute(run func(...string) (string, error), ip string, want Route) (bool, error) {
	before, err := LookupRoute(run, ip)
	if err != nil && !RouteAbsent(err) {
		return false, err
	}
	if before.Matches(want) {
		return false, nil
	}
	_, addErr := run("/sbin/route", "-n", "add", "-host", ip, want.Gateway, "-ifp", want.Interface)
	after, err := LookupRoute(run, ip)
	if err == nil && after.Matches(want) {
		return true, nil
	}
	if err == nil && after == before && routeReply(addErr, "File exists") {
		_, addErr = run("/sbin/route", "-n", "change", "-host", ip, want.Gateway, "-ifp", want.Interface)
		after, err = LookupRoute(run, ip)
		if err == nil && after.Matches(want) {
			return true, nil
		}
	}
	return false, errors.Join(fmt.Errorf("host route for %s did not reach %s", ip, want), addErr, err)
}
