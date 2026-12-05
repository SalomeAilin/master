package netbind

import (
	"errors"
	"slices"
	"strings"
)

// FallbackRoutes contains the exact unscoped reject route for each half of IPv4.
// A zero entry means that prefix has no such route.
type FallbackRoutes [2]Route

func LoopbackReject() Route { return Route{Gateway: "127.0.0.1", Interface: "lo0", Reject: true} }

func (b FallbackRoutes) BothOnLoopback() bool {
	return b[0] == LoopbackReject() && b[1] == LoopbackReject()
}

type Route struct {
	Gateway, Interface string
	Reject             bool
}

func (r Route) String() string { return r.Gateway + "/" + r.Interface }
func (r Route) Matches(other Route) bool {
	return !r.Reject && !other.Reject && r.Gateway != "" && r.Interface != "" && r.Gateway == other.Gateway && r.Interface == other.Interface
}

// ParseRoute requires the flags to distinguish a usable route from a rejection.
func ParseRoute(raw string) (Route, bool) {
	r, _, valid := parseLookup(raw)
	return r, valid
}

// A gateway must have a direct link route, or already be the kernel's
// selected next hop on this interface. A route via a different router fails.
func GatewayReachable(raw string, candidate, current Route) (bool, error) {
	r, viaRouter, valid := parseLookup(raw)
	if !valid {
		return false, errors.New("incomplete gateway route")
	}
	return !r.Reject && r.Interface == candidate.Interface && (!viaRouter || (current.Matches(candidate) && r.Matches(candidate))), nil
}

func parseLookup(raw string) (Route, bool, bool) {
	var r Route
	var validFlags, viaRouter bool
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "gateway":
			r.Gateway = value
		case "interface":
			r.Interface = value
		case "flags":
			flags := strings.FieldsFunc(strings.Trim(value, "<>"), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
			validFlags = len(flags) > 0 && strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">")
			r.Reject = slices.Contains(flags, "REJECT")
			viaRouter = slices.Contains(flags, "GATEWAY")
		}
	}
	if !validFlags || r.Interface == "" || (r.Reject || viaRouter) && r.Gateway == "" {
		return Route{}, false, false
	}
	return r, viaRouter, true
}
