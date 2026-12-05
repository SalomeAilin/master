package netbind

import (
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
	var r Route
	var validFlags, needsGateway bool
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
			needsGateway = r.Reject || slices.Contains(flags, "GATEWAY")
		}
	}
	if !validFlags || r.Interface == "" || needsGateway && r.Gateway == "" {
		return Route{}, false
	}
	return r, true
}
