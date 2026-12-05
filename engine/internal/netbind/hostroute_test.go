package netbind

import (
	"errors"
	"slices"
	"testing"

	"network-owned-engine/internal/runtimecheck"
)

func TestEnsureHostRoutePreservesExistingEntry(t *testing.T) {
	for _, scenario := range []string{"conflict", "change failed", "add failed", "other writer", "confirmed absence"} {
		t.Run(scenario, func(t *testing.T) {
			const ip = "203.0.113.8"
			const original = "gateway: 203.0.113.1\ninterface: wifi-test\nflags: <UP,GATEWAY,HOST>\n"
			const wired = "gateway: 198.51.100.1\ninterface: wired-test\nflags: <UP,GATEWAY,HOST>\n"
			entry := original
			var ops []string
			run := func(args ...string) (string, error) {
				op := args[2]
				ops = append(ops, op)
				switch op {
				case "get":
					if scenario == "confirmed absence" && len(ops) == 1 {
						return "", &runtimecheck.CommandError{Code: 1, Output: "route: not in table"}
					}
					return entry, nil
				case "add":
					switch scenario {
					case "confirmed absence":
						entry = wired
						return "", nil
					case "add failed":
						return "", errors.New("interface unavailable")
					case "other writer":
						entry = wired
					}
					return "", &runtimecheck.CommandError{Code: 1, Output: "route: writing to routing socket: File exists"}
				case "change":
					if scenario == "change failed" {
						return "", errors.New("interface unavailable")
					}
					entry = wired
					return "", nil
				default:
					t.Fatal("unexpected mutation", args)
					return "", nil
				}
			}
			changed, err := EnsureHostRoute(run, ip, Route{Gateway: "198.51.100.1", Interface: "wired-test"})
			wantSuccess := scenario != "change failed" && scenario != "add failed"
			if changed != wantSuccess || (err == nil) != wantSuccess || (entry == wired) != wantSuccess {
				t.Fatal(changed, err, ops, entry)
			}
			if slices.Contains(ops, "change") != (scenario == "change failed" || scenario == "conflict") {
				t.Fatal(ops)
			}
		})
	}
}
