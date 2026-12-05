package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"network-owned-engine/internal/runtimecheck"
)

func TestProductionPIDUsesOnlyNamedLaunchdJob(t *testing.T) {
	const target = "410"
	bin := runtimecheck.Production.Binary
	good := "state = running\nprogram = " + bin + "\npid = " + target + "\narguments = {\n" + bin + "\nrun\n-c\n" + runtimecheck.Production.Config + "\n}\n"
	for _, raw := range []string{good, strings.Replace(good, "state = running", "state = waiting", 1), strings.Replace(good, "program = "+bin, "program = /elsewhere", 1), strings.Replace(good, "\nrun\n", "\nworker\n", 1), strings.Replace(good, runtimecheck.Production.Config, "/dev/fd/3", 1)} {
		pid, err := productionPID(func(args ...string) (string, error) {
			if !slices.Equal(args, []string{"/bin/launchctl", "print", runtimecheck.ProxyLabel}) {
				t.Fatal("queried processes outside the production job", args)
			}
			return raw, nil
		})
		if raw == good && (err != nil || pid != target) || raw != good && err == nil {
			t.Fatal(raw, pid, err)
		}
	}
}

func TestSocketAttributionRequiresMatchingCurrentRequestLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	now := time.Now().UTC()
	const target = "test.example:443"
	const source = "192.0.2.1:50000"
	const destination = "203.0.113.9:443"
	const socket = source + "->" + destination
	sample := func() probeResult {
		r := probeResult{NewSockets: []string{socket}}
		decisions, exact := logDecisions(path, 43210, target, now)
		r.correlate(decisions, exact)
		return r
	}
	if r := sample(); r.Attribution == "unique" {
		t.Fatal("unreadable log", r)
	}
	for _, variant := range []string{"correct", "wrong host", "old incoming", "missing incoming", "wrong id", "different socket", "no log ID"} {
		when := now
		if variant == "old incoming" {
			when = now.Add(-time.Second)
		}
		host := target
		if variant == "wrong host" {
			host = "other.example:443"
		}
		var id any = 7
		if variant == "no log ID" {
			id = nil
		}
		connectedID := id
		if variant == "wrong id" {
			connectedID = 9
		}
		remote := destination
		if variant == "different socket" {
			remote = "203.0.113.11:443"
		}
		events := []map[string]any{{"time": when, "event": "incoming", "from": "127.0.0.1:43210", "id": id}, {"time": now, "event": "route", "target": host, "id": id}, {"time": now, "event": "connected", "id": connectedID, "source": source, "destination": remote}}
		if variant == "missing incoming" {
			events = events[1:]
		}
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if err := json.NewEncoder(file).Encode(ev); err != nil {
				t.Fatal(err)
			}
		}
		if err = file.Close(); err != nil {
			t.Fatal(err)
		}
		r := sample()
		if (r.Attribution == "unique") != (variant == "correct") {
			t.Fatal(variant, r)
		}
	}
}
