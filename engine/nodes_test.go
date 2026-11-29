package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

type nodeFixture struct {
	selector *nodeSelector
	now      time.Time
	identity string
	delays   map[netip.Addr]time.Duration
	errors   map[netip.Addr]error
	calls    []nodeKey
}

func newNodeFixture() (*nodeFixture, plan) {
	p := plan{host: "cdn.test", port: "443", iface: "test-wired", kind: "domestic",
		ips: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}}
	f := &nodeFixture{selector: newNodeSelector(), now: time.Now(), identity: "network-a",
		delays: map[netip.Addr]time.Duration{p.ips[0]: 40 * time.Millisecond, p.ips[1]: 8 * time.Millisecond},
		errors: make(map[netip.Addr]error)}
	f.selector.now = func() time.Time { return f.now }
	f.selector.fingerprint = func(string) (string, error) { return f.identity, nil }
	f.selector.dial = func(_ context.Context, iface, address string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(address)
		ip := netip.MustParseAddr(host)
		f.calls = append(f.calls, nodeKey{host: host, port: port, iface: iface})
		f.now = f.now.Add(f.delays[ip])
		if err := f.errors[ip]; err != nil {
			return nil, err
		}
		client, peer := net.Pipe()
		peer.Close()
		return client, nil
	}
	return f, p
}

func (f *nodeFixture) connect(t *testing.T, p plan) dialMetrics {
	t.Helper()
	conn, metrics, err := f.selector.connect(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	return metrics
}

func (f *nodeFixture) learn(t *testing.T, p plan) {
	t.Helper()
	for range nodeExploreEvery + 1 {
		f.connect(t, p)
	}
}

func TestNodesLearnFromRequestsAndAdapt(t *testing.T) {
	f, p := newNodeFixture()
	original := slices.Clone(p.ips)
	for request := 1; request <= nodeExploreEvery+1; request++ {
		metrics := f.connect(t, p)
		if metrics.attempts != 1 || len(f.calls) != request {
			t.Fatal("selector added a background or parallel connection", metrics, f.calls)
		}
		if request == nodeExploreEvery && metrics.selection != "explore" {
			t.Fatal("unmeasured alternative was never sampled", metrics)
		}
		if request == nodeExploreEvery+1 && (metrics.selection != "latency" || metrics.connect != 8*time.Millisecond) {
			t.Fatal("measured faster node was not preferred", metrics)
		}
	}
	if !slices.Equal(p.ips, original) {
		t.Fatal("sorting mutated the resolver's answer slice")
	}
	// The incumbent becomes slow. Ordinary requests must eventually discover
	// the recovered alternative without a timer, a probe, or a manual reset.
	f.delays[p.ips[0]], f.delays[p.ips[1]] = 5*time.Millisecond, 100*time.Millisecond
	for range 3 * nodeExploreEvery {
		f.connect(t, p)
	}
	metrics := f.connect(t, p)
	if metrics.selection != "latency" || metrics.connect != 5*time.Millisecond {
		t.Fatal("selection stayed pinned after node performance changed", metrics)
	}
	for _, call := range f.calls {
		if call.iface != p.iface || call.port != p.port || !slices.Contains(p.ips, netip.MustParseAddr(call.host)) {
			t.Fatal("selection escaped the resolved plan", call)
		}
	}
}

func TestNodesFailureFallsBackAndRecovers(t *testing.T) {
	f, p := newNodeFixture()
	f.learn(t, p)
	f.errors[p.ips[1]] = errors.New("connection refused")
	metrics := f.connect(t, p)
	if metrics.attempts != 2 || metrics.connect != 40*time.Millisecond {
		t.Fatal("failed preferred node did not fall back", metrics)
	}
	before := len(f.calls)
	for range nodeExploreEvery {
		f.connect(t, p)
	}
	for _, call := range f.calls[before:] {
		if call.host != p.ips[0].String() {
			t.Fatal("recently failed node displaced a working candidate", call)
		}
	}
	delete(f.errors, p.ips[1])
	f.now = f.now.Add(nodeFailureDelay)
	for range nodeExploreEvery + 1 {
		f.connect(t, p)
	}
	if metrics := f.connect(t, p); metrics.selection != "latency" || metrics.connect != 8*time.Millisecond {
		t.Fatal("recovered faster node was not reconsidered", metrics)
	}
}

func TestNodesNeverSkipTheLastAvailableCandidate(t *testing.T) {
	f, p := newNodeFixture()
	for _, ip := range p.ips {
		f.errors[ip] = errors.New("unreachable")
	}
	for range 2 {
		_, metrics, err := f.selector.connect(context.Background(), p)
		if err == nil || metrics.attempts != len(p.ips) {
			t.Fatal("cooldown removed fallback candidates", metrics, err)
		}
	}
	delete(f.errors, p.ips[1])
	if metrics := f.connect(t, p); metrics.attempts != 2 || metrics.connect != 8*time.Millisecond {
		t.Fatal("working candidate was suppressed by a failure penalty", metrics)
	}
}

func TestNodesSeparateHostPortOutboundAndInterface(t *testing.T) {
	for _, field := range []string{"host", "port", "kind", "iface"} {
		t.Run(field, func(t *testing.T) {
			f, p := newNodeFixture()
			f.learn(t, p)
			other := p
			switch field {
			case "host":
				other.host = "other.test"
			case "port":
				other.port = "8443"
			case "kind":
				other.kind = "foreign"
			case "iface":
				other.iface = "test-wifi"
			}
			metrics := f.connect(t, other)
			if metrics.selection != "dns_order" || metrics.connect != 40*time.Millisecond {
				t.Fatal("timing history crossed a routing scope", other, metrics)
			}
			if f.calls[len(f.calls)-1].iface != other.iface {
				t.Fatal("outbound interface changed")
			}
		})
	}
}

func TestNodesUseOnlyCurrentDNSAnswers(t *testing.T) {
	f, p := newNodeFixture()
	f.learn(t, p)
	removed := p.ips[1]
	p.ips = []netip.Addr{p.ips[0], netip.MustParseAddr("192.0.2.3")}
	f.delays[p.ips[1]] = 12 * time.Millisecond
	before := len(f.calls)
	for range 2 * nodeExploreEvery {
		f.connect(t, p)
	}
	for _, call := range f.calls[before:] {
		if call.host == removed.String() {
			t.Fatal("an expired DNS answer was dialed", call)
		}
	}
	// A single-answer response must also invalidate the previous answer set.
	p.ips = p.ips[:1]
	f.connect(t, p)
	p.ips = append(slices.Clone(p.ips), removed)
	if metrics := f.connect(t, p); metrics.selection != "dns_order" || metrics.connect != 40*time.Millisecond {
		t.Fatal("removed address recovered stale timing history", metrics)
	}
}

func TestNodesExpireHistoryAndResetChangedNetworks(t *testing.T) {
	for _, change := range []string{"age", "network", "unavailable"} {
		t.Run(change, func(t *testing.T) {
			f, p := newNodeFixture()
			f.learn(t, p)
			switch change {
			case "age":
				f.now = f.now.Add(nodeHistoryTTL)
			case "network":
				f.identity = "network-b"
			case "unavailable":
				f.selector.fingerprint = func(string) (string, error) { return "", errors.New("link down") }
			}
			metrics := f.connect(t, p)
			if metrics.selection != "dns_order" || metrics.connect != 40*time.Millisecond {
				t.Fatal("stale network history was retained", metrics)
			}
		})
	}
}

func TestNodesDiscardLateObservationsAfterInvalidation(t *testing.T) {
	for _, change := range []string{"network", "dns", "eviction"} {
		t.Run(change, func(t *testing.T) {
			f, p := newNodeFixture()
			_, old, samples, _ := f.selector.order(p)
			switch change {
			case "network":
				f.identity = "network-b"
				f.selector.order(p)
			case "dns":
				changed := p
				changed.ips = []netip.Addr{p.ips[0], netip.MustParseAddr("192.0.2.3")}
				f.selector.order(changed)
			case "eviction":
				for index := range nodeMaxHosts {
					other := p
					other.host = fmt.Sprintf("%d.test", index)
					f.selector.order(other)
				}
			}
			f.selector.observe(old, p.ips[1], samples[p.ips[1]], f.now, time.Millisecond, nil)
			if metrics := f.connect(t, p); metrics.selection != "dns_order" || metrics.connect != 40*time.Millisecond {
				t.Fatal("late observation resurrected stale history", metrics)
			}
		})
	}
}

func TestNodesCancellationDoesNotPoisonHistory(t *testing.T) {
	f, p := newNodeFixture()
	f.learn(t, p)
	ctx, cancel := context.WithCancel(context.Background())
	savedDial := f.selector.dial
	f.selector.dial = func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return nil, context.Canceled
	}
	_, metrics, err := f.selector.connect(ctx, p)
	if !errors.Is(err, context.Canceled) || metrics.attempts != 1 {
		t.Fatal(metrics, err)
	}
	f.selector.dial = savedDial
	if metrics := f.connect(t, p); metrics.selection != "latency" || metrics.connect != 8*time.Millisecond {
		t.Fatal("client cancellation penalized a working node", metrics)
	}
	before := len(f.calls)
	if _, metrics, err := f.selector.connect(ctx, p); !errors.Is(err, context.Canceled) || metrics.attempts != 0 || len(f.calls) != before {
		t.Fatal("canceled request attempted a connection", metrics, err)
	}
}

func TestNodesIgnoreOlderAttemptsFinishingLate(t *testing.T) {
	f, p := newNodeFixture()
	_, history, samples, _ := f.selector.order(p)
	older := f.now
	f.now = f.now.Add(time.Second)
	f.selector.observe(history, p.ips[1], samples[p.ips[1]], f.now, 8*time.Millisecond, nil)
	f.now = f.now.Add(2 * time.Second)
	f.selector.observe(history, p.ips[1], samples[p.ips[1]], older, 3*time.Second, context.DeadlineExceeded)
	if metrics := f.connect(t, p); metrics.selection != "latency" || metrics.connect != 8*time.Millisecond {
		t.Fatal("an earlier timeout replaced a later successful measurement", metrics)
	}
}

func TestNodesBoundMemoryAndPreserveRecentlyUsedHistory(t *testing.T) {
	f, p := newNodeFixture()
	f.learn(t, p)
	for index := range nodeMaxHosts + 2 {
		other := p
		other.host = fmt.Sprintf("%d.test", index)
		f.selector.order(other)
		f.selector.order(p)
	}
	if len(f.selector.hosts) != nodeMaxHosts || f.selector.lru.Len() != nodeMaxHosts {
		t.Fatal("unbounded host history", len(f.selector.hosts), f.selector.lru.Len())
	}
	key := nodeKey{p.host, p.port, p.iface, p.kind}
	if history := f.selector.hosts[key]; history == nil || history.samples[p.ips[1]].rtt != 8*time.Millisecond {
		t.Fatal("recently used history was evicted")
	}
	p.ips = make([]netip.Addr, nodeMaxAddresses+1)
	for index := range p.ips {
		p.ips[index] = netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)})
	}
	ordered, history, _, reason := f.selector.order(p)
	if history != nil || reason != "dns_order" || !slices.Equal(ordered, p.ips) || f.selector.hosts[key] != nil {
		t.Fatal("oversized DNS set was truncated or retained")
	}
}

func TestNodesKeepPreferenceWithinTimingNoise(t *testing.T) {
	f, p := newNodeFixture()
	f.delays[p.ips[0]], f.delays[p.ips[1]] = 10*time.Millisecond, 9500*time.Microsecond
	f.learn(t, p)
	if f.calls[len(f.calls)-1].host != p.ips[0].String() {
		t.Fatal("sub-millisecond noise changed the incumbent")
	}
}

func TestNodesConcurrentLearning(t *testing.T) {
	s := newNodeSelector()
	s.fingerprint = func(string) (string, error) { return "stable", nil }
	s.dial = func(_ context.Context, iface, address string) (net.Conn, error) {
		if iface != "test-wired" {
			t.Error("unexpected interface", iface)
		}
		client, peer := net.Pipe()
		peer.Close()
		return client, nil
	}
	p := plan{host: "cdn.test", port: "443", iface: "test-wired", kind: "domestic",
		ips: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}}
	var requests sync.WaitGroup
	for range 24 {
		requests.Go(func() {
			for range 32 {
				conn, metrics, err := s.connect(context.Background(), p)
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
				if metrics.attempts != 1 {
					t.Error("extra connection attempt", metrics)
				}
			}
		})
	}
	requests.Wait()
	if len(s.hosts) != 1 || s.lru.Len() != 1 {
		t.Fatal("concurrent requests duplicated state")
	}
}

func TestAdaptiveCONNECTPreservesPolicyAndTunnel(t *testing.T) {
	e := fixtureEngine(t)
	f, _ := newNodeFixture()
	e.nodes.now, e.nodes.fingerprint = f.selector.now, f.selector.fingerprint
	echo := echoServer(t)
	slow, fast := netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("223.5.5.6")
	e.domestic = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{slow, fast, netip.MustParseAddr("1.1.1.1")}, nil
	}
	e.foreign = func(context.Context, string) ([]netip.Addr, error) {
		t.Error("domestic request queried the foreign resolver")
		return nil, errors.New("unexpected resolver")
	}
	e.nodes.dial = func(ctx context.Context, iface, address string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(address)
		if iface != e.config.Domestic.Interface || port != "443" || (host != slow.String() && host != fast.String()) {
			t.Error("optimized CONNECT escaped domestic policy", iface, address)
			return nil, errors.New("policy violation")
		}
		f.calls = append(f.calls, nodeKey{host: host, iface: iface, port: port})
		elapsed := 40 * time.Millisecond
		if host == fast.String() {
			elapsed = 8 * time.Millisecond
		}
		f.now = f.now.Add(elapsed)
		return (&net.Dialer{}).DialContext(ctx, "tcp4", echo.Addr().String())
	}
	address := proxyFixture(t, e)
	for range nodeExploreEvery + 1 {
		client, err := net.Dial("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		client.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(client, "CONNECT unlisted.test:443 HTTP/1.1\r\nHost: unlisted.test:443\r\n\r\ntls-through-tunnel")
		reader := bufio.NewReader(client)
		response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
		if err != nil || response.StatusCode != 200 {
			client.Close()
			t.Fatal(response, err)
		}
		body := make([]byte, len("tls-through-tunnel"))
		_, err = io.ReadFull(reader, body)
		client.Close()
		if err != nil || string(body) != "tls-through-tunnel" {
			t.Fatal("tunnel bytes changed", string(body), err)
		}
	}
	if len(f.calls) != nodeExploreEvery+1 || f.calls[len(f.calls)-1].host != fast.String() {
		t.Fatal("real CONNECT path did not learn the faster node", f.calls)
	}
}

func BenchmarkNodeSelection(b *testing.B) {
	for _, count := range []int{2, 16} {
		b.Run(fmt.Sprintf("addresses_%d", count), func(b *testing.B) {
			s := newNodeSelector()
			p := plan{host: "cdn.test", port: "443", iface: "lo0", kind: "domestic"}
			for index := range count {
				p.ips = append(p.ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(index + 1)}))
			}
			_, history, samples, _ := s.order(p)
			if history == nil {
				b.Fatal("loopback interface state unavailable")
			}
			for index, ip := range p.ips {
				s.observe(history, ip, samples[ip], time.Now(), time.Duration(index+1)*time.Millisecond, nil)
			}
			b.ReportAllocs()
			for b.Loop() {
				s.order(p)
			}
		})
	}
}
