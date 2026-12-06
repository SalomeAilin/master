package main

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"network-owned-engine/internal/netbind"
)

const (
	nodeHistoryTTL   = 5 * time.Minute
	nodeMaxHosts     = 1024
	nodeMaxAddresses = 64
	nodeExploreEvery = 8
	nodeFailureDelay = 30 * time.Second
	nodeFailureMax   = 2 * time.Minute
)

type dialMetrics struct {
	connect, total time.Duration
	attempts       int
	selection      string
}

type nodeKey struct {
	host, port, iface, kind string
}

type nodeSample struct {
	rtt        time.Duration
	measured   time.Time
	started    time.Time
	retryAfter time.Time
	failures   int
}

type nodeHistory struct {
	key       nodeKey
	samples   map[netip.Addr]*nodeSample
	preferred netip.Addr
	requests  uint64
	used      time.Time
	element   *list.Element
}

type nodeSelector struct {
	mu          sync.Mutex
	hosts       map[nodeKey]*nodeHistory
	lru         list.List
	networks    map[string]string
	dial        func(context.Context, string, string) (net.Conn, error)
	now         func() time.Time
	fingerprint func(string) (string, error)
}

func newNodeSelector() *nodeSelector {
	return &nodeSelector{hosts: make(map[nodeKey]*nodeHistory), networks: make(map[string]string),
		dial: interfaceDial, now: time.Now, fingerprint: interfaceFingerprint}
}

// Selection starts after resolve has fixed the outbound and validated its DNS
// answers. It only reorders those answers; every attempt retains that interface.
func (s *nodeSelector) connect(ctx context.Context, p plan) (net.Conn, dialMetrics, error) {
	started := s.now()
	metrics := dialMetrics{selection: "dns_order"}
	if err := ctx.Err(); err != nil {
		return nil, metrics, err
	}
	ordered, history, samples, reason := s.order(p)
	metrics.selection = reason
	conn, err := dialMeasured(ctx, s.dial, p.iface, ordered, p.port, s.now,
		func(ip netip.Addr, started time.Time, elapsed time.Duration, err error, usable bool) {
			metrics.attempts++
			metrics.connect = elapsed
			if usable && history != nil {
				s.observe(history, ip, samples[ip], started, elapsed, err)
			}
		})
	metrics.total = max(s.now().Sub(started), 0)
	return conn, metrics, err
}

func (s *nodeSelector) order(p plan) ([]netip.Addr, *nodeHistory, map[netip.Addr]*nodeSample, string) {
	if len(p.ips) < 2 || len(p.ips) > nodeMaxAddresses {
		s.mu.Lock()
		if history := s.hosts[nodeKey{p.host, p.port, p.iface, p.kind}]; history != nil {
			s.remove(history)
		}
		s.mu.Unlock()
		return p.ips, nil, nil, "dns_order"
	}
	ordered := slices.Clone(p.ips)
	identity, err := s.fingerprint(p.iface)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || s.networks[p.iface] != identity {
		for key, history := range s.hosts {
			if key.iface == p.iface {
				s.remove(history)
			}
		}
		if err != nil {
			delete(s.networks, p.iface)
			return ordered, nil, nil, "dns_order"
		}
		s.networks[p.iface] = identity
	}
	key := nodeKey{p.host, p.port, p.iface, p.kind}
	history := s.hosts[key]
	if history != nil && now.Sub(history.used) >= nodeHistoryTTL {
		s.remove(history)
		history = nil
	}
	if history == nil {
		for len(s.hosts) >= nodeMaxHosts {
			s.remove(s.lru.Back().Value.(*nodeHistory))
		}
		history = &nodeHistory{key: key, samples: make(map[netip.Addr]*nodeSample)}
		history.element = s.lru.PushFront(history)
		s.hosts[key] = history
	}
	s.lru.MoveToFront(history.element)
	history.used = now
	history.requests++
	samples := make(map[netip.Addr]*nodeSample, len(ordered))
	for _, ip := range ordered {
		sample := history.samples[ip]
		if sample == nil || (!sample.measured.IsZero() && now.Sub(sample.measured) >= nodeHistoryTTL) {
			sample = &nodeSample{}
		}
		samples[ip] = sample
	}
	// Drop disappeared answers, including their failure penalties. An in-flight
	// connection cannot put an old answer back after the current DNS set changes.
	history.samples = samples
	class := func(ip netip.Addr) int {
		sample := samples[ip]
		if now.Before(sample.retryAfter) {
			return 2
		}
		if sample.rtt > 0 {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(ordered, func(a, b netip.Addr) int {
		if delta := class(a) - class(b); delta != 0 {
			return delta
		}
		if class(a) == 0 {
			if samples[a].rtt < samples[b].rtt {
				return -1
			}
			if samples[a].rtt > samples[b].rtt {
				return 1
			}
		}
		return 0
	})
	reason := "dns_order"
	if !slices.Equal(ordered, p.ips) {
		reason = "failure_backoff"
	}
	if class(ordered[0]) == 0 {
		reason = "latency"
		if preferred, ok := samples[history.preferred]; ok && class(history.preferred) == 0 {
			// Keep the incumbent when differences are within ordinary timing noise.
			margin := max(time.Millisecond, preferred.rtt/10)
			if preferred.rtt-samples[ordered[0]].rtt <= margin {
				moveNodeFirst(ordered, history.preferred)
			}
		}
		history.preferred = ordered[0]
	}
	if history.requests%nodeExploreEvery == 0 {
		candidate := netip.Addr{}
		for _, ip := range ordered[1:] {
			if class(ip) == 2 {
				continue
			}
			if !candidate.IsValid() || samples[ip].measured.Before(samples[candidate].measured) {
				candidate = ip
			}
		}
		if candidate.IsValid() {
			moveNodeFirst(ordered, candidate)
			reason = "explore"
		}
	}
	return ordered, history, samples, reason
}

func moveNodeFirst(ips []netip.Addr, ip netip.Addr) {
	if index := slices.Index(ips, ip); index > 0 {
		copy(ips[1:index+1], ips[:index])
		ips[0] = ip
	}
}

func (s *nodeSelector) observe(history *nodeHistory, ip netip.Addr, sample *nodeSample, started time.Time, elapsed time.Duration, err error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hosts[history.key] != history || sample == nil || history.samples[ip] != sample || started.Before(sample.started) {
		return
	}
	// An earlier connection's late timeout must not overwrite a newer success.
	sample.measured, sample.started = now, started
	if err != nil {
		sample.rtt = 0
		sample.failures = min(sample.failures+1, 3)
		delay := min(nodeFailureDelay<<uint(sample.failures-1), nodeFailureMax)
		sample.retryAfter = now.Add(delay)
		return
	}
	elapsed = max(elapsed, time.Nanosecond)
	if sample.rtt == 0 {
		sample.rtt = elapsed
	} else {
		sample.rtt += (elapsed - sample.rtt) / 4
	}
	sample.failures = 0
	sample.retryAfter = time.Time{}
}

func (s *nodeSelector) remove(history *nodeHistory) {
	delete(s.hosts, history.key)
	s.lru.Remove(history.element)
}

// Read local interface state only. Address or link-state changes discard timing
// history; an undetected change with the same addresses ages out after five minutes.
func interfaceFingerprint(name string) (string, error) {
	device, err := netbind.LookupInterface(name)
	if err != nil {
		return "", err
	}
	if device.Flags&net.FlagUp == 0 {
		return "", errors.New("egress interface is down")
	}
	addresses, err := device.Addrs()
	if err != nil {
		return "", err
	}
	var ipv4 []string
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Addr().Is4() {
			ipv4 = append(ipv4, prefix.String())
		}
	}
	if len(ipv4) == 0 {
		return "", errors.New("egress interface has no IPv4 address")
	}
	slices.Sort(ipv4)
	return strconv.Itoa(device.Index) + ":" + strconv.Itoa(int(device.Flags)) + ":" + strings.Join(ipv4, ","), nil
}
