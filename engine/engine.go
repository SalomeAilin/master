package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type plan struct {
	host, port, kind, iface string
	ips                     []netip.Addr
}
type dialFunc func(context.Context, plan) (net.Conn, dialMetrics, error)

type engine struct {
	config                  Config
	rules                   *ruleStore
	log                     *eventLog
	domestic, foreign       lookupFunc
	dial                    dialFunc
	nodes                   *nodeSelector
	dnsDomestic, dnsForeign *dohResolver
	transports              map[string]*http.Transport
	ids                     atomic.Uint64
	mu                      sync.Mutex
	connections             map[*trackedConn]bool
	closed                  bool
}

func newEngine(c Config, logger *eventLog) (*engine, error) {
	rules, err := newRules(c)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.CacheDir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(c.CacheDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("rule cache must be a private directory")
	}
	// Connections only use the compiled rules. Release the decoded input lists.
	c.Protected, c.Local, c.ChinaCIDR = DomainRules{}, DomainRules{}, nil
	e := &engine{config: c, rules: rules, log: logger, nodes: newNodeSelector(), connections: map[*trackedConn]bool{}, transports: map[string]*http.Transport{}}
	e.dial = e.nodes.connect
	e.dnsDomestic = newResolver(c.Domestic)
	e.dnsForeign = newResolver(c.Foreign)
	e.domestic = e.dnsDomestic.lookup
	e.foreign = e.dnsForeign.lookup
	for _, kind := range []string{"domestic", "foreign"} {
		e.transports[kind] = &http.Transport{Proxy: nil, MaxIdleConns: 128, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
			DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				p, ok := ctx.Value(planKey{}).(plan)
				if !ok || net.JoinHostPort(p.host, p.port) != address || p.kind != kind {
					return nil, errors.New("forwarding plan mismatch")
				}
				return e.dialTracked(ctx, p)
			}}
	}
	return e, nil
}

func parseTarget(address string) (plan, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return plan{}, err
	}
	host, err = normalizeHost(host)
	if err != nil {
		return plan{}, err
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return plan{}, errors.New("invalid destination port")
	}
	return plan{host: host, port: strconv.Itoa(number)}, nil
}

func (e *engine) resolve(ctx context.Context, address string) (plan, error) {
	p, err := parseTarget(address)
	if err != nil {
		return p, err
	}
	ip, literalErr := netip.ParseAddr(p.host)
	if literalErr == nil {
		p.ips = []netip.Addr{ip}
	} else {
		p.kind = e.rules.domain(p.host)
		lookup := e.domestic
		if p.kind == "foreign" {
			lookup = e.foreign
		}
		p.ips, err = lookup(ctx, p.host)
		if err != nil {
			return p, err
		}
	}
	if err := validateDestinationIPs(p.ips); err != nil {
		return p, err
	}
	if p.kind == "" {
		// Group all answers against one rule snapshot, including during hot updates.
		china, eligible := e.rules.chinaGroup(p.ips)
		p.kind = "foreign"
		if china {
			p.kind = "domestic"
		}
		p.ips = eligible
		if !china && literalErr != nil {
			// Domestic DNS only selected the outbound. Resolve again on that
			// outbound so a foreign connection never reuses its possibly bad answer.
			p.ips, err = e.foreign(ctx, p.host)
			if err != nil {
				return p, err
			}
			if err := validateDestinationIPs(p.ips); err != nil {
				return p, err
			}
		}
	}
	p.iface = e.config.Foreign.Interface
	if p.kind == "domestic" {
		p.iface = e.config.Domestic.Interface
	}
	return p, nil
}

func validateDestinationIPs(ips []netip.Addr) error {
	if len(ips) == 0 {
		return errors.New("no IPv4 DNS answers")
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return errors.New("private or unsupported DNS destination rejected")
		}
	}
	return nil
}

const (
	dialBudget  = 10 * time.Second
	dialAttempt = 3 * time.Second
)

func dialAddresses(ctx context.Context, iface string, ips []netip.Addr, port string) (net.Conn, error) {
	return dialEach(ctx, interfaceDial, iface, ips, port)
}

// Every address but the last gets a short attempt so a dead address does not
// stall the rest. The last, often the only, address keeps the remaining budget
// for SYN retransmissions on a lossy hotspot.
func dialEach(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), iface string, ips []netip.Addr, port string) (net.Conn, error) {
	return dialMeasured(ctx, dial, iface, ips, port, time.Now, nil)
}

func dialMeasured(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), iface string, ips []netip.Addr, port string, now func() time.Time, observe func(netip.Addr, time.Time, time.Duration, error, bool)) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, errors.New("empty destination address list")
	}
	// Give each attempt one timer. All attempts share the same absolute
	// cutoff, and WithDeadline also honors a shorter caller deadline.
	deadline := time.Now().Add(dialBudget)
	var last error
	for index, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		at := time.Now()
		if !at.Before(deadline) {
			return nil, context.DeadlineExceeded
		}
		until := deadline
		if index < len(ips)-1 && deadline.Sub(at) > dialAttempt {
			until = at.Add(dialAttempt)
		}
		attempt, stop := context.WithDeadline(ctx, until)
		started := now()
		connection, err := dial(attempt, iface, net.JoinHostPort(ip.String(), port))
		elapsed := max(now().Sub(started), 0)
		stop()
		active := ctx.Err() == nil && time.Now().Before(deadline)
		if observe != nil {
			observe(ip, started, elapsed, err, active && !errors.Is(err, context.Canceled))
		}
		if err == nil {
			return connection, nil
		}
		last = err
		if !active {
			break
		}
	}
	return nil, last
}

func (e *engine) logRoute(id uint64, p plan) {
	e.log.write("route", id, &logEntry{Target: net.JoinHostPort(p.host, p.port), Outbound: p.kind, Interface: p.iface})
}

func (e *engine) dialTracked(ctx context.Context, p plan) (net.Conn, error) {
	conn, metrics, err := e.dial(ctx, p)
	if err != nil {
		return nil, err
	}
	tracked, err := e.track(conn, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	tracked.metrics = metrics
	return tracked, nil
}

func (e *engine) logConnected(id uint64, p plan, conn net.Conn, reused bool) {
	fields := &logEntry{Source: conn.LocalAddr().String(), Destination: conn.RemoteAddr().String(), Outbound: p.kind, Reused: &reused}
	if tracked, ok := conn.(*trackedConn); ok && !reused {
		m := tracked.metrics
		fields.connectionTiming = &connectionTiming{TCP: float64(m.connect) / float64(time.Millisecond), Total: float64(m.total) / float64(time.Millisecond), Attempts: m.attempts, Selection: m.selection}
	}
	e.log.write("connected", id, fields)
}

func (e *engine) connect(ctx context.Context, p plan, id uint64) (net.Conn, error) {
	e.logRoute(id, p)
	conn, err := e.dialTracked(ctx, p)
	if err == nil {
		e.logConnected(id, p, conn, false)
	}
	return conn, err
}

type trackedConn struct {
	net.Conn
	metrics dialMetrics
	owner   *engine
	once    sync.Once
	release func()
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		c.owner.mu.Lock()
		delete(c.owner.connections, c)
		c.owner.mu.Unlock()
		if c.release != nil {
			c.release()
		}
	})
	return err
}
func (c *trackedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
func (e *engine) track(conn net.Conn, release func()) (*trackedConn, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, net.ErrClosed
	}
	c := &trackedConn{Conn: conn, owner: e, release: release}
	e.connections[c] = true
	return c, nil
}
func (e *engine) close() {
	e.mu.Lock()
	e.closed = true
	connections := make([]*trackedConn, 0, len(e.connections))
	for conn := range e.connections {
		connections = append(connections, conn)
	}
	e.mu.Unlock()
	for _, conn := range connections {
		conn.Close()
	}
	for _, transport := range e.transports {
		transport.CloseIdleConnections()
	}
	e.dnsDomestic.transport.CloseIdleConnections()
	e.dnsForeign.transport.CloseIdleConnections()
}

func (e *engine) failure(id uint64, err error) {
	e.log.write("rejected", id, &logEntry{Error: fmt.Sprint(err)})
}
