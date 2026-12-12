//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// Each batch opens new connections through the proxy and checks an echo from
// the upstream server. DNS answers are fixed and both sockets stay on loopback.
func BenchmarkProxyConnectionBatch(b *testing.B) {
	const batch, workers = 512, 8
	c := fixtureConfig(b)
	if path := os.Getenv("NETWORK_SPLIT_BENCH_CONFIG"); path != "" {
		var err error
		c, err = loadConfig(path)
		if err != nil {
			b.Fatal(err)
		}
		c.CacheDir = filepath.Join(b.TempDir(), "cache")
	}
	c.Protected.Suffix = append(c.Protected.Suffix, "foreign.split.test")
	c.Local.Suffix = append(c.Local.Suffix, "local.split.test")
	c.ChinaCIDR = append(c.ChinaCIDR, "223.5.5.0/24")
	c.Domestic.DNS.Hosts = map[string][]string{}
	c.Foreign.DNS.Hosts = map[string][]string{}
	cn, foreign := []string{"223.5.5.5", "223.5.5.6"}, []string{"1.1.1.1", "1.0.0.1"}
	var hosts [batch]string
	outbound := map[string]string{}
	for i := range hosts {
		host, kind := "video.local.split.test", "domestic"
		switch i / 2 % 4 {
		case 1:
			host, kind = "media.foreign.split.test", "foreign"
		case 2:
			host = "edge-" + strconv.Itoa(i/8) + ".unlisted.split.test"
		case 3:
			host, kind = "cdn-"+strconv.Itoa(i/8)+".unlisted.split.test", "foreign"
		}
		hosts[i], outbound[host] = host, kind
		c.Domestic.DNS.Hosts[host], c.Foreign.DNS.Hosts[host] = cn, foreign
		if kind == "foreign" {
			c.Domestic.DNS.Hosts[host] = foreign
		}
	}
	payload := bytes.Repeat([]byte("split123"), 128)
	upstream := loopbackServer(b, func(c net.Conn) { io.CopyN(c, c, int64(len(payload))) }).Addr().String()
	listen := batchListener(b, c, outbound, upstream)
	socks, err := proxy.SOCKS5("tcp4", listen, nil, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				for i := w; i < batch; i += workers {
					err := benchmarkTunnel(listen, hosts[i]+":443", socks.(proxy.ContextDialer), i%2 == 1, payload)
					if err != nil {
						b.Errorf("connection %d: %v", i, err)
						return
					}
				}
			})
		}
		wg.Wait()
		if b.Failed() {
			b.FailNow()
		}
	}
	b.ReportMetric(batch, "connections/op")
}

func batchListener(b *testing.B, c Config, outbound map[string]string, upstream string) string {
	b.Helper()
	if worker := os.Getenv("NETWORK_SPLIT_BENCH_WORKER"); worker != "" {
		return separateBatchListener(b, worker, c, outbound, upstream)
	}
	return proxyFixture(b, batchEngine(b, c, outbound, upstream, b.TempDir()))
}

func batchEngine(b testing.TB, c Config, outbound map[string]string, upstream, dir string) *engine {
	log, err := openPrivateLog(filepath.Join(dir, "service.log"), 2<<20, 3)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { log.Close() })
	e, err := newEngine(c, &eventLog{writer: log})
	if err != nil {
		b.Fatal(err)
	}
	e.nodes.fingerprint = func(string) (string, error) { return interfaceFingerprint("lo0") }
	e.nodes.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return interfaceDial(ctx, "lo0", upstream)
	}
	e.dial = func(ctx context.Context, p plan) (net.Conn, dialMetrics, error) {
		iface := c.Domestic.Interface
		if outbound[p.host] == "foreign" {
			iface = c.Foreign.Interface
		}
		if p.kind != outbound[p.host] || p.iface != iface {
			return nil, dialMetrics{}, fmt.Errorf("wrong outbound for %s: %s on %s", p.host, p.kind, p.iface)
		}
		conn, metrics, err := e.nodes.connect(ctx, p)
		if err != nil {
			b.Errorf("loopback upstream for %s: %v", p.host, err)
		}
		return conn, metrics, err
	}
	return e
}

func TestGoBatchWorker(t *testing.T) {
	dir := os.Getenv("SPLIT_BENCH_ROOT")
	if dir == "" {
		t.Skip("started by the isolated connection benchmark")
	}
	echo := os.Getenv("SPLIT_BENCH_ECHO")
	addr, err := netip.ParseAddrPort(echo)
	if err != nil || !addr.Addr().IsLoopback() {
		t.Fatal("loopback echo required")
	}
	c, err := loadConfig(filepath.Join(dir, "input.json"))
	if err != nil || len(c.Domestic.DNS.Hosts) == 0 || len(c.Foreign.DNS.Hosts) == 0 || c.CacheDir != filepath.Join(dir, "cache") {
		t.Fatal("invalid benchmark configuration", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	var expected map[string]string
	if err != nil || json.Unmarshal(data, &expected) != nil {
		t.Fatal("missing benchmark destinations")
	}
	l, err := inheritedListener(3, c.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := batchEngine(t, c, expected, echo, dir)
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt)
	defer stop()
	ready := os.NewFile(4, "ready")
	if _, err := ready.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	ready.Close()
	if err := e.serve(ctx, l); err != nil {
		t.Error(err)
	}
}

// Both test workers inherit the same loopback endpoints and fixture DNS. The
// benchmark process contains only the clients and the echo service in this mode.
func separateBatchListener(b *testing.B, binary string, c Config, expected map[string]string, echo string) string {
	b.Helper()
	args := []string{"--exact", "--ignored", "--nocapture", "tests::batch_worker"}
	if binary == "go" {
		var err error
		binary, err = os.Executable()
		if err != nil {
			b.Fatal(err)
		}
		args = []string{"-test.run=^TestGoBatchWorker$", "-test.timeout=90s"}
	} else if !filepath.IsAbs(binary) {
		b.Fatal("expected go or an absolute Rust test binary path")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		b.Fatal(err)
	}
	defer file.Close()
	c.Listen = listener.Addr().String()
	dir := b.TempDir()
	c.CacheDir = filepath.Join(dir, "cache")
	for name, data := range map[string]any{"input.json": c, "expected.json": expected} {
		buf, err := json.Marshal(data)
		if err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), buf, 0600); err != nil {
			b.Fatal(err)
		}
	}
	ready, notify, err := os.Pipe()
	if err != nil {
		b.Fatal(err)
	}
	defer ready.Close()
	defer notify.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	b.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), "SPLIT_BENCH_ROOT="+dir, "SPLIT_BENCH_ECHO="+echo)
	cmd.ExtraFiles = []*os.File{file, notify}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		b.Fatal(err)
	}
	notify.Close()
	b.Logf("loopback worker PID %d, stops after this sample", cmd.Process.Pid)
	b.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		if err := cmd.Wait(); err != nil {
			b.Error(err)
		}
	})
	if err := ready.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		b.Fatal(err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(ready, ack[:]); err != nil || ack[0] != 1 {
		b.Fatal("benchmark worker did not start", err)
	}
	return c.Listen
}

func benchmarkTunnel(listen, target string, socks proxy.ContextDialer, useSOCKS bool, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if useSOCKS {
		conn, err = socks.DialContext(ctx, "tcp", target)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp4", listen)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var reader io.Reader = conn
	if !useSOCKS {
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
			return err
		}
		r := bufio.NewReader(conn)
		resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("CONNECT returned %s", resp.Status)
		}
		reader = r
	}
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, reply); err != nil {
		return err
	}
	if !bytes.Equal(payload, reply) {
		return fmt.Errorf("echo payload differs")
	}
	if n, err := reader.Read(reply[:1]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected end of reply, read %d bytes with %v", n, err)
	}
	return nil
}
