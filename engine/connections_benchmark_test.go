//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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
	log, err := openPrivateLog(filepath.Join(b.TempDir(), "service.log"), 2<<20, 3)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { log.Close() })
	e, err := newEngine(c, &eventLog{writer: log})
	if err != nil {
		b.Fatal(err)
	}
	payload := bytes.Repeat([]byte("split123"), 128)
	upstream := loopbackServer(b, func(c net.Conn) { io.CopyN(c, c, int64(len(payload))) }).Addr().String()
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
	listen := proxyFixture(b, e)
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
