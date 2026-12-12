package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureConfig(t testing.TB) Config {
	t.Helper()
	dir := t.TempDir()
	c := Config{Version: 1, Listen: "127.0.0.1:17890", MaxClients: 16, CacheDir: filepath.Join(dir, "cache"),
		Domestic:  Egress{Interface: "lo0", DNS: DNSConfig{Hosts: map[string][]string{"unused.test": {"1.1.1.1"}}}},
		Foreign:   Egress{Interface: "en999", DNS: DNSConfig{Hosts: map[string][]string{"unused.test": {"1.1.1.1"}}}},
		Protected: DomainRules{Suffix: []string{"github.com"}}, Local: DomainRules{Suffix: []string{"douyin.com"}}}
	if err := os.Mkdir(c.CacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	for kind, rule := range map[string]DomainRules{"domestic": {Suffix: []string{"listed-cn.test"}}, "foreign": {Suffix: []string{"listed-foreign.test"}}, "china": {CIDR: []string{"223.5.5.0/24"}}} {
		data, _ := json.Marshal(map[string]any{"version": 2, "rules": []DomainRules{rule}})
		path := filepath.Join(dir, kind+".json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		c.Sources = append(c.Sources, RuleSource{Kind: kind, Seed: path, URL: "https://example.com/" + kind, Interval: "1h"})
	}
	return c
}

func fixtureEngine(t *testing.T) *engine {
	t.Helper()
	e, err := newEngine(fixtureConfig(t), &eventLog{writer: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.close)
	return e
}

func TestPolicyPrecedenceAndMixedAnswers(t *testing.T) {
	e := fixtureEngine(t)
	queries := []string{}
	e.domestic = func(_ context.Context, host string) ([]netip.Addr, error) {
		queries = append(queries, "domestic:"+host)
		return []netip.Addr{netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("1.1.1.1")}, nil
	}
	e.foreign = func(_ context.Context, host string) ([]netip.Addr, error) {
		queries = append(queries, "foreign:"+host)
		return []netip.Addr{netip.MustParseAddr("223.5.5.5")}, nil
	}
	for _, test := range []struct {
		host, kind, resolver string
		addresses            int
	}{
		{"cdn.github.com", "foreign", "foreign", 1},
		{"video.douyin.com", "domestic", "domestic", 2},
		{"listed-cn.test", "domestic", "domestic", 2},
		{"listed-foreign.test", "foreign", "foreign", 1},
		{"unknown.test", "domestic", "domestic", 1},
	} {
		t.Run(test.host, func(t *testing.T) {
			p, err := e.resolve(context.Background(), test.host+":443")
			if err != nil || p.kind != test.kind || len(p.ips) != test.addresses {
				t.Fatalf("plan=%+v error=%v", p, err)
			}
			if !strings.HasPrefix(queries[len(queries)-1], test.resolver+":") {
				t.Fatal(queries)
			}
		})
	}
	e.domestic = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("223.5.5.5")}, nil
	}
	e.foreign = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.0.0.1")}, nil
	}
	p, err := e.resolve(context.Background(), "unknown.test:443")
	if err != nil || p.kind != "foreign" || len(p.ips) != 1 || p.ips[0].String() != "1.0.0.1" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestDomainCacheCollisionAndRuleReplacement(t *testing.T) {
	r := fixtureEngine(t).rules
	const host = "change.test"
	primary, alternate := r.domainSlots(host)
	primary.Store(&domainMatch{"other.test", "domestic"})
	alternate.Store(&domainMatch{"third.test", "foreign"})
	if r.domain(host) != "" || primary.Load().host != "other.test" || alternate.Load().host != host {
		t.Fatal("cache collision lost the first host or used an unrelated decision")
	}
	saved := alternate.Load()
	if r.domain(host) != "" || alternate.Load() != saved {
		t.Fatal("second lookup did not reuse the cached miss")
	}
	data := []byte(`{"version":2,"rules":[{"domain_suffix":["change.test","github.com"]}]}`)
	if err := r.apply("domestic", data); err != nil {
		t.Fatal(err)
	}
	if r.domain(host) != "domestic" || r.domain("github.com") != "foreign" {
		t.Fatal("stale miss or lost protected domain")
	}
	if err := r.apply("foreign", data); err != nil {
		t.Fatal(err)
	}
	if r.domain(host) != "foreign" {
		t.Fatal("stale decision after precedence changed")
	}
}

func TestMixedAnswerFilteringKeepsOrderAndDNSInput(t *testing.T) {
	r := fixtureEngine(t).rules
	a, b, c := netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("223.5.5.6"), netip.MustParseAddr("1.1.1.1")
	ips := []netip.Addr{a, b, c, a, c, b}
	domestic, out := r.chinaGroup(ips)
	if !domestic || !slices.Equal(out, []netip.Addr{a, b, a, b}) || !slices.Equal(ips, []netip.Addr{a, b, c, a, c, b}) {
		t.Fatal(out, ips)
	}
	if local, same := r.chinaGroup(ips[:2]); !local || &same[0] != &ips[0] {
		t.Fatal("unmixed answers were copied")
	}
}

func TestUnknownForeignUsesForeignDNS(t *testing.T) {
	for _, test := range []struct {
		name      string
		answers   []string
		lookupErr error
		wantError bool
	}{
		{name: "fresh-answer", answers: []string{"1.0.0.1"}},
		{name: "domestic-cdn-stays-foreign", answers: []string{"223.5.5.5"}},
		{name: "unavailable", lookupErr: fmt.Errorf("Wi-Fi DNS unavailable"), wantError: true},
		{name: "empty", wantError: true},
		{name: "private-answer", answers: []string{"1.0.0.1", "127.0.0.1"}, wantError: true},
		{name: "unsupported-answer", answers: []string{"2606:4700:4700::1111"}, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := fixtureEngine(t)
			var queries []string
			e.domestic = func(context.Context, string) ([]netip.Addr, error) {
				queries = append(queries, "domestic")
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			}
			e.foreign = func(context.Context, string) ([]netip.Addr, error) {
				queries = append(queries, "foreign")
				var answers []netip.Addr
				for _, value := range test.answers {
					answers = append(answers, netip.MustParseAddr(value))
				}
				return answers, test.lookupErr
			}
			p, err := e.resolve(context.Background(), "unlisted.test:443")
			if strings.Join(queries, ",") != "domestic,foreign" {
				t.Fatalf("foreign destination reused domestic DNS: queries=%v plan=%+v", queries, p)
			}
			if (err != nil) != test.wantError {
				t.Fatalf("plan=%+v error=%v", p, err)
			}
			if !test.wantError && (p.kind != "foreign" || p.iface != e.config.Foreign.Interface ||
				len(p.ips) != 1 || p.ips[0].String() != test.answers[0]) {
				t.Fatalf("unexpected refreshed plan: %+v", p)
			}
		})
	}
}

func TestUnknownDomesticAndLiteralsDoNotNeedForeignDNS(t *testing.T) {
	e := fixtureEngine(t)
	e.domestic = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("223.5.5.5")}, nil
	}
	e.foreign = func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("domestic domain or IP literal queried foreign DNS")
		return nil, nil
	}
	for _, test := range []struct{ target, kind string }{
		{"unlisted.test:443", "domestic"},
		{"223.5.5.5:443", "domestic"},
		{"1.1.1.1:443", "foreign"},
	} {
		p, err := e.resolve(context.Background(), test.target)
		if err != nil || p.kind != test.kind {
			t.Fatalf("%s: plan=%+v error=%v", test.target, p, err)
		}
	}
}

func TestIPGroupingUsesOneHotUpdateSnapshot(t *testing.T) {
	e := fixtureEngine(t)
	all, err := compileRules(DomainRules{CIDR: []string{"8.8.8.0/24", "1.1.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	none, err := compileRules(DomainRules{})
	if err != nil {
		t.Fatal(err)
	}
	e.domestic = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, nil
	}
	e.foreign = e.domestic
	var updates sync.WaitGroup
	updates.Add(1)
	defer updates.Wait()
	go func() {
		defer updates.Done()
		for i := 0; i < 20000; i++ {
			e.rules.mu.Lock()
			e.rules.sets["china"] = all
			if i%2 == 0 {
				e.rules.sets["china"] = none
			}
			e.rules.mu.Unlock()
		}
	}()
	for i := 0; i < 20000; i++ {
		p, err := e.resolve(context.Background(), "unknown.test:443")
		if err != nil || len(p.ips) != 2 {
			t.Fatalf("answers grouped using inconsistent snapshots: %+v %v", p, err)
		}
	}
}

func TestPrivateRebindingAndAddressValidation(t *testing.T) {
	e := fixtureEngine(t)
	for _, address := range []string{"127.0.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1"} {
		e.domestic = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr(address)}, nil
		}
		if _, err := e.resolve(context.Background(), "video.douyin.com:443"); err == nil {
			t.Fatal("private DNS answer accepted", address)
		}
		if _, err := e.resolve(context.Background(), net.JoinHostPort(address, "443")); err == nil {
			t.Fatal("private literal accepted", address)
		}
	}
	for _, address := range []string{"host:0", "host:65536", "host:bad", "host:443/path", "user@host:443", "a..com:80"} {
		if _, err := parseTarget(address); err == nil {
			t.Fatal("invalid target accepted", address)
		}
	}
}

func TestIPv6OnlyUpdateRetainsLastUsableChinaRules(t *testing.T) {
	e := fixtureEngine(t)
	previous := []byte(`{"version":2,"rules":[{"ip_cidr":["203.0.113.0/24","2001:db8::/32"]}]}`)
	if err := e.rules.apply("china", previous); err != nil {
		t.Fatal(err)
	}
	if err := e.rules.apply("china", []byte(`{"version":2,"rules":[{"ip_cidr":["2001:db8::/32"]}]}`)); err == nil {
		t.Fatal("accepted empty IPv4 update")
	}
	data, err := os.ReadFile(filepath.Join(e.rules.cache, "china.json"))
	if err != nil || !bytes.Equal(data, previous) || !e.rules.sets["china"].ip(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("active or cached rules changed", err, string(data))
	}
}

func TestCorruptUpdateRetainsRulesAndCachedRestart(t *testing.T) {
	c := fixtureConfig(t)
	rules, err := newRules(c)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"version":2,"rules":[{"domain_suffix":["new-cn.test"]}]}`)
	if err := rules.apply("domestic", data); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`garbage`, `{"version":2,"rules":[]}`, `{"version":2,"rules":[{"unexpected":true}]}`} {
		if err := rules.apply("domestic", []byte(bad)); err == nil {
			t.Fatal("corrupt update accepted")
		}
		if rules.domain("new-cn.test") != "domestic" {
			t.Fatal("last good rules lost")
		}
	}
	for _, source := range c.Sources {
		if source.Kind == "domestic" {
			os.Remove(source.Seed)
		}
	}
	restarted, err := newRules(c)
	if err != nil || restarted.domain("new-cn.test") != "domestic" {
		t.Fatalf("cached restart: %v", err)
	}
	info, err := os.Stat(filepath.Join(c.CacheDir, "domestic.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("cache must be private", err)
	}
}

func TestRuleRefreshRevalidatesInsteadOfDownloading(t *testing.T) {
	rules, err := newRules(fixtureConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	version, payload := `W/"v1"`, `{"version":2,"rules":[{"domain_suffix":["etag-v1.test"]}]}`
	var full, revalidated int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("If-None-Match") == version {
			revalidated++
			w.WriteHeader(http.StatusNotModified)
			return
		}
		full++
		w.Header().Set("ETag", version)
		io.WriteString(w, payload)
	}))
	defer server.Close()
	publish := func(newVersion, newPayload string) {
		mu.Lock()
		defer mu.Unlock()
		version, payload = newVersion, newPayload
	}
	source := RuleSource{Kind: "domestic", URL: server.URL}
	etag := ""
	fetch := func(want string) {
		t.Helper()
		event, err := rules.fetch(context.Background(), server.Client(), source, &etag)
		if want == "" && err == nil || want != "" && (err != nil || event != want) {
			t.Fatalf("want %q, got %q %v", want, event, err)
		}
	}
	fetch("rule_updated")
	fetch("rule_unchanged")
	fetch("rule_unchanged")
	if full != 1 || revalidated != 2 || etag != `W/"v1"` || rules.domain("etag-v1.test") != "domestic" {
		t.Fatalf("full=%d revalidated=%d etag=%q", full, revalidated, etag)
	}
	publish(`W/"v2"`, `{"version":2,"rules":[{"domain_suffix":["etag-v2.test"]}]}`)
	fetch("rule_updated")
	if etag != `W/"v2"` || rules.domain("etag-v2.test") != "domestic" || rules.domain("etag-v1.test") != "" {
		t.Fatal("changed dataset not applied", etag)
	}
	// A corrupt dataset is rejected without adopting its validator.
	publish(`W/"v3"`, `corrupt`)
	fetch("")
	fetch("")
	if etag != `W/"v2"` || rules.domain("etag-v2.test") != "domestic" || full != 4 {
		t.Fatalf("corrupt update adopted: etag=%q full=%d", etag, full)
	}
	// Without a validator a 304 is not proof of unchanged data.
	etag = ""
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) })
	fetch("")
}

func TestRuleFormatsAndBoundary(t *testing.T) {
	m, err := compileRules(DomainRules{Domain: []string{"exact.test"}, Suffix: []string{"suffix.test"}, Keyword: []string{"needle"}, Regex: []string{`^video\d+\.test$`}, CIDR: []string{"223.5.5.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"exact.test", "suffix.test", "a.suffix.test", "needle.test", "video12.test"} {
		if !m.domain(host) {
			t.Fatal("missing rule", host)
		}
	}
	if m.domain("badsuffix.test") || m.domain("a.exact.test") || !m.ip(netip.MustParseAddr("223.5.5.5")) || m.ip(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("rule boundary failure")
	}
}

func TestStrictConfig(t *testing.T) {
	c := fixtureConfig(t)
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){func(c *Config) { c.Listen = "0.0.0.0:17890" }, func(c *Config) { c.Foreign.Interface = "" }, func(c *Config) { c.Version = 99 }, func(c *Config) { c.Sources[0].URL = "http://example.com/rules" }, func(c *Config) { c.CacheDir = "relative" }} {
		copy := c
		copy.Sources = append([]RuleSource{}, c.Sources...)
		mutate(&copy)
		if copy.validate() == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	var decoded Config
	if decodeJSON([]byte(`{"version":1,"ignored":true}`), &decoded) == nil || decodeJSON([]byte(`{} {}`), &decoded) == nil {
		t.Fatal("unrecognized JSON accepted")
	}
}

func TestReadRulesHonorsFileLimits(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "test.json")
	content := bytes.Repeat([]byte("a"), 1025)
	if err := os.WriteFile(name, content, 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := readRules(name); err != nil || !bytes.Equal(data, content) {
		t.Fatal("rule bytes changed", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(name, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readRules(link); err == nil {
		t.Fatal("read symlinked rules")
	}
	if err := os.Truncate(name, maxRuleBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readRules(name); err == nil {
		t.Fatal("read oversized rules")
	}
}

func TestRulesAcrossGroupsKeepMembershipAndValidation(t *testing.T) {
	document := []byte(`{"version":2,"rules":[{"domain":["EXACT.Test."]},{"domain_suffix":["123.test"],"domain_keyword":["needle"]}]}`)
	m, err := parseRuleData(document, "domestic")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"exact.test", "a.123.test", "needle.test"} {
		if !m.domain(host) {
			t.Fatal("missing rule", host)
		}
	}
	if m.domain("sub.exact.test") || m.domain("a123.test") {
		t.Fatal("matched outside domain boundary")
	}
	for _, invalid := range []string{
		`{"version":2,"rules":[{"ip_cidr":["1.0.0.0/24"]},{"domain":["ok.test"]}]}`,
		`{"version":2,"rules":[{"domain":["ok.test"]},{"ip_cidr":["1.0.0.0/24"]}]}`,
	} {
		if _, err := parseRuleData([]byte(invalid), "domestic"); err == nil {
			t.Fatal("accepted an address in a domain update")
		}
	}
	for host, want := range map[string]string{"MiXeD.Test.": "mixed.test", "123.TESt": "123.test", "1.2.3.4": "1.2.3.4", "FE80::1": "fe80::1", "::ffff:1.2.3.4": "1.2.3.4"} {
		if got, err := normalizeHost(host); err != nil || got != want {
			t.Errorf("normalizeHost(%q) = %q, %v; want %q", host, got, err, want)
		}
	}
}

func echoServer(t *testing.T) net.Listener {
	t.Helper()
	return loopbackServer(t, func(c net.Conn) { io.Copy(c, c) })
}

func loopbackServer(t testing.TB, handle func(net.Conn)) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return listener
}

func proxyFixture(t testing.TB, e *engine) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("proxy failed bounded shutdown")
			listener.Close()
		}
	})
	return listener.Addr().String()
}

func mapTestDial(e *engine, address string) {
	e.domestic = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("223.5.5.5")}, nil
	}
	e.foreign = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	e.dial = func(ctx context.Context, _ plan) (net.Conn, dialMetrics, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		return conn, dialMetrics{}, err
	}
}

func TestHTTPProxySignalsInterruptedChunkedBody(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		payload := strings.Repeat("x", 16384)
		fmt.Fprintf(b, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n", len(payload), payload)
		if err = b.Flush(); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	e := fixtureEngine(t)
	mapTestDial(e, upstream.Listener.Addr().String())
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyFixture(t, e)})}
	defer tr.CloseIdleConnections()
	res, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("http://video.douyin.com/partial")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if len(body) == 0 || err == nil {
		t.Fatalf("truncated body appears complete: bytes=%d err=%v", len(body), err)
	}
}
func TestHTTPRequestsTraceTheirAssignedSocket(t *testing.T) {
	clientAddresses := make(chan string, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { clientAddresses <- r.RemoteAddr; fmt.Fprint(w, "ok") }))
	defer upstream.Close()
	e := fixtureEngine(t)
	var logs bytes.Buffer
	e.log = &eventLog{writer: &logs}
	mapTestDial(e, upstream.Listener.Addr().String())
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyFixture(t, e)})}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 3 * time.Second}
	for range 2 {
		r, err := client.Get("http://video.douyin.com/data")
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	e.log.mu.Lock()
	text := logs.String()
	e.log.mu.Unlock()
	var incoming, routes, connected int
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		var ev struct {
			Event, Source, Destination, Target string
			ID                                 uint64
			Reused                             *bool
			Connect                            *float64 `json:"tcp_connect_ms"`
			Total                              *float64 `json:"dial_total_ms"`
			Attempts                           *int     `json:"dial_attempts"`
			Selection                          *string  `json:"node_selection"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		switch ev.Event {
		case "incoming":
			incoming++
			if ev.ID != uint64(incoming) {
				t.Fatal(ev)
			}
		case "route":
			routes++
			if ev.ID != uint64(routes) || ev.Target != "video.douyin.com:80" {
				t.Fatal(ev)
			}
		case "connected":
			connected++
			if connected == 1 && (ev.Connect == nil || ev.Total == nil || ev.Attempts == nil || ev.Selection == nil) ||
				connected == 2 && (ev.Connect != nil || ev.Total != nil || ev.Attempts != nil || ev.Selection != nil) {
				t.Fatal("incorrect timing fields", line)
			}
			if ev.ID != uint64(connected) || ev.Source != <-clientAddresses || ev.Destination != upstream.Listener.Addr().String() || ev.Reused == nil || *ev.Reused != (connected == 2) {
				t.Fatal(ev)
			}
		}
	}
	if incoming != 2 || routes != 2 || connected != 2 {
		t.Fatal(text)
	}
}

func TestCONNECTPrefetchBoundaries(t *testing.T) {
	const line = "CONNECT edge.test:443 HTTP/1.1\r\nHost: edge.test:443\r\n"
	check := func(data string, want int) {
		t.Helper()
		r := bufio.NewReaderSize(strings.NewReader(data), 256)
		r.Peek(1)
		host, n := peekCONNECT(r)
		if n != want || n != 0 && host != "edge.test:443" {
			t.Fatalf("peeked %q, %d bytes, want %d", host, n, want)
		}
		original, err := io.ReadAll(r)
		if err != nil || string(original) != data {
			t.Fatal("peek altered subsequent input", err)
		}
	}
	header := line + "User-Agent: tunnel-test\r\nProxy-Connection: keep-alive\r\n\r\n"
	check(header+"early data", len(header))
	check(line, 0)
	check(line+"Host: second.test:443\r\n\r\n", 0)
	check(line+"Expect: 100-continue\r\n\r\n", 0)
	check(line+"Transfer-Encoding: chunked\r\n\r\n", 0)
	check(line+"Content-Length: 1\r\n\r\nx", 0)
	check(line+"Invalid Field: value\r\n\r\n", 0)
	check(line+"X-Test: "+strings.Repeat("a", 256)+"\r\n\r\n", 0)
}

func TestCONNECTFailureIsNotDialedTwiceOnKeepAlive(t *testing.T) {
	e := fixtureEngine(t)
	echo := echoServer(t)
	mapTestDial(e, echo.Addr().String())
	var dials atomic.Int32
	dial := e.dial
	e.dial = func(ctx context.Context, p plan) (net.Conn, dialMetrics, error) {
		if dials.Add(1) == 1 {
			return nil, dialMetrics{}, errors.New("first dial failed")
		}
		return dial(ctx, p)
	}
	c, err := net.DialTimeout("tcp4", proxyFixture(t, e), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	r := bufio.NewReader(c)
	request := func(want int) *http.Response {
		t.Helper()
		if _, err := io.WriteString(c, "CONNECT edge.test:443 HTTP/1.1\r\nHost: edge.test:443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
		if err != nil || res.StatusCode != want {
			t.Fatal(want, res, err)
		}
		return res
	}
	first := request(502)
	data, err := io.ReadAll(first.Body)
	first.Body.Close()
	if err != nil || string(data) != "upstream unavailable\n" || first.Close || dials.Load() != 1 {
		t.Fatal(first.Close, string(data), dials.Load(), err)
	}
	request(200)
	if dials.Load() != 2 || e.ids.Load() != 2 {
		t.Fatal("replayed dial or extra event", dials.Load(), e.ids.Load())
	}
}

func TestCONNECTDisconnectCancelsPendingDial(t *testing.T) {
	e := fixtureEngine(t)
	mapTestDial(e, "")
	started, canceled := make(chan struct{}), make(chan struct{})
	e.dial = func(ctx context.Context, _ plan) (net.Conn, dialMetrics, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, dialMetrics{}, ctx.Err()
	}
	c, err := net.DialTimeout("tcp4", proxyFixture(t, e), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = io.WriteString(c, "CONNECT edge.test:443 HTTP/1.1\r\nHost: edge.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("did not start dialing")
	}
	c.Close()
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("dial continued after disconnect")
	}
}

func TestCONNECTPreservesBufferedTunnelBytes(t *testing.T) {
	e := fixtureEngine(t)
	echo := echoServer(t)
	mapTestDial(e, echo.Addr().String())
	address := proxyFixture(t, e)
	client, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write([]byte("CONNECT video.douyin.com:443 HTTP/1.1\r\nHost: video.douyin.com:443\r\n\r\npipelined-tls-bytes"))
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("CONNECT response: %v %v", response, err)
	}
	data := make([]byte, len("pipelined-tls-bytes"))
	if _, err := io.ReadFull(reader, data); err != nil || string(data) != "pipelined-tls-bytes" {
		t.Fatalf("lost buffered data %q %v", data, err)
	}
}

func TestSOCKSAndUnsupportedCommands(t *testing.T) {
	e := fixtureEngine(t)
	echo := echoServer(t)
	mapTestDial(e, echo.Addr().String())
	address := proxyFixture(t, e)
	for _, command := range []byte{1, 3} {
		client, err := net.Dial("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		client.SetDeadline(time.Now().Add(3 * time.Second))
		client.Write([]byte{5, 1, 0})
		greeting := make([]byte, 2)
		io.ReadFull(client, greeting)
		if !bytes.Equal(greeting, []byte{5, 0}) {
			t.Fatal(greeting)
		}
		host := "video.douyin.com"
		request := append([]byte{5, command, 0, 3, byte(len(host))}, []byte(host)...)
		request = append(request, 1, 187)
		client.Write(request)
		reply := make([]byte, 10)
		if _, err := io.ReadFull(client, reply); err != nil {
			t.Fatal(err)
		}
		if command == 3 {
			if reply[1] != 7 {
				t.Fatal("UDP command silently accepted")
			}
			client.Close()
			continue
		}
		if reply[1] != 0 {
			t.Fatal(reply)
		}
		client.Write([]byte("socks-data"))
		data := make([]byte, 10)
		if _, err := io.ReadFull(client, data); err != nil || string(data) != "socks-data" {
			t.Fatal(string(data), err)
		}
		client.Close()
	}
}

func TestSOCKSPrefetchedPayloadAndMaxMethodList(t *testing.T) {
	e := fixtureEngine(t)
	mapTestDial(e, echoServer(t).Addr().String())
	address := proxyFixture(t, e)
	check := func(t *testing.T, target []byte) {
		t.Helper()
		c, err := net.DialTimeout("tcp4", address, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		packet := append([]byte{5, 255}, bytes.Repeat([]byte{1}, 254)...)
		packet = append(packet, 0, 5, 1, 0)
		packet = append(packet, target...)
		packet = append(packet, 1, 187)
		packet = append(packet, "first bytes"...)
		if _, err := c.Write(packet); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 12+len("first bytes"))
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reply[:10], []byte{5, 0, 5, 0, 0, 1, 127, 0, 0, 1}) || binary.BigEndian.Uint16(reply[10:12]) == 0 || string(reply[12:]) != "first bytes" {
			t.Fatal(reply)
		}
	}
	check(t, []byte{1, 223, 5, 5, 5})
	host := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	check(t, append([]byte{3, byte(len(host))}, host...))
}

func TestHTTPForwardingPayloadAndHopHeaders(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Private-Hop") != "" {
			t.Error("proxy credentials or hop header leaked")
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || string(body) != "request-body" {
			t.Error("request altered")
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Range", "bytes 0-11/12")
		w.WriteHeader(206)
		w.Write([]byte("response-body"))
	}))
	defer target.Close()
	e := fixtureEngine(t)
	mapTestDial(e, strings.TrimPrefix(target.URL, "http://"))
	address := proxyFixture(t, e)
	client, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(client, "POST http://VIDEO.DOUYIN.COM/range HTTP/1.1\r\nHost: VIDEO.DOUYIN.COM\r\nContent-Length: 12\r\nProxy-Authorization: sensitive\r\nConnection: X-Private-Hop, close\r\nX-Private-Hop: secret\r\n\r\nrequest-body")
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 206 || string(data) != "response-body" || response.Header.Get("Content-Range") == "" {
		t.Fatalf("forwarded response: %q %v", data, err)
	}
}

// dohServer answers each A query with 223.5.5.5 and the given TTL.
func dohServer(t *testing.T, ttl uint32, queries *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if queries != nil {
			queries.Add(1)
		}
		query, _ := io.ReadAll(r.Body)
		if len(query) < 17 {
			t.Error("invalid DNS query")
			http.Error(w, "bad", 400)
			return
		}
		end := 12
		for query[end] != 0 {
			end += 1 + int(query[end])
			if end >= len(query) {
				t.Error("bad DNS name")
				return
			}
		}
		end += 5
		answer := append([]byte{}, query[:end]...)
		binary.BigEndian.PutUint16(answer[2:4], 0x8180)
		binary.BigEndian.PutUint16(answer[6:8], 1)
		binary.BigEndian.PutUint16(answer[10:12], 0)
		answer = append(answer, 0xc0, 0x0c, 0, 1, 0, 1)
		answer = binary.BigEndian.AppendUint32(answer, ttl)
		answer = append(answer, 0, 4, 223, 5, 5, 5)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answer)
	}))
	t.Cleanup(server.Close)
	return server
}

func dohTestResolver(server *httptest.Server) *dohResolver {
	return &dohResolver{resolver: &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return &dohStream{ctx: ctx, client: server.Client(), url: server.URL}, nil
	}}}
}

func TestDoHUsesStandardDNSValidation(t *testing.T) {
	server := dohServer(t, 0, nil)
	ips, err := dohTestResolver(server).resolver.LookupNetIP(context.Background(), "ip4", "fixture.invalid.")
	if err != nil || len(ips) != 1 || ips[0].String() != "223.5.5.5" {
		t.Fatalf("DoH lookup: %v %v", ips, err)
	}
	stream := &dohStream{ctx: context.Background(), client: server.Client(), url: server.URL}
	if _, err := stream.Write([]byte{0, 3, 1}); err == nil {
		t.Fatal("invalid framed DNS accepted")
	}
	stream.Close()
	if _, err := stream.Read(make([]byte, 1)); err == nil {
		t.Fatal("closed DNS stream readable")
	}
}

func TestDoHCacheHonorsAnswerTTL(t *testing.T) {
	for _, test := range []struct {
		ttl     uint32
		queries int32
	}{{60, 1}, {86400, 1}, {0, 3}, {1 << 31, 3}} {
		var queries atomic.Int32
		d := dohTestResolver(dohServer(t, test.ttl, &queries))
		for i := 0; i < 3; i++ {
			ips, err := d.lookup(context.Background(), "fixture.test")
			if err != nil || len(ips) != 1 || ips[0].String() != "223.5.5.5" {
				t.Fatalf("ttl %d lookup: %v %v", test.ttl, ips, err)
			}
		}
		if queries.Load() != test.queries {
			t.Fatalf("ttl %d sent %d DoH queries, want %d", test.ttl, queries.Load(), test.queries)
		}
		if entry, ok := d.cache["fixture.test"]; ok && time.Until(entry.expires) > min(time.Duration(test.ttl)*time.Second, dnsCacheMaxTTL) {
			t.Fatalf("ttl %d cached beyond its lifetime", test.ttl)
		}
	}
	var queries atomic.Int32
	d := dohTestResolver(dohServer(t, 60, &queries))
	d.lookup(context.Background(), "fixture.test")
	entry := d.cache["fixture.test"]
	entry.expires = time.Now().Add(-time.Second)
	d.cache["fixture.test"] = entry
	if _, err := d.lookup(context.Background(), "fixture.test"); err != nil || queries.Load() != 2 {
		t.Fatalf("expired answer reused: %v queries=%d", err, queries.Load())
	}
	ttl := &answerTTL{}
	ttl.observe(time.Minute)
	for i := 0; i < dnsCacheMaxEntries+10; i++ {
		d.remember(fmt.Sprintf("host%d.test", i), []netip.Addr{netip.MustParseAddr("1.1.1.1")}, ttl)
	}
	if len(d.cache) > dnsCacheMaxEntries {
		t.Fatalf("DNS cache grew to %d entries", len(d.cache))
	}
}

func TestMinimumAnswerTTL(t *testing.T) {
	header := []byte{0, 0, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0}
	question := []byte{1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	cname := []byte{0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, 0, 8, 1, 'b', 4, 't', 'e', 's', 't', 0}
	address := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 1, 2, 3, 4}
	message := append(append(append(append([]byte{}, header...), question...), cname...), address...)
	if ttl, ok := minimumAnswerTTL(message); !ok || ttl != 30*time.Second {
		t.Fatalf("CNAME chain TTL: %v %v", ttl, ok)
	}
	if _, ok := minimumAnswerTTL(message[:len(message)-3]); ok {
		t.Fatal("truncated answer accepted")
	}
	single := append(append([]byte{}, header...), question...)
	single[7] = 1
	single = append(single, 0xc0, 0x0c, 0, 1, 0, 1, 0x80, 0, 0, 0, 0, 4, 1, 2, 3, 4)
	if ttl, ok := minimumAnswerTTL(single); !ok || ttl != 0 {
		t.Fatalf("top-bit TTL must count as zero: %v %v", ttl, ok)
	}
}

func TestCleartextUpgradePreservesBufferedBytes(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			t.Error("upgrade header lost")
		}
		conn, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		buffer.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		buffer.Flush()
		data := make([]byte, 7)
		if _, err := io.ReadFull(buffer.Reader, data); err != nil {
			t.Error(err)
			return
		}
		conn.Write(data)
	}))
	defer target.Close()
	e := fixtureEngine(t)
	mapTestDial(e, strings.TrimPrefix(target.URL, "http://"))
	address := proxyFixture(t, e)
	client, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(client, "GET http://video.douyin.com/ws HTTP/1.1\r\nHost: video.douyin.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nws-data")
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, nil)
	if err != nil || response.StatusCode != 101 {
		t.Fatalf("upgrade response: %v %v", response, err)
	}
	data := make([]byte, 7)
	if _, err := io.ReadFull(reader, data); err != nil || string(data) != "ws-data" {
		t.Fatalf("upgrade payload: %q %v", data, err)
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := listener.Accept()
		accepted <- c
	}()
	dialed, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer := <-accepted
	if peer == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { dialed.Close(); peer.Close() })
	return dialed, peer
}

type testReadFunc func([]byte) (int, error)

func (f testReadFunc) Read(p []byte) (int, error) { return f(p) }

type testWriteFunc func([]byte) (int, error)

func (f testWriteFunc) Write(p []byte) (int, error) { return f(p) }

func TestRelayBufferGrowsOnlyAfterConsecutiveFullReads(t *testing.T) {
	for _, terminal := range []error{io.EOF, io.ErrUnexpectedEOF} {
		payload := bytes.Repeat([]byte("abcdef"), 1600)
		var received bytes.Buffer
		var sizes []int
		offset := 0
		src := testReadFunc(func(p []byte) (int, error) {
			sizes = append(sizes, len(p))
			if len(sizes) == 2 {
				p = p[:23]
			}
			n := copy(p, payload[offset:])
			offset += n
			if offset == len(payload) {
				return n, terminal
			}
			return n, nil
		})
		moved := &activity{start: time.Now()}
		err := moved.copyTo(&received, src)
		wantErr := terminal
		if terminal == io.EOF {
			wantErr = nil
		}
		if err != wantErr || !bytes.Equal(received.Bytes(), payload) || !slices.Equal(sizes, []int{2048, 2048, 2048, 2048, 32768}) {
			t.Fatalf("terminal=%v: got %v, %d bytes, buffer sizes %v", terminal, err, received.Len(), sizes)
		}
	}
	for _, failure := range []error{nil, io.ErrClosedPipe} {
		dst := testWriteFunc(func(p []byte) (int, error) { return len(p) - 1, failure })
		want := failure
		if want == nil {
			want = io.ErrShortWrite
		}
		if err := (&activity{start: time.Now()}).copyTo(dst, strings.NewReader("abc")); err != want {
			t.Fatalf("write error = %v, want %v", err, want)
		}
	}
}

func TestRelayQuietDirectionDoesNotEndActiveTransfer(t *testing.T) {
	for _, download := range []bool{true, false} {
		client, clientSide := tcpPair(t)
		upstreamSide, upstream := tcpPair(t)
		relayed := make(chan struct{})
		go func() {
			relayWithLimits(clientSide, clientSide, upstreamSide, 500*time.Millisecond, 2*time.Second)
			close(relayed)
		}()
		sender, receiver := upstream, client
		if !download {
			sender, receiver = client, upstream
		}
		reply := make(chan string, 1)
		go func() { data, _ := io.ReadAll(sender); reply <- string(data) }()
		// The quiet direction stays silent for twice the idle limit.
		for i := 0; i < 20; i++ {
			if _, err := sender.Write([]byte("chunk\n")); err != nil {
				t.Fatalf("download=%v: transfer cut after %d chunks: %v", download, i, err)
			}
			select {
			case data := <-reply:
				t.Fatalf("download=%v: quiet side ended after %d chunks (%q)", download, i, data)
			case <-time.After(50 * time.Millisecond):
			}
		}
		sender.(*net.TCPConn).CloseWrite()
		receiver.SetDeadline(time.Now().Add(3 * time.Second))
		received, err := io.ReadAll(receiver)
		if err != nil || len(received) != 20*len("chunk\n") {
			t.Fatalf("download=%v: received %d bytes: %v", download, len(received), err)
		}
		// The half-closed side still receives the other side's final bytes.
		receiver.Write([]byte("done"))
		receiver.Close()
		select {
		case data := <-reply:
			if data != "done" {
				t.Fatalf("download=%v: reply after half-close %q", download, data)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("download=%v: reply after half-close lost", download)
		}
		select {
		case <-relayed:
		case <-time.After(3 * time.Second):
			t.Fatalf("download=%v: relay did not finish", download)
		}
	}
}

func TestRelayClosesIdleAndLingeringTunnels(t *testing.T) {
	client, clientSide := tcpPair(t)
	upstreamSide, upstream := tcpPair(t)
	started := time.Now()
	go relayWithLimits(clientSide, clientSide, upstreamSide, 200*time.Millisecond, time.Hour)
	for _, side := range []net.Conn{client, upstream} {
		side.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := side.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("idle tunnel not closed: %v", err)
		}
	}
	if time.Since(started) < 200*time.Millisecond {
		t.Fatal("tunnel closed before the idle limit")
	}
	client, clientSide = tcpPair(t)
	upstreamSide, upstream = tcpPair(t)
	go relayWithLimits(clientSide, clientSide, upstreamSide, time.Hour, 200*time.Millisecond)
	client.(*net.TCPConn).CloseWrite()
	upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := upstream.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("half-close not forwarded: %v", err)
	}
	started = time.Now()
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF || time.Since(started) > 2*time.Second {
		t.Fatalf("silent side not closed after the linger limit: %v", err)
	}
}

func TestLogReuseClearsOptionalFields(t *testing.T) {
	var buf bytes.Buffer
	events := eventLog{writer: &buf}
	reused := false
	entry := &logEntry{Source: "previous.test", Reused: &reused, connectionTiming: &connectionTiming{Attempts: 1}}
	events.write("connected", 5, entry)
	events.write("stopped", 0, nil)
	_, next, ok := bytes.Cut(buf.Bytes(), []byte{'\n'})
	var fields map[string]any
	if !ok || json.Unmarshal(next, &fields) != nil || len(fields) != 2 || fields["event"] != "stopped" || fields["time"] == nil {
		t.Fatal("fields from another connection reached the log", buf.String())
	}
}

func TestPrivateLogSeparatesPartialLineAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	old := []byte(`{"event":"incoming"`)
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	log, err := openPrivateLog(path, 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	events := eventLog{writer: log}
	events.write("route", 1, nil)
	events.write("connected", 1, nil)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 3 || !bytes.Equal(lines[0], old) || !json.Valid(lines[1]) || !json.Valid(lines[2]) {
		t.Fatal(string(data))
	}
}

func TestNativeLogBoundsAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")
	log, err := openPrivateLog(path, 1024, 3)
	if err != nil {
		t.Fatal(err)
	}
	var writers sync.WaitGroup
	for i := 0; i < 8; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for j := 0; j < 100; j++ {
				if _, err := log.Write([]byte(strings.Repeat("x", 140) + "\n")); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	writers.Wait()
	if _, err := log.Write([]byte(strings.Repeat("z", 4096))); err != nil {
		t.Fatal(err)
	}
	log.Close()
	files, _ := filepath.Glob(path + "*")
	if len(files) != 4 {
		t.Fatal(files)
	}
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil || info.Size() > 1024 || info.Mode().Perm() != 0600 {
			t.Fatal("log bound/privacy", file, info, err)
		}
	}
	if _, err := log.Write([]byte("closed")); err == nil {
		t.Fatal("closed logger writable")
	}
	os.Remove(path)
	os.Symlink(filepath.Join(dir, "service.log.1"), path)
	if _, err := openPrivateLog(path, 1024, 3); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestPrivateLogResumesAfterRotationFailure(t *testing.T) {
	for _, archives := range []int{0, 2} {
		t.Run(fmt.Sprint(archives), func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "logs")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "service.log")
			log, err := openPrivateLog(path, 1024, archives)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { log.Close() })
			first := strings.Repeat("a", 800)
			second := strings.Repeat("b", 800)
			for _, data := range []string{first, second} {
				if _, err := io.WriteString(log, data); err != nil {
					t.Fatal(err)
				}
			}
			parked := filepath.Join(root, "offline")
			if err := os.Rename(dir, parked); err != nil {
				t.Fatal(err)
			}
			next := strings.Repeat("c", 300)
			for range 2 {
				if n, err := io.WriteString(log, next); err == nil || n != 0 {
					t.Fatalf("write while directory is missing: n=%d, err=%v", n, err)
				}
			}
			if err := os.Rename(parked, dir); err != nil {
				t.Fatal(err)
			}
			if n, err := io.WriteString(log, next); err != nil || n != len(next) {
				t.Fatalf("write after recovery: n=%d, err=%v", n, err)
			}
			want := []string{next, second, first}
			for i := 0; i <= archives; i++ {
				data, err := os.ReadFile(log.name(i))
				if err != nil || string(data) != want[i] {
					t.Fatalf("log %d after rotation: size=%d, err=%v", i, len(data), err)
				}
			}
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(log, "after close"); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("write after explicit close: %v", err)
			}
		})
	}
}

func TestKernelInterfaceConstraint(t *testing.T) {
	if testing.Short() {
		t.Skip("kernel socket test")
	}
	echo := echoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if c, err := interfaceDial(ctx, "en999", echo.Addr().String()); err == nil {
		c.Close()
		t.Fatal("invalid interface fell back")
	}
	c, err := interfaceDial(ctx, "lo0", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestCallerDeadlineStopsFurtherDials(t *testing.T) {
	deadline := time.Now().Add(time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	calls := 0
	dial := func(attempt context.Context, _, _ string) (net.Conn, error) {
		calls++
		if d, ok := attempt.Deadline(); !ok || !d.Equal(deadline) {
			t.Fatal("caller deadline changed", d)
		}
		cancel()
		return nil, attempt.Err()
	}
	_, err := dialEach(ctx, dial, "test", []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, "443")
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal(calls, err)
	}
}

func TestLastDialAttemptKeepsRemainingBudget(t *testing.T) {
	addresses := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
	for _, count := range []int{1, 3} {
		var budgets []time.Duration
		var targets []string
		dial := func(ctx context.Context, iface, address string) (net.Conn, error) {
			deadline, ok := ctx.Deadline()
			if !ok || iface != "en1" {
				t.Fatal("attempt lacks a deadline or interface")
			}
			budgets, targets = append(budgets, time.Until(deadline)), append(targets, address)
			return nil, fmt.Errorf("unreachable %s", address)
		}
		_, err := dialEach(context.Background(), dial, "en1", addresses[:count], "443")
		if err == nil || !strings.Contains(err.Error(), addresses[count-1].String()) || len(budgets) != count || targets[count-1] != addresses[count-1].String()+":443" {
			t.Fatal(count, err, targets)
		}
		for _, budget := range budgets[:count-1] {
			if budget > dialAttempt {
				t.Fatal("early address kept the whole budget", budget)
			}
		}
		if last := budgets[count-1]; last <= dialAttempt+time.Second || last > dialBudget {
			t.Fatal("last address lost the remaining budget", count, last)
		}
	}
}
