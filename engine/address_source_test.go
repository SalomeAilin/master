package main

import (
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"network-owned-engine/internal/policy"
	"network-owned-engine/internal/proxyconfig"
)

type addressTransport func(*http.Request) (*http.Response, error)

func (f addressTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConditionalAddressSource(t *testing.T) {
	for _, tc := range []struct {
		status     int
		sent, body string
		success    bool
	}{
		{200, "", "ok", true}, {304, "v1", "", true}, {304, "", "", false}, {200, "", "", false}, {200, "", strings.Repeat("x", (4<<20)+1), false}, {502, "v1", "oops", false},
	} {
		client := &http.Client{Transport: addressTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != proxyconfig.ChinaURL || r.Header.Get("If-None-Match") != tc.sent || r.Method != "GET" {
				t.Fatal(r.URL)
			}
			return &http.Response{StatusCode: tc.status, Header: http.Header{"Etag": {"v2"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		data, tag, err := fetchAddresses(t.Context(), client, tc.sent)
		if (err == nil) != tc.success {
			t.Fatal(tc.status, tc.sent, err)
		}
		if tc.success && (tc.status == 304 && (data != nil || tag != "v1") || tc.status == 200 && (string(data) != "ok" || tag != "v2")) {
			t.Fatal(tc.status, tag)
		}
	}
}

func TestManagedPolicyRetiresBothSeedAndConfiguration(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.ChinaCIDR = []string{"102.0.0.0/24"}
	r, err := newRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base, extra := filepath.Join(dir, "china"), filepath.Join(dir, "extra")
	write := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(base, "102.0.0.0/24\n")
	write(extra, "102.0.0.1/32\n")
	r.managed = policy.New(base, extra)
	check := func(ip string, want bool) {
		t.Helper()
		got, _ := r.chinaGroup([]netip.Addr{netip.MustParseAddr(ip)})
		if got != want {
			t.Fatalf("%s domestic=%t", ip, got)
		}
	}
	check("102.0.0.9", true)
	check("223.5.5.5", true)
	write(base, policy.ManagedHeader+"103.0.0.0/24\n")
	check("102.0.0.9", false)
	check("223.5.5.5", false)
	check("102.0.0.1", true)
	check("103.0.0.1", true)
	write(base, policy.ManagedHeader+"invalid\n")
	check("103.0.0.1", true)
	check("102.0.0.9", false)
	check("223.5.5.5", false)
	write(base, policy.ManagedHeader+"104.0.0.0/24\n")
	check("104.0.0.1", true)
	check("103.0.0.1", false)
	if r.domain("github.com") != "foreign" || r.domain("douyin.com") != "domestic" {
		t.Fatal("domain precedence changed")
	}
}
