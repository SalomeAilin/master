package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"network-owned-engine/internal/policy"
)

const maxRuleBytes = 16 << 20

type matcher struct {
	exact    map[string]bool
	suffix   map[string]bool
	keywords []string
	patterns []*regexp.Regexp
	networks policy.IPv4Ranges
}

func compileRules(rules DomainRules) (*matcher, error) {
	m := &matcher{
		exact: make(map[string]bool, len(rules.Domain)), suffix: make(map[string]bool, len(rules.Suffix)),
		networks: make(policy.IPv4Ranges, 0, len(rules.CIDR)),
	}
	for _, item := range []struct {
		values []string
		target map[string]bool
	}{{rules.Domain, m.exact}, {rules.Suffix, m.suffix}} {
		for _, value := range item.values {
			host, err := normalizeHost(value)
			if err != nil {
				return nil, fmt.Errorf("invalid rule domain: %w", err)
			}
			item.target[host] = true
		}
	}
	for _, word := range rules.Keyword {
		if word == "" {
			return nil, errors.New("empty domain keyword")
		}
		m.keywords = append(m.keywords, word)
	}
	for _, pattern := range rules.Regex {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, err
		}
		m.patterns = append(m.patterns, compiled)
	}
	for _, value := range rules.CIDR {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, err
		}
		m.networks.AddPrefix(prefix)
	}
	m.networks = m.networks.Merge()
	return m, nil
}

func (m *matcher) domain(host string) bool {
	if m.exact[host] {
		return true
	}
	for suffix := host; suffix != ""; {
		if m.suffix[suffix] {
			return true
		}
		index := strings.IndexByte(suffix, '.')
		if index < 0 {
			break
		}
		suffix = suffix[index+1:]
	}
	for _, word := range m.keywords {
		if strings.Contains(host, word) {
			return true
		}
	}
	for _, pattern := range m.patterns {
		if pattern.MatchString(host) {
			return true
		}
	}
	return false
}

func (m *matcher) ip(ip netip.Addr) bool {
	return m.networks.Contains(ip)
}

func parseRuleData(data []byte, kind string) (*matcher, error) {
	if len(data) > maxRuleBytes {
		return nil, errors.New("rule data too large")
	}
	var document struct {
		Version int           `json:"version"`
		Rules   []DomainRules `json:"rules"`
	}
	if err := decodeJSON(data, &document); err != nil {
		return nil, err
	}
	if document.Version < 1 || document.Version > 3 || len(document.Rules) == 0 {
		return nil, errors.New("invalid rule document")
	}
	var merged DomainRules
	for i, rule := range document.Rules {
		if kind == "china" && len(rule.Domain)+len(rule.Suffix)+len(rule.Keyword)+len(rule.Regex) > 0 {
			return nil, errors.New("domain data in China address set")
		}
		if kind != "china" && len(rule.CIDR) > 0 {
			return nil, errors.New("address data in domain set")
		}
		if i == 0 {
			merged = rule
			continue
		}
		merged.Domain = append(merged.Domain, rule.Domain...)
		merged.Suffix = append(merged.Suffix, rule.Suffix...)
		merged.Keyword = append(merged.Keyword, rule.Keyword...)
		merged.Regex = append(merged.Regex, rule.Regex...)
		merged.CIDR = append(merged.CIDR, rule.CIDR...)
	}
	if len(merged.Domain)+len(merged.Suffix)+len(merged.Keyword)+len(merged.Regex)+len(merged.CIDR) == 0 {
		return nil, errors.New("empty rule update rejected")
	}
	set, err := compileRules(merged)
	if err != nil {
		return nil, err
	}
	if kind == "china" && len(set.networks) == 0 {
		return nil, errors.New("China address update contains no usable IPv4 prefixes")
	}
	return set, nil
}

type domainMatch struct{ host, kind string }

var domainSeed = maphash.MakeSeed()

type ruleStore struct {
	domains                 [512]atomic.Pointer[domainMatch]
	managed                 *policy.Policy
	mu                      sync.RWMutex
	sets                    map[string]*matcher
	protected, local, china *matcher
	cache                   string
}

func newRules(c Config) (*ruleStore, error) {
	r := &ruleStore{sets: map[string]*matcher{}, cache: c.CacheDir}
	if c.managedPolicy {
		r.managed = policy.New(policy.Files...)
	}
	var err error
	if r.protected, err = compileRules(c.Protected); err != nil {
		return nil, err
	}
	if r.local, err = compileRules(c.Local); err != nil {
		return nil, err
	}
	if r.china, err = compileRules(DomainRules{CIDR: c.ChinaCIDR}); err != nil {
		return nil, err
	}
	for _, source := range c.Sources {
		var last error
		for _, path := range []string{filepath.Join(c.CacheDir, source.Kind+".json"), source.Seed} {
			data, err := readRules(path)
			if err == nil {
				var set *matcher
				set, err = parseRuleData(data, source.Kind)
				if err == nil {
					r.sets[source.Kind] = set
					break
				}
			}
			last = err
		}
		if r.sets[source.Kind] == nil {
			return nil, fmt.Errorf("no usable %s rule cache or seed: %w", source.Kind, last)
		}
	}
	return r, nil
}

func readRules(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxRuleBytes {
		return nil, errors.New("unsafe or oversized rule file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() > maxRuleBytes {
		return nil, errors.New("rule file changed while opening")
	}
	// Reserve room for ReadFrom's final EOF check without doubling a full buffer.
	var data bytes.Buffer
	data.Grow(int(opened.Size()) + bytes.MinRead)
	if _, err = data.ReadFrom(io.LimitReader(f, maxRuleBytes+1)); err != nil {
		return nil, err
	}
	if data.Len() > maxRuleBytes {
		return nil, errors.New("oversized rule file")
	}
	return data.Bytes(), nil
}

func (r *ruleStore) domainSlots(host string) (*atomic.Pointer[domainMatch], *atomic.Pointer[domainMatch]) {
	h := maphash.String(domainSeed, host)
	n := uint64(len(r.domains))
	// An odd step always reaches a different slot in this power-of-two table.
	return &r.domains[h%n], &r.domains[(h+(h>>32|1))%n]
}

func (r *ruleStore) domain(host string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	// Cache only the rule decision. An unlisted name still needs fresh
	// DNS answers and the current address policy on every resolution.
	primary, alternate := r.domainSlots(host)
	slot := primary
	previous := primary.Load()
	if previous != nil {
		if previous.host == host {
			return previous.kind
		}
		// A second choice keeps a collision from evicting the first name.
		slot, previous = alternate, alternate.Load()
		if previous != nil && previous.host == host {
			return previous.kind
		}
	}
	kind := ""
	switch {
	case r.protected.domain(host):
		kind = "foreign"
	case r.local.domain(host):
		kind = "domestic"
	case r.sets["foreign"].domain(host):
		kind = "foreign"
	case r.sets["domestic"].domain(host):
		kind = "domestic"
	}
	slot.CompareAndSwap(previous, &domainMatch{strings.Clone(host), kind})
	return kind
}

func (r *ruleStore) chinaGroup(ips []netip.Addr) (bool, []netip.Addr) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	isChina := func(ip netip.Addr) bool { return r.china.ip(ip) || r.sets["china"].ip(ip) }
	if r.managed != nil {
		if ranges, active := r.managed.ManagedRanges(); active {
			isChina = ranges.Contains
		}
	}
	china := isChina(ips[0])
	// Most answers use a single egress. Copy only when an address
	// must be excluded, without modifying the caller's DNS slice.
	var filtered []netip.Addr
	for i, ip := range ips[1:] {
		if isChina(ip) != china {
			if filtered == nil {
				filtered = make([]netip.Addr, i+1, len(ips)-1)
				copy(filtered, ips)
			}
		} else if filtered != nil {
			filtered = append(filtered, ip)
		}
	}
	if filtered == nil {
		return china, ips
	}
	return china, filtered
}

func (r *ruleStore) apply(kind string, data []byte) error {
	set, err := parseRuleData(data, kind)
	if err != nil {
		return err
	}
	info, err := os.Lstat(r.cache)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("unsafe rule cache directory")
	}
	file, err := os.CreateTemp(r.cache, ".update-")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(path, filepath.Join(r.cache, kind+".json")); err != nil {
		return err
	}
	r.mu.Lock()
	r.sets[kind] = set
	// Readers hold RLock until the decision has been stored.
	if kind != "china" {
		clear(r.domains[:])
	}
	r.mu.Unlock()
	return nil
}

func ruleClient(foreign Egress, dns lookupFunc) *http.Client {
	transport := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 8 * time.Second, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if ip.IsLoopback() {
					return interfaceDial(ctx, "lo0", address)
				}
				if !publicIP(ip) {
					return nil, errors.New("private rule endpoint rejected")
				}
				return interfaceDial(ctx, foreign.Interface, address)
			}
			ips, err := dns(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !publicIP(ip) {
					return nil, errors.New("private rule DNS answer rejected")
				}
			}
			return dialAddresses(ctx, foreign.Interface, ips, port)
		}}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("rule redirect rejected") }}
}
func (r *ruleStore) updater(ctx context.Context, source RuleSource, foreign Egress, dns lookupFunc, log *eventLog) {
	client := ruleClient(foreign, dns)
	defer client.CloseIdleConnections()
	interval, _ := time.ParseDuration(source.Interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// The validator of the data now active. Revalidating with it costs a small
	// 304 response instead of the whole dataset over the metered Wi-Fi link.
	etag := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if source.Kind == "china" && r.managed != nil {
			if _, active := r.managed.ManagedRanges(); active {
				continue
			}
		}
		event, err := r.fetch(ctx, client, source, &etag)
		if err != nil {
			log.write("rule_update_failed", 0, &logEntry{Kind: source.Kind, Error: err.Error()})
		} else {
			log.write(event, 0, &logEntry{Kind: source.Kind})
		}
	}
}

// fetch downloads and applies one dataset unless the server confirms that the
// active data is unchanged. etag is updated only after a successful apply.
func (r *ruleStore) fetch(ctx context.Context, client *http.Client, source RuleSource, etag *string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return "", err
	}
	if *etag != "" {
		request.Header.Set("If-None-Match", *etag)
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotModified && *etag != "":
		return "rule_unchanged", nil
	case response.StatusCode != http.StatusOK:
		return "", fmt.Errorf("rule HTTP status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxRuleBytes+1))
	if err == nil {
		err = r.apply(source.Kind, data)
	}
	if err != nil {
		return "", err
	}
	*etag = response.Header.Get("ETag")
	return "rule_updated", nil
}
