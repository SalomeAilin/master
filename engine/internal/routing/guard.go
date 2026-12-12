// Package routing maintains the existing dual-interface policy without a shell.
package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"network-owned-engine/internal/dnsservice"
	"network-owned-engine/internal/healthcheck"
	"network-owned-engine/internal/netbind"
	"network-owned-engine/internal/policy"
	"network-owned-engine/internal/runtimecheck"
)

const DNSLabel = "system/homebrew.mxcl.dnsmasq"
const ChinaLabel = "system/com.local.china-route"

var HealthTargets = []string{"223.5.5.5", "119.29.29.29", "124.237.177.164", "139.159.241.37", "8.134.50.24"}
var blockSamples = []string{"8.8.8.8", "208.67.222.222"}
var blockNetworks = []string{"0.0.0.0/1", "128.0.0.0/1"}
var fallbackReject = netbind.LoopbackReject()

type Route = netbind.Route

func ParseRoute(raw string) Route {
	r, _ := netbind.ParseRoute(raw)
	return r
}

type Config struct {
	DNS                                                    string `json:"dns"`
	WiredIP                                                string `json:"wired_ip"`
	WiredGateway                                           string `json:"wired_gateway"`
	WiFiGateway                                            string `json:"wifi_gateway"`
	WiredInterface                                         string `json:"wired_interface"`
	WiFiInterface                                          string `json:"wifi_interface"`
	WiredService                                           string `json:"wired_service"`
	WiFiService                                            string `json:"wifi_service"`
	ChinaList, ExtraList, DomainList, DNSConfig, DNSBinary string `json:"-"`
	GuardLock, ChinaLock, ForceRebuild, GuardLog, ChinaLog string `json:"-"`
}

func (c Config) Validate() error {
	for _, value := range []string{c.DNS, c.WiredIP, c.WiredGateway, c.WiFiGateway} {
		a, err := netip.ParseAddr(value)
		if err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
			return errors.New("invalid routing address")
		}
	}
	for _, value := range []string{c.WiredInterface, c.WiFiInterface} {
		if value == "" || strings.HasPrefix(value, "-") || strings.ContainsAny(value, " /\t\r\n") {
			return errors.New("invalid routing interface")
		}
	}
	if c.WiredInterface == c.WiFiInterface {
		return errors.New("routing interfaces must differ")
	}
	if c.WiredService == "" || c.WiFiService == "" {
		return errors.New("missing network service name")
	}
	return nil
}

type Guard struct {
	Config
	Updates    *AddressUpdater
	Run        func(...string) (string, error)
	BootID     func() (string, error)
	ReadBlocks func() (netbind.FallbackRoutes, error)
	Lookup     func(context.Context, string) ([]netip.Addr, error)
	HasIPv4    func(string, string) (bool, error)
	Sleep      func(context.Context, time.Duration) error
	Now        func() time.Time
	Log        func(string, ...any)
	Policy     interface{ Allowed(string) bool }
	// Keep positive kernel acknowledgements until their ownership is on disk.
	// A route found by inspection alone never enters this set.
	pendingFallback [2]fallbackClaim
}

func New(c Config) *Guard {
	g := &Guard{Config: c, Run: runtimecheck.Run, BootID: netbind.RoutingBootID, ReadBlocks: netbind.FallbackBlocks, Now: time.Now, Policy: policy.New(c.ChinaList, c.ExtraList)}
	g.HasIPv4 = interfaceHasIPv4
	g.Sleep = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 2 * time.Second}
		return dialer.DialContext(ctx, network, net.JoinHostPort(c.DNS, "53"))
	}}
	g.Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
		ctx, cancel := context.WithTimeout(ctx, dnsservice.ForwardBudget+time.Second)
		defer cancel()
		return resolver.LookupNetIP(ctx, "ip4", name)
	}
	g.Log = func(format string, args ...any) {
		logger := healthcheck.Runner{LogPath: c.GuardLog, Now: time.Now}
		if err := logger.Logf(format, args...); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	return g
}

func interfaceHasIPv4(name, expected string) (bool, error) {
	devices, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, device := range devices {
		if device.Name != name || device.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := device.Addrs()
		if err != nil {
			return false, err
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Is4() && (expected == "" || prefix.Addr().String() == expected) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (g *Guard) wiredReady() (bool, error) {
	up, err := g.HasIPv4(g.WiredInterface, g.WiredIP)
	if !up || err != nil {
		return false, err
	}
	r, err := g.routeOrAbsent(g.WiredGateway)
	return err == nil && !r.Reject && r.Interface == g.WiredInterface, err
}

func (g *Guard) readRoute(target string) (Route, error) {
	return netbind.LookupRoute(g.Run, target)
}

func (g *Guard) route(target string) Route {
	r, _ := g.readRoute(target)
	return r
}
func (g *Guard) matches(target, gateway, iface string) bool {
	r := g.route(target)
	return !r.Reject && r.Gateway == gateway && r.Interface == iface
}
func (g *Guard) checkBlockSamples(want Route) error {
	for _, ip := range blockSamples {
		r, err := g.readRoute(ip)
		if err != nil {
			return err
		}
		if r != want {
			return fmt.Errorf("unexpected fallback route for %s", ip)
		}
	}
	return nil
}

// A reject route through the loopback gateway preserves scoped inbound replies.
func (g *Guard) block(wifi Route) error {
	before, listingErr := g.ReadBlocks()
	var owned [2]bool
	var receiptErr error
	if listingErr == nil {
		owned, receiptErr = g.loadOwnership(before, wifi)
	} else {
		// An exclusive add can close a gap even while the route table is
		// unreadable. It cannot replace an existing prefix or prove ownership.
		before = netbind.FallbackRoutes{}
	}
	rebound := Route{Gateway: wifi.Gateway, Interface: g.WiFiInterface, Reject: true}
	for i, network := range blockNetworks {
		switch {
		case before[i] == (Route{}):
			_, addErr := g.Run("/sbin/route", "-n", "add", "-net", network, fallbackReject.Gateway, "-reject")
			if addErr == nil {
				g.pendingFallback[i] = fallbackAdded
				// Persist each confirmed add before the other prefix can block or fail.
				current, readErr := g.ReadBlocks()
				if readErr != nil {
					receiptErr = readErr
				} else {
					owned, receiptErr = g.loadOwnership(current, wifi)
				}
			}
		case receiptErr == nil && owned[i] && wifi.Gateway != "" && before[i] == rebound:
			current, readErr := g.ReadBlocks()
			if readErr != nil {
				receiptErr = readErr
			} else if current[i] != before[i] {
				receiptErr = errors.Join(fmt.Errorf("reject route for %s changed before repair", network), g.forgetFallback(&owned, i))
			} else {
				g.Run("/sbin/route", "-n", "change", "-net", network, fallbackReject.Gateway, "-ifp", fallbackReject.Interface, "-reject")
			}
		}
	}
	after := before
	if !before.BothOnLoopback() {
		var err error
		after, err = g.ReadBlocks()
		if err != nil {
			return errors.Join(err, receiptErr, listingErr)
		}
	}
	if !after.BothOnLoopback() {
		return errors.Join(errors.New("could not install both foreign fallback blocks"), receiptErr, listingErr)
	}
	if listingErr != nil || g.pendingFallback != [2]fallbackClaim{} {
		owned, receiptErr = g.loadOwnership(after, wifi)
	}
	if err := g.checkBlockSamples(fallbackReject); err != nil {
		return errors.Join(err, receiptErr)
	}
	if !before.BothOnLoopback() {
		g.Log("foreign fallback blocked while Wi-Fi is unavailable")
	}
	if receiptErr == nil && owned != [2]bool{true, true} {
		g.Log("both fallback blocks verified; installation ownership is incomplete")
	}
	return receiptErr
}

func (g *Guard) verifyWiFiDefault(want Route) error {
	current, err := g.routeOrAbsent("default")
	if err != nil {
		return err
	}
	if !current.Matches(want) {
		return errors.Join(errors.New("Wi-Fi default changed during recovery"), g.block(want))
	}
	return nil
}

func (g *Guard) unblock(want Route) (recoveryErr error) {
	before, err := g.ReadBlocks()
	if err != nil {
		return err
	}
	// A previous worker may already have withdrawn one half. Re-arm it if
	// this handover fails, including when a delete's result is unknown.
	withdrawing := before != (netbind.FallbackRoutes{}) && slices.Contains(before[:], Route{})
	defer func() {
		if recoveryErr != nil && withdrawing {
			recoveryErr = errors.Join(recoveryErr, g.block(want))
		}
	}()
	owned, err := g.loadOwnership(before, want)
	if err != nil {
		return err
	}
	if before != (netbind.FallbackRoutes{}) {
		rebound := Route{Gateway: want.Gateway, Interface: want.Interface, Reject: true}
		for i, r := range before {
			if r != (Route{}) && r != fallbackReject && !(owned[i] && r == rebound) {
				return fmt.Errorf("unowned or unexpected reject route for %s", blockNetworks[i])
			}
			sample, err := g.readRoute(blockSamples[i])
			if err != nil {
				return err
			}
			if sample != want && (r == (Route{}) || sample != r) {
				return fmt.Errorf("unexpected fallback route for %s", blockSamples[i])
			}
		}
		for i, r := range before {
			if r != (Route{}) {
				if err := g.removeFallback(i, r, want, &owned, &withdrawing); err != nil {
					return err
				}
			}
		}
	}
	if err := g.verifyWiFiDefault(want); err != nil {
		return err
	}
	after, err := g.ReadBlocks()
	if err != nil {
		return err
	}
	if after != (netbind.FallbackRoutes{}) {
		return errors.New("foreign fallback blocks still present")
	}
	if err := g.checkBlockSamples(want); err != nil {
		return err
	}
	if before != (netbind.FallbackRoutes{}) {
		g.Log("foreign fallback blocks removed after Wi-Fi recovered")
	}
	return nil
}

func (g *Guard) removeFallback(i int, observed, want Route, owned *[2]bool, attempted *bool) error {
	if err := g.verifyWiFiDefault(want); err != nil {
		return err
	}
	current, err := g.ReadBlocks()
	if err != nil {
		return err
	}
	if current[i] != observed {
		return errors.Join(fmt.Errorf("reject route for %s changed during recovery", blockNetworks[i]), g.forgetFallback(owned, i))
	}
	*attempted = true
	_, deleteErr := g.Run("/sbin/route", "-n", "delete", "-net", blockNetworks[i], observed.Gateway)
	after, err := g.ReadBlocks()
	if err != nil {
		return errors.Join(err, deleteErr)
	}
	if after[i] != (Route{}) {
		if after[i] != observed {
			deleteErr = errors.Join(deleteErr, g.forgetFallback(owned, i))
		}
		return errors.Join(fmt.Errorf("could not remove foreign fallback block %s", blockNetworks[i]), deleteErr)
	}
	return g.forgetFallback(owned, i)
}

// Only a kernel not-found reply establishes absence. A timeout or incomplete
// listing must not authorize changes to an existing default route.
func (g *Guard) routeOrAbsent(target string) (Route, error) {
	r, err := g.readRoute(target)
	if netbind.RouteAbsent(err) {
		return Route{}, nil
	}
	return r, err
}

func (g *Guard) wifiGateway(current Route) (string, error) {
	var candidates []string
	packet, packetErr := g.Run("/usr/sbin/ipconfig", "getpacket", g.WiFiInterface)
	if packetErr != nil {
		packet = ""
	}
	for _, line := range strings.Split(packet, "\n") {
		if !strings.Contains(line, "router (ip_mult)") {
			continue
		}
		_, values, ok := strings.Cut(line, "{")
		if !ok {
			continue
		}
		values, _, _ = strings.Cut(values, "}")
		candidates = append(candidates, strings.FieldsFunc(values, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })...)
	}
	if !current.Reject && current.Interface == g.WiFiInterface {
		candidates = append(candidates, current.Gateway)
	}
	candidates = append(candidates, g.WiFiGateway)
	var readErr error
	for _, value := range candidates {
		a, err := netip.ParseAddr(value)
		if err != nil || !a.Is4() {
			continue
		}
		out, err := g.Run("/sbin/route", "-n", "get", value)
		if netbind.RouteAbsent(err) {
			continue
		}
		var direct bool
		if err == nil {
			direct, err = netbind.GatewayReachable(out, Route{Gateway: value, Interface: g.WiFiInterface}, current)
		}
		if err != nil {
			readErr = err
			continue
		}
		if direct {
			return value, nil
		}
	}
	return "", readErr
}

func (g *Guard) rebuildDefault(current, want Route) error {
	observed, err := g.routeOrAbsent("default")
	if err != nil || observed.Matches(want) {
		return err
	}
	if observed != current {
		return errors.New("default route changed before repair")
	}
	if current.Interface != "" {
		_, changeErr := g.Run("/sbin/route", "-n", "change", "default", want.Gateway, "-ifp", want.Interface)
		observed, err := g.routeOrAbsent("default")
		if err != nil {
			return err
		}
		if observed.Matches(want) {
			return nil
		}
		if errors.Is(changeErr, context.DeadlineExceeded) || errors.Is(changeErr, context.Canceled) {
			return changeErr
		}
		if observed == current && current.Interface == g.WiFiInterface && want.Interface == g.WiFiInterface && !current.Reject {
			return errors.Join(fmt.Errorf("preserving current default on %s after gateway change failed", current.Interface), changeErr)
		}
		if observed.Interface != "" {
			if observed != current || observed.Gateway == "" {
				return errors.New("default route changed during repair")
			}
			if _, err := g.Run("/sbin/route", "-n", "delete", "default", observed.Gateway); err != nil {
				return err
			}
			observed, err = g.routeOrAbsent("default")
			if err != nil {
				return err
			}
			if observed.Matches(want) {
				return nil
			}
			if observed.Interface != "" {
				return errors.New("default route still present after deletion")
			}
		}
	}
	g.Run("/sbin/route", "-n", "add", "default", want.Gateway, "-ifp", want.Interface)
	observed, err = g.readRoute("default")
	if err != nil {
		return err
	}
	if !observed.Matches(want) {
		return fmt.Errorf("default route was not restored on %s", want.Interface)
	}
	g.Log("default route restored interface=%s", want.Interface)
	return nil
}

func (g *Guard) Foreign() (bool, error) {
	wifiUp, err := g.HasIPv4(g.WiFiInterface, "")
	if err != nil {
		return false, err
	}
	// An interface that is definitely down still needs its fallback barrier,
	// even when the default route cannot currently be inspected.
	if !wifiUp {
		if err := g.block(Route{}); err != nil {
			return false, err
		}
	}
	current, err := g.routeOrAbsent("default")
	if err != nil {
		return false, err
	}
	var gateway string
	if wifiUp {
		gateway, err = g.wifiGateway(current)
		if err != nil {
			return false, err
		}
	}
	if gateway == "" {
		if wifiUp {
			if err := g.block(Route{}); err != nil {
				return false, err
			}
		}
		ready, err := g.wiredReady()
		if err != nil {
			return false, err
		}
		want := Route{Gateway: g.WiredGateway, Interface: g.WiredInterface}
		if ready && !current.Matches(want) {
			return false, g.rebuildDefault(current, want)
		}
		return false, nil
	}
	want := Route{Gateway: gateway, Interface: g.WiFiInterface}
	if !current.Matches(want) {
		if err := g.block(want); err != nil {
			return false, err
		}
		if err := g.rebuildDefault(current, want); err != nil {
			return false, err
		}
	}
	if err := g.unblock(want); err != nil {
		return false, err
	}
	return true, nil
}

func (g *Guard) Bind(domain, ip string) error {
	if g.Updates != nil {
		unlock, err := g.LockBindings()
		if errors.Is(err, healthcheck.ErrBusy) {
			return nil
		}
		if err != nil {
			return err
		}
		defer unlock()
	}
	address, ok := policy.ParseIPv4(ip)
	if !ok || !g.Policy.Allowed(address.String()) {
		return nil
	}
	changed, err := netbind.EnsureHostRoute(g.Run, ip, Route{Gateway: g.WiredGateway, Interface: g.WiredInterface})
	if err != nil || !changed {
		return err
	}
	// The verified ordinary host route is in place before retiring a Wi-Fi scoped exception.
	g.Run("/sbin/route", "-n", "delete", "-host", "-ifscope", g.WiFiInterface, ip, g.WiFiGateway)
	g.Log("domestic route restored domain=%s ip=%s", domain, ip)
	return nil
}

func ReadLines(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil, errors.New("invalid routing input")
	}
	data, err := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	if err != nil || len(data) > 4<<20 {
		return nil, errors.New("could not read bounded routing input")
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func (g *Guard) domains(ctx context.Context, afterLookup func()) error {
	domains, err := ReadLines(g.DomainList)
	if err != nil {
		return err
	}
	var failures []error
	for _, domain := range domains {
		if err := ctx.Err(); err != nil {
			return err
		}
		ips, err := g.Lookup(ctx, domain)
		if err := ctx.Err(); err != nil {
			return err
		}
		if afterLookup != nil {
			afterLookup()
		}
		if err != nil || len(ips) == 0 {
			g.Log("domain lookup unavailable domain=%s", domain)
			continue
		}
		for _, ip := range ips {
			if err := g.Bind(domain, ip.String()); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func (g *Guard) fixedRoutesHealthy() bool {
	for _, ip := range HealthTargets {
		if !g.matches(ip, g.WiredGateway, g.WiredInterface) {
			return false
		}
	}
	lines, err := ReadLines(g.ExtraList)
	if err != nil {
		return false
	}
	for _, line := range lines {
		prefix, err := policy.ParsePrefix(line)
		if err != nil || !g.matches(prefix.Addr().String(), g.WiredGateway, g.WiredInterface) {
			return false
		}
	}
	return true
}

func (g *Guard) ensureDNS() {
	services, err := g.Run("/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return
	}
	for _, service := range []string{g.WiFiService, g.WiredService} {
		if !slices.Contains(strings.Split(strings.TrimSpace(services), "\n"), service) {
			continue
		}
		current, err := g.Run("/usr/sbin/networksetup", "-getdnsservers", service)
		if err == nil && strings.Join(strings.Fields(current), " ") == g.DNS {
			continue
		}
		if _, err := g.Run("/usr/sbin/networksetup", "-setdnsservers", service, g.DNS); err != nil {
			g.Log("could not restore DNS service=%s", service)
		}
	}
}

func (g *Guard) dnsReady() bool {
	out, err := g.Run("/usr/bin/dig", "+time=2", "+tries=1", "+norecurse", "+noall", "+comments", "A", "@"+g.DNS, "localhost.")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, ";; flags:") {
			flags, _, _ := strings.Cut(strings.TrimPrefix(line, ";; flags:"), ";")
			return slices.Contains(strings.Fields(flags), "qr")
		}
	}
	return false
}

func (g *Guard) restartDNS() error {
	info, err := os.Lstat(g.DNSBinary)
	native := g.DNSBinary == runtimecheck.Production.Binary
	mode := os.FileMode(0o555)
	if native {
		mode = 0o755
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode {
		return errors.New("fixed DNS binary missing or unsafe; no automatic import")
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != 0 || stat.Gid != 0 {
		return errors.New("DNS binary is not root:wheel")
	}
	if native {
		if _, err := g.Run(g.DNSBinary, "check-service", "-c", runtimecheck.ServiceConfigPath); err != nil {
			return err
		}
		_, err := g.Run("/bin/launchctl", "kickstart", "-k", "system/"+runtimecheck.NativeDNSLabel)
		return err
	}
	if _, err := g.Run(g.DNSBinary, "--test", "--conf-file="+g.DNSConfig); err != nil {
		return err
	}
	_, err = g.Run("/bin/launchctl", "kickstart", "-k", DNSLabel)
	return err
}

func markRebuild(path string) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("unsafe rebuild marker")
	}
	return nil
}

func (g *Guard) rebuildInProgress() string { return g.ForceRebuild + ".in-progress" }

func (g *Guard) rebuildPending() (bool, error) {
	pending := false
	for _, path := range []string{g.ForceRebuild, g.rebuildInProgress()} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("not a regular rebuild marker: %s", path)
		}
		pending = true
	}
	return pending, nil
}

func (g *Guard) RunOnce(ctx context.Context) error {
	if err := g.Config.Validate(); err != nil {
		return err
	}
	release, err := healthcheck.LockState(g.GuardLock)
	if errors.Is(err, healthcheck.ErrBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer release()
	g.ensureDNS()
	if _, err := g.Foreign(); err != nil {
		g.Log("foreign route repair failed: %v", err)
	}
	for attempt := 0; attempt <= 20; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := g.Foreign()
		if ready, _ := g.wiredReady(); err == nil && ready {
			break
		}
		if attempt == 20 {
			return errors.New("network not ready after 60 seconds")
		}
		if err := g.Sleep(ctx, 3*time.Second); err != nil {
			return err
		}
	}
	ready := false
	for attempt := 0; attempt < 3; attempt++ {
		if g.dnsReady() {
			ready = true
			break
		}
		if attempt == 0 {
			if err := g.restartDNS(); err != nil {
				g.Log("DNS recovery refused or failed: %v", err)
			}
		}
		if err := g.Sleep(ctx, 2*time.Second); err != nil {
			return err
		}
	}
	if !ready {
		return errors.New("local DNS listener did not respond")
	}
	bad := !g.fixedRoutesHealthy()
	if !g.matches(guardTarget, g.WiredGateway, g.WiredInterface) {
		bad = true
	}
	// A slow DNS scan must not defer recovery until every domain has timed out.
	// These checks use local interface/route state and add no network probes.
	lastForeignCheck := g.Now()
	if err := g.domains(ctx, func() {
		if g.Now().Sub(lastForeignCheck) < 2*time.Second {
			return
		}
		if _, err := g.Foreign(); err != nil {
			g.Log("foreign route repair during domain scan failed: %v", err)
		}
		lastForeignCheck = g.Now()
	}); err != nil {
		bad = true
		g.Log("domestic scan incomplete: %v", err)
	}
	// Recheck foreign routing after a possibly long domain scan.
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := g.Foreign(); err != nil {
		return err
	}
	if bad {
		if err := markRebuild(g.ForceRebuild); err != nil {
			return err
		}
	}
	pending, err := g.rebuildPending()
	if err != nil {
		return err
	}
	if pending || g.updateDue() {
		details, _ := g.Run("/bin/launchctl", "print", ChinaLabel)
		if !strings.Contains(details, "state = running") {
			if _, err := g.Run("/bin/launchctl", "kickstart", ChinaLabel); err != nil {
				return err
			}
		}
	}
	_, err = g.Foreign()
	return err
}

func (g *Guard) Rebuild(ctx context.Context) error {
	if err := g.Config.Validate(); err != nil {
		return err
	}
	release, err := healthcheck.LockState(g.ChinaLock)
	if errors.Is(err, healthcheck.ErrBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer release()
	if g.Updates != nil && g.pendingUpdate() {
		if err := g.syncAddresses(ctx); err != nil {
			return err
		}
	}
	var prefixes []netip.Prefix
	for _, path := range []string{g.ChinaList, g.ExtraList} {
		lines, err := ReadLines(path)
		if err != nil {
			return err
		}
		for _, line := range lines {
			p, err := policy.ParsePrefix(line)
			if err != nil {
				return err
			}
			prefixes = append(prefixes, p)
		}
	}
	for attempt := 0; ; attempt++ {
		if ready, _ := g.wiredReady(); ready {
			break
		}
		if attempt == 24 {
			return errors.New("wired network not ready after 120 seconds")
		}
		if err := g.Sleep(ctx, 5*time.Second); err != nil {
			return err
		}
	}
	pending, err := g.rebuildPending()
	if err != nil {
		return err
	}
	if !pending && g.fixedRoutesHealthy() {
		if g.updateDue() {
			if err := g.syncAddresses(ctx); err != nil {
				g.Log("domestic address synchronization deferred: %v", err)
				if g.pendingUpdate() {
					return err
				}
			}
		}
		return g.domains(ctx, nil)
	}
	// Claim this pass before changing routes. A later request can then use
	// ForceRebuild while the in-progress marker survives a worker restart.
	active := g.rebuildInProgress()
	if err := os.Rename(g.ForceRebuild, active); err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if err := markRebuild(active); err != nil {
			return err
		}
	}
	if err := g.rebuildPrefixes(ctx, prefixes); err != nil {
		return errors.Join(err, os.Rename(active, g.ForceRebuild))
	}
	return os.Remove(active)
}

func (g *Guard) rebuildPrefixes(ctx context.Context, prefixes []netip.Prefix) error {
	failed := 0
	for _, prefix := range prefixes {
		if err := ctx.Err(); err != nil {
			return err
		}
		kind, target := "-net", prefix.String()
		if prefix.Bits() == 32 {
			kind, target = "-host", prefix.Addr().String()
		}
		g.Run("/sbin/route", "-n", "delete", kind, "-ifscope", g.WiFiInterface, target, g.WiredGateway)
		g.Run("/sbin/route", "-n", "delete", kind, target, g.WiredGateway)
		if _, err := g.Run("/sbin/route", "-n", "add", kind, target, g.WiredGateway, "-ifp", g.WiredInterface); err != nil {
			failed++
		}
	}
	if err := g.domains(ctx, nil); err != nil {
		return err
	}
	g.Log("domestic rebuild completed prefixes=%d failures=%d", len(prefixes), failed)
	if failed > 0 {
		return fmt.Errorf("%d domestic route additions failed", failed)
	}
	return ctx.Err()
}
