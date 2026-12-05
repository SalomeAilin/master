// Package evidence correlates proxy decisions with actual kernel connections.
// macOS may hide the socket table from an unprivileged caller; missing evidence
// is reported as an error rather than a successful routing check.
package evidence

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"network-owned-engine/internal/runtimecheck"
	"network-owned-engine/internal/service"
)

const (
	engineLog = "/var/log/network-domain-proxy/service.log"
	proxy     = "127.0.0.1:17890"
)

type probeResult struct {
	Host                string           `json:"host"`
	CertificateVerified bool             `json:"certificate_verified"`
	Status              string           `json:"status"`
	Seconds             float64          `json:"seconds_to_response_headers_including_socket_inspection"`
	OutboundLog         []map[string]any `json:"outbound_log"`
	NewSockets          []string         `json:"new_external_tcp_sockets"`
	Attribution         string           `json:"socket_attribution"`
}

func Run(args []string) error {
	flags := flag.NewFlagSet("evidence", flag.ContinueOnError)
	output := flags.String("output", "", "also write the report to this new file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected evidence arguments")
	}
	report, err := collect()
	if err == nil {
		var data []byte
		if data, err = json.MarshalIndent(report, "", "  "); err == nil {
			data = append(data, '\n')
			if *output != "" {
				err = service.WriteNew(*output, data)
			}
			os.Stdout.Write(data)
		}
	}
	return err
}

func command(args ...string) (string, error) {
	return runtimecheck.RunContext(context.Background(), 10*time.Second, args...)
}

func productionPID(run func(...string) (string, error)) (string, error) {
	out, err := run("/bin/launchctl", "print", runtimecheck.ProxyLabel)
	if err != nil {
		return "", err
	}
	info := service.ParseLaunch(out)
	args := info.Arguments
	if info.State != "running" || info.PID <= 0 || info.Program != runtimecheck.Production.Binary || len(args) < 4 || args[0] != info.Program || args[1] != "run" || !slices.Equal(args[len(args)-2:], []string{"-c", runtimecheck.Production.Config}) {
		return "", errors.New("production proxy job has no verified running engine")
	}
	return strconv.Itoa(info.PID), nil
}

func collect() (map[string]any, error) {
	pid, err := productionPID(command)
	if err != nil {
		return nil, err
	}
	allCorrelated := true
	report := map[string]any{"time": time.Now().Format(time.RFC3339), "engine_pid": pid}
	var probes []map[string]any
	for _, host := range []string{"www.douyin.com", "www.csdn.net", "github.com"} {
		var attempts []probeResult
		for i := 0; i < 3; i++ {
			result, err := probe(pid, host)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", host, err)
			}
			attempts = append(attempts, result)
			if result.Attribution == "unique" {
				break
			}
		}
		if attempts[len(attempts)-1].Attribution != "unique" {
			allCorrelated = false
		}
		probes = append(probes, map[string]any{"host": host, "attempts": attempts})
	}
	report["probes"] = probes
	current, err := productionPID(command)
	if err != nil {
		return nil, err
	}
	if current != pid {
		return nil, errors.New("production proxy restarted during sampling")
	}
	report["engine_log_correlated"] = allCorrelated
	report["limitations"] = []string{"Short live sample, not a video playback test",
		"Concurrent browser connections can make socket attribution ambiguous"}
	return report, nil
}

// sockets lists the engine's established external TCP connections as
// "local->remote" with port separators normalized to colons. netstat needs no
// privileges, but macOS can hide the socket table from processes it has not
// granted local network access; lsof, as administrator, is the fallback.
func sockets(pid string) (map[string]bool, error) {
	out, err := command("/usr/sbin/netstat", "-anv", "-p", "tcp")
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(out), "Proto") {
		found := map[string]bool{}
		for _, line := range strings.Split(string(out), "\n") {
			cols := strings.Fields(line)
			if len(cols) < 11 || cols[0] != "tcp4" || cols[5] != "ESTABLISHED" || !strings.Contains(line, ":"+pid+" ") {
				continue
			}
			if socket := colon(cols[3]) + "->" + colon(cols[4]); external(socket) {
				found[socket] = true
			}
		}
		return found, nil
	}
	out, err = command("/usr/sbin/lsof", "-nP", "-a", "-p", pid, "-iTCP", "-sTCP:ESTABLISHED", "-F", "n")
	if code, known := runtimecheck.ExitCode(err); err != nil && !(known && code == 1 && os.Geteuid() == 0) {
		return nil, err
	}
	found := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if socket, ok := strings.CutPrefix(line, "n"); ok && strings.Contains(socket, "->") && external(socket) {
			found[socket] = true
		}
	}
	if len(found) == 0 && os.Geteuid() != 0 {
		return nil, errors.New("kernel socket table unavailable: netstat was filtered and lsof needs administrator rights")
	}
	return found, nil
}

func external(socket string) bool {
	return !strings.HasPrefix(socket, "127.0.0.1:") && strings.HasSuffix(socket, ":443")
}

func colon(address string) string {
	index := strings.LastIndexByte(address, '.')
	if index < 0 {
		return address
	}
	return address[:index] + ":" + address[index+1:]
}

func probe(pid, host string) (probeResult, error) {
	before, err := sockets(pid)
	if err != nil {
		return probeResult{}, err
	}
	started := time.Now()
	connection, err := net.DialTimeout("tcp", proxy, 10*time.Second)
	if err != nil {
		return probeResult{}, err
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(30 * time.Second))
	localPort := connection.LocalAddr().(*net.TCPAddr).Port
	fmt.Fprintf(connection, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
	reader := bufio.NewReader(connection)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/1.1 200") {
		return probeResult{}, fmt.Errorf("proxy refused CONNECT: %q %v", status, err)
	}
	for line := status; line != "\r\n"; {
		if line, err = reader.ReadString('\n'); err != nil {
			return probeResult{}, err
		}
	}
	tlsConnection := tls.Client(&bufferedConn{Conn: connection, reader: reader}, &tls.Config{ServerName: host})
	if err := tlsConnection.Handshake(); err != nil {
		return probeResult{}, err
	}
	// Hold this TLS connection while inspecting the engine's kernel sockets.
	after, err := sockets(pid)
	if err != nil {
		return probeResult{}, err
	}
	var candidates []string
	for socket := range after {
		if !before[socket] {
			candidates = append(candidates, socket)
		}
	}
	slices.Sort(candidates)
	fmt.Fprintf(tlsConnection, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: network-split-verification/1\r\n\r\n", host)
	response, err := bufio.NewReader(tlsConnection).ReadString('\n')
	if err != nil {
		return probeResult{}, err
	}
	result := probeResult{Host: host, CertificateVerified: true, Status: strings.TrimSpace(response),
		Seconds: float64(time.Since(started).Milliseconds()) / 1000, NewSockets: candidates}
	decisions, exact := logDecisions(engineLog, localPort, net.JoinHostPort(host, "443"), started)
	result.correlate(decisions, exact)
	return result, nil
}

func (r *probeResult) correlate(decisions []map[string]any, exact map[string]bool) {
	r.OutboundLog = decisions
	if len(exact) == 0 {
		r.Attribution = "unverified; missing matching proxy connection log"
		return
	}
	r.NewSockets = slices.DeleteFunc(r.NewSockets, func(s string) bool { return !exact[s] })
	r.Attribution = "ambiguous; do not treat candidates as exact attribution"
	if len(exact) == 1 && len(r.NewSockets) == 1 {
		r.Attribution = "unique"
	}
}

func logDecisions(path string, localPort int, target string, started time.Time) ([]map[string]any, map[string]bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	var events []map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		var event map[string]any
		if json.Unmarshal([]byte(line), &event) != nil {
			continue
		}
		stamp, _ := event["time"].(string)
		when, err := time.Parse(time.RFC3339Nano, stamp)
		if err == nil && !when.Before(started) {
			events = append(events, event)
		}
	}
	from := fmt.Sprintf("127.0.0.1:%d", localPort)
	start := -1
	for i := len(events) - 1; i >= 0; i-- {
		if events[i]["event"] == "incoming" && events[i]["from"] == from {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, nil
	}
	id, ok := events[start]["id"].(float64)
	if !ok || id <= 0 {
		return nil, nil
	}
	matchingRoute := false
	var decisions []map[string]any
	exact := map[string]bool{}
	for _, event := range events[start+1:] {
		if event["event"] == "started" {
			return nil, nil
		}
		if event["id"] != id || (event["event"] != "route" && event["event"] != "connected") {
			continue
		}
		if event["event"] == "route" {
			matchingRoute = event["target"] == target
		}
		if !matchingRoute {
			continue
		}
		decisions = append(decisions, event)
		if event["event"] == "connected" {
			exact[fmt.Sprint(event["source"])+"->"+fmt.Sprint(event["destination"])] = true
		}
	}
	return decisions, exact
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
