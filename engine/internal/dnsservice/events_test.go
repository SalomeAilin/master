package dnsservice

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestQueryLogKeepsLargeAddressBatch(t *testing.T) {
	q := question(strings.Repeat("x", 55)+"."+strings.Repeat("y", 55)+"."+strings.Repeat("z", 55)+".example.cn.", dns.TypeA)
	m := responseFor(q, 0)
	for i := 1; i <= 48; i++ {
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.IPv4(11, 1, 1, byte(i))})
	}
	l := QueryLogger{Path: filepath.Join(t.TempDir(), "query.log")}
	if err := os.WriteFile(l.Path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(q, m, "127.0.0.1:32000", false, 0, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(l.Path)
	if err != nil || len(data) <= 8192 || strings.Count(string(data), " reply ") != 48 || !strings.Contains(string(data), " is 11.1.1.48\n") {
		t.Fatal(len(data), err)
	}
}

func TestServerRecordsGapAfterQueryLogWriteFailure(t *testing.T) {
	r := resolverFixture(t)
	l := &QueryLogger{Path: filepath.Join(t.TempDir(), "query.log")}
	s := Server{Resolver: r, Logger: l, Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, ctx: context.Background(), busy: make(chan struct{}, 2)}
	r.Exchange = func(_ context.Context, q *dns.Msg, _ netip.Addr, _, _ string) (*dns.Msg, error) {
		return answer(q, 60), nil
	}
	w := udpReply{msg: make(chan *dns.Msg, 1)}
	request := func() {
		s.ServeDNS(w, question("answer.example.cn.", dns.TypeA))
		if m := <-w.msg; m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Fatal(m)
		}
	}
	request()
	request()
	if !s.logFailed.Load() {
		t.Fatal("write failure was not reported")
	}
	if err := os.WriteFile(l.Path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	request()
	request()
	data, err := os.ReadFile(l.Path)
	if err != nil || s.logFailed.Load() || strings.Count(string(data), "log_gap reason=write_error dropped_batches=2\n") != 1 || strings.Count(string(data), "query[TYPE1]") != 2 {
		t.Fatal(err, string(data))
	}
}

func TestQueryLogReportsCapacityGapsAndKeepsHardLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, QueryLogLimit-1); err != nil {
		t.Fatal(err)
	}
	l := &QueryLogger{Path: path}
	q := question("example.cn.", dns.TypeA)
	for range 3 {
		if err := l.Write(q, answer(q, 60), "127.0.0.1:123", false, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != QueryLogLimit-1 {
		t.Fatalf("batch crossed hard limit: %v %v", info, err)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := l.Write(q, answer(q, 60), "127.0.0.1:123", false, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "log_gap reason=capacity dropped_batches=3\n") != 1 || strings.Count(string(data), "query[TYPE1]") != 2 {
		t.Fatalf("capacity summary or resumed queries missing: %q", data)
	}
}

func TestQueryLogWriterProcess(t *testing.T) {
	path := os.Getenv("NETWORK_QUERY_LOG_TEST_PATH")
	if path == "" {
		t.Skip("child process for the file-lock regression")
	}
	fmt.Println("writer ready")
	q := question("example.cn.", dns.TypeA)
	if err := (&QueryLogger{Path: path}).Write(q, answer(q, 60), "127.0.0.1:123", false, 0, nil); err != nil {
		t.Fatal(err)
	}
}

func TestQueryLogWriterWaitsForReclaimAndRestatsSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(QueryLogLimit); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQueryLogWriterProcess$")
	cmd.Env = append(os.Environ(), "NETWORK_QUERY_LOG_TEST_PATH="+path)
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	waited := false
	defer func() {
		cancel()
		if !waited {
			<-done
		}
	}()
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "writer ready\n" {
		t.Fatal(line, err)
	}
	select {
	case err := <-done:
		waited = true
		t.Fatal("writer bypassed the observer's lock", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	err = <-done
	waited = true
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "query[TYPE1] example.cn") || strings.Contains(string(data), "log_gap") {
		t.Fatalf("writer used a stale full-file snapshot: %q %v", data, err)
	}
}
