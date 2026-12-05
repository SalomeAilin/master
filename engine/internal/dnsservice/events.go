package dnsservice

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const QueryLogLimit = 64 << 20

type QueryLogger struct {
	Path           string
	mu             sync.Mutex
	sequence       atomic.Uint64
	droppedBatches uint64
	writeFailures  uint64
}

// AnswerAddresses follows only this query's answer CNAME chain. Authority and
// unrelated additional records never become domestic host routes.
func AnswerAddresses(q *dns.Msg, m *dns.Msg) []string {
	if len(q.Question) != 1 || m == nil || m.Rcode != dns.RcodeSuccess {
		return nil
	}
	name := dns.CanonicalName(q.Question[0].Name)
	if strings.Contains(name, "\\") {
		return nil
	}
	reachable := map[string]bool{name: true}
	for step := 0; step < 32; step++ {
		changed := false
		for _, rr := range m.Answer {
			if c, ok := rr.(*dns.CNAME); ok && reachable[dns.CanonicalName(c.Hdr.Name)] && !reachable[dns.CanonicalName(c.Target)] {
				reachable[dns.CanonicalName(c.Target)] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	var addresses []string
	seen := map[string]bool{}
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && reachable[dns.CanonicalName(a.Hdr.Name)] {
			ip, valid := netip.AddrFromSlice(a.A)
			if valid && publicAddress(ip) && !seen[ip.String()] {
				seen[ip.String()] = true
				addresses = append(addresses, ip.Unmap().String())
				if len(addresses) == 64 {
					break
				}
			}
		}
	}
	return addresses
}

// Answers slower than this record their duration, so a client that gave up
// can be told apart from an upstream that never answered.
const slowAnswer = time.Second

func (l *QueryLogger) Write(q, m *dns.Msg, client string, cached bool, elapsed time.Duration, cause error) error {
	if len(q.Question) != 1 {
		return nil
	}
	id := l.sequence.Add(1)
	prefix := fmt.Sprintf("network-dns[%d]: %d %s ", os.Getpid(), id, client)
	name := strings.TrimSuffix(q.Question[0].Name, ".")
	var batch strings.Builder
	code := -1
	if m != nil {
		code = m.Rcode
	}
	// Replies share this query ID; one timestamp per batch preserves the size cap.
	fmt.Fprintf(&batch, "%s %squery[TYPE%d] %s from %s rcode=%d elapsed_ms=%d cached=%t\n", time.Now().UTC().Format(time.RFC3339Nano), prefix, q.Question[0].Qtype, name, client, code, elapsed.Milliseconds(), cached)
	kind := "reply"
	if cached {
		kind = "cached"
	}
	for _, ip := range AnswerAddresses(q, m) {
		fmt.Fprintf(&batch, "%s%s %s is %s\n", prefix, kind, name, ip)
	}
	if cause != nil {
		text := cause.Error()
		if len(text) > 512 {
			text = text[:512]
		}
		fmt.Fprintf(&batch, "%sfailure %q\n", prefix, text)
	}
	if elapsed >= slowAnswer {
		fmt.Fprintf(&batch, "%selapsed %dms\n", prefix, elapsed.Milliseconds())
	}
	// AnswerAddresses bounds the number of records. Keep the complete batch so
	// the observer can bind every eligible address, including for long names.
	l.mu.Lock()
	defer l.mu.Unlock()
	written, err := l.appendBatch(batch.String())
	if err != nil {
		l.writeFailures++
	} else if written {
		l.droppedBatches = 0
		l.writeFailures = 0
	}
	return err
}

func (l *QueryLogger) appendBatch(text string) (written bool, resultErr error) {
	f, _, err := l.open()
	if err != nil {
		return false, err
	}
	defer func() {
		if err := f.Close(); resultErr == nil {
			resultErr = err
		}
	}()
	// The observer holds this same lock only while verifying EOF and resetting
	// its file cursor. A batch cannot be erased between that check and truncate.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return false, err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if l.droppedBatches > 0 {
		text = fmt.Sprintf("%s network-dns[%d]: log_gap reason=capacity dropped_batches=%d\n", time.Now().UTC().Format(time.RFC3339Nano), os.Getpid(), l.droppedBatches) + text
	}
	if l.writeFailures > 0 {
		// A failed write can leave an incomplete line before both summaries.
		text = fmt.Sprintf("\n%s network-dns[%d]: log_gap reason=write_error dropped_batches=%d\n", time.Now().UTC().Format(time.RFC3339Nano), os.Getpid(), l.writeFailures) + text
	}
	if info.Size()+int64(len(text)) > QueryLogLimit {
		l.droppedBatches++
		return false, nil
	}
	n, err := f.WriteString(text)
	if err == nil && n != len(text) {
		err = io.ErrShortWrite
	}
	return err == nil, err
}

func (l *QueryLogger) Check() error {
	f, _, err := l.open()
	if err != nil {
		return err
	}
	return f.Close()
}

func (l *QueryLogger) open() (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(l.Path, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), l.Path)
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	s := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || s.Nlink != 1 || s.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o007 != 0 {
		f.Close()
		return nil, nil, fmt.Errorf("unsafe DNS query log")
	}
	return f, info, nil
}
