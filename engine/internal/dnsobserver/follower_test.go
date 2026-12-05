package dnsobserver

import (
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"network-owned-engine/internal/dnsservice"
)

func step(t *testing.T, f *Follower) {
	t.Helper()
	if _, err := f.Step(); err != nil {
		t.Fatal(err)
	}
}

func TestFollowerReadsAppendImmediatelyAfterReclaim(t *testing.T) {
	f, bound, path, _ := follower(t)
	f.MaxBytes = 64
	step(t, f)
	info, err := os.Stat(path)
	if err != nil || info.Size() != 0 {
		t.Fatalf("initial reclaim: %v %v", info, err)
	}
	appendLine(t, path, "network-dns[7]: 2 c query[TYPE1] video.cn from c\nnetwork-dns[7]: 2 c reply shared.example is 223.5.5.5\n")
	for range 4 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"video.cn", "223.5.5.5"}}) {
		t.Fatal("append between reclaim and the next read was lost or replayed", *bound)
	}
}

func TestFollowerKeepsPartialLineUntilItCompletes(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	f.MaxBytes = 128
	appendLine(t, path, "network-dns[7]: 2 c query[TYPE1] video.cn from c\nnetwork-dns[7]: 2 c reply shared.example is 223.5.5.")
	for range 4 {
		step(t, f)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() < f.MaxBytes {
		t.Fatalf("unterminated record was removed: %v %v", info, err)
	}
	appendLine(t, path, "5\n")
	step(t, f)
	step(t, f)
	if !reflect.DeepEqual(*bound, []binding{{"video.cn", "223.5.5.5"}}) {
		t.Fatal("partial response lost its query", *bound)
	}
}

func TestFollowerKeepsQueryIdentityAcrossOwnReclaim(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	f.MaxBytes = 100
	appendLine(t, path, "network-dns[7]: 2 c query[TYPE1] video.cn from c\n")
	step(t, f)
	step(t, f)
	appendLine(t, path, "network-dns[7]: 2 c reply shared.example is 223.5.5.5\n")
	for range 3 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"video.cn", "223.5.5.5"}}) {
		t.Fatal("own reclaim broke an in-flight CNAME query", *bound)
	}
}

func TestFollowerSkipsOversizedRecordThroughNewline(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	f.MaxBytes = 128
	start := f.position
	prefix := strings.Repeat("x", 2*maxPartialLine+1)
	appendLine(t, path, prefix)
	for f.position-start < int64(len(prefix)) {
		before := f.position
		step(t, f)
		if read := f.position - before; read <= 0 || read > int64(f.reader.Size()) || len(f.partial) > maxPartialLine {
			t.Fatalf("oversized record read in %d bytes, retained %d", read, len(f.partial))
		}
	}
	step(t, f)
	if f.lineBytes != int64(len(prefix)) || len(f.partial) != 0 || f.position <= start {
		t.Fatalf("unterminated legacy record: counted %d, retained %d, position %d", f.lineBytes, len(f.partial), f.position)
	}
	const tail = "network-dns[7]: 2 c reply stale.cn is 223.5.5.5"
	appendLine(t, path, tail+"\nnetwork-dns[7]: 3 c reply fresh.cn is 119.29.29.29\n")
	for range 3 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"fresh.cn", "119.29.29.29"}}) || f.lineBytes != 0 {
		t.Fatal("did not resume at the next record", *bound, f.lineBytes)
	}
	log, err := os.ReadFile(f.Log.path)
	if err != nil || !strings.Contains(string(log), fmt.Sprintf("skipped oversized record bytes=%d", len(prefix)+len(tail))) {
		t.Fatal("missing length of skipped record", err, string(log))
	}
}

func TestNativeFollowerReclaimsAnOversizedFragmentAtEOF(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	f.NativeWriter = true
	f.MaxBytes = 128
	const size = maxPartialLine + 1
	appendLine(t, path, strings.Repeat("x", size))
	for range size/f.reader.Size() + 2 {
		step(t, f)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != 0 || f.lineBytes != 0 || len(*bound) != 0 {
		t.Fatal("could not reclaim native fragment", info, f.lineBytes, *bound, err)
	}
	log, err := os.ReadFile(f.Log.path)
	if err != nil || !strings.Contains(string(log), fmt.Sprintf("discarded incomplete native record bytes=%d", size)) {
		t.Fatal("missing count of discarded bytes", err, string(log))
	}
}

func TestFollowerExternalTruncateDropsOldPartialAndIdentity(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	appendLine(t, path, "network-dns[7]: 2 c query[TYPE1] video.cn from c\nnetwork-dns[7]: 2 c reply shared.example is 223.5.5.")
	for range 3 {
		step(t, f)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	step(t, f)
	appendLine(t, path, "5\nnetwork-dns[7]: 2 c reply shared.example is 223.5.5.5\nnetwork-dns[7]: 3 c reply fresh.cn is 119.29.29.29\n")
	for range 5 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"fresh.cn", "119.29.29.29"}}) {
		t.Fatal("external truncation inherited old query state", *bound)
	}
}

func TestFollowerDoesNotReclaimBelowHighWater(t *testing.T) {
	f, _, path, _ := follower(t)
	step(t, f)
	f.MaxBytes = 1024
	appendLine(t, path, strings.Repeat("#", 400)+"\n")
	step(t, f)
	step(t, f)
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		t.Fatalf("small log was reclaimed: %v %v", info, err)
	}
}

func TestFollowerReclaimsAtHighWaterBeforeHardLimit(t *testing.T) {
	f, _, path, _ := follower(t)
	step(t, f)
	f.MaxBytes = 1024
	appendLine(t, path, strings.Repeat("#", 700)+"\n")
	step(t, f)
	info, err := os.Stat(path)
	if err != nil || info.Size() < 768 || info.Size() >= 1024 {
		t.Fatalf("invalid high-water fixture: %v %v", info, err)
	}
	step(t, f)
	info, err = os.Stat(path)
	if err != nil || info.Size() != 0 {
		t.Fatalf("consumed log was not reclaimed at high water: %v %v", info, err)
	}
}

func TestFollowerRechecksUnreadAppendBeforeReclaim(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	appendLine(t, path, "network-dns[7]: 2 c query[TYPE1] video.cn from c\nnetwork-dns[7]: 2 c reply shared.example is 223.5.5.5\n")
	if freed, err := f.reclaim(); err != nil || freed != 0 {
		t.Fatal("append after EOF was reclaimed", freed, err)
	}
	for range 3 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"video.cn", "223.5.5.5"}}) {
		t.Fatal(*bound)
	}
}

func TestFollowerDefersReclaimWhileWriterHoldsLock(t *testing.T) {
	f, _, path, _ := follower(t)
	step(t, f)
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := syscall.Flock(int(writer.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if freed, err := f.reclaim(); err != nil || freed != 0 {
		t.Fatal("reclaim overlapped an active writer", freed, err)
	}
	if err := syscall.Flock(int(writer.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if freed, err := f.reclaim(); err != nil || freed == 0 {
		t.Fatal("reclaim did not resume after writer released lock", freed, err)
	}
}

func TestFollowerNeverReclaimsAReplacementOrLinkedFile(t *testing.T) {
	for _, kind := range []string{"replacement", "symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			f, _, path, _ := follower(t)
			step(t, f)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "replacement":
				err = os.WriteFile(path, original, 0o600)
			case "symlink":
				err = os.Symlink(path+".old", path)
			case "hardlink":
				err = os.Link(path+".old", path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if freed, _ := f.reclaim(); freed != 0 {
				t.Fatal("unverified path was reclaimed", freed)
			}
			for _, name := range []string{path, path + ".old"} {
				data, err := os.ReadFile(name)
				if err != nil || string(data) != string(original) {
					t.Fatalf("%s changed: %q %v", name, data, err)
				}
			}
		})
	}
}

func TestNativeWriterAndFollowerKeepQueriesAcrossRepeatedReclaims(t *testing.T) {
	f, bound, path, _ := follower(t)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	step(t, f)
	f.MaxBytes = 2048
	l := &dnsservice.QueryLogger{Path: path}
	var writers sync.WaitGroup
	defer writers.Wait()
	for round := range 10 {
		done := make(chan error, 1)
		writers.Add(1)
		go func() {
			defer writers.Done()
			for i := range 50 {
				name := fmt.Sprintf("video-%d.cn.", round*50+i)
				q := new(dns.Msg)
				q.SetQuestion(name, dns.TypeA)
				m := new(dns.Msg)
				m.SetReply(q)
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("223.5.5.5")}}
				if err := l.Write(q, m, "127.0.0.1:123", false, 0, nil); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		finished := false
		deadline := time.Now().Add(5 * time.Second)
		for {
			step(t, f)
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				finished = true
			default:
			}
			if finished && len(*bound) == (round+1)*50 {
				// The next EOF may reclaim this batch; the next producer can append
				// before the reader runs again, as it does in the real service.
				step(t, f)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("queries were lost or replayed: round=%d bindings=%d", round, len(*bound))
			}
			runtime.Gosched()
		}
	}
	seen := map[string]bool{}
	for _, b := range *bound {
		if seen[b.domain] || b.ip != "223.5.5.5" {
			t.Fatal("duplicate or incorrect binding", b)
		}
		seen[b.domain] = true
	}
	data, err := os.ReadFile(f.Log.path)
	if err != nil || strings.Count(string(data), "query log reclaimed") < 2 {
		t.Fatalf("test did not exercise repeated reclaim: %q %v", data, err)
	}
}

func TestNativeLogRecoversFromPartialTailAtCapacity(t *testing.T) {
	f, bound, path, _ := follower(t)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	f.NativeWriter = true
	f.MaxBytes = dnsservice.QueryLogLimit
	const tail = "network-dns[7]: 2 client reply stale.cn is 223.5.5.5"
	if err := os.Truncate(path, f.MaxBytes-int64(len(tail))-4); err != nil {
		t.Fatal(err)
	}
	if err := f.openAtEnd(); err != nil {
		t.Fatal(err)
	}
	appendLine(t, path, tail)
	step(t, f)
	logger := dnsservice.QueryLogger{Path: path}
	q := new(dns.Msg)
	q.SetQuestion("video.douyin.com.", dns.TypeA)
	msg := new(dns.Msg)
	msg.SetReply(q)
	rr, err := dns.NewRR("video.douyin.com. 60 IN A 223.5.5.5")
	if err != nil {
		t.Fatal(err)
	}
	msg.Answer = []dns.RR{rr}
	write := func() {
		t.Helper()
		if err := logger.Write(q, msg, "client", false, time.Millisecond, nil); err != nil {
			t.Fatal(err)
		}
	}
	write()
	step(t, f)
	st, err := os.Stat(path)
	if err != nil || st.Size() != 0 || len(f.partial) != 0 || len(*bound) != 0 {
		t.Fatal("abandoned fragment not safely reclaimed", st, err, *bound)
	}
	write()
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "log_gap reason=capacity dropped_batches=1") {
		t.Fatal(string(data), err)
	}
	for range 4 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"video.douyin.com", "223.5.5.5"}}) {
		t.Fatal(*bound)
	}
}

func TestNativeLogRetainsPartialWhileWriterHoldsLock(t *testing.T) {
	f, bound, path, _ := follower(t)
	step(t, f)
	f.NativeWriter = true
	f.MaxBytes = 64
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := syscall.Flock(int(writer.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString("network-dns[7]: 2 c reply video.cn is 223.5.5."); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		step(t, f)
	}
	if len(f.partial) == 0 {
		t.Fatal("in-flight line was discarded")
	}
	if _, err := writer.WriteString("5\n"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(writer.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		step(t, f)
	}
	if !reflect.DeepEqual(*bound, []binding{{"video.cn", "223.5.5.5"}}) {
		t.Fatal(*bound)
	}
}
