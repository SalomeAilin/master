package statuspage

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"network-owned-engine/internal/healthcheck"
)

//go:embed page.html
var pageHTML string

var page = template.Must(template.New("status").Parse(pageHTML))

func (r Report) HTML() ([]byte, error) {
	var b bytes.Buffer
	if err := page.Execute(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writableFile(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return errors.New("unsafe status output")
	}
	return nil
}

func atomicWrite(path string, data []byte) error {
	if err := writableFile(path); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp.")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

const logLimit = 1 << 20

// Snapshot is the existing state file plus a receipt written only after the
// HTML is published. Administrators need not read privacy-protected Documents.
type Snapshot struct {
	State                string
	Checks, Domains      []Row
	Checked, Published   time.Time
	HTMLPath, HTMLSHA256 string
	HTMLBytes            int64
}

// CheckCoverage compares a newly published report with the expected online checks
// and the configured domain list. A domain may have several address rows.
func (s Snapshot) CheckCoverage(nativeDNS bool, domainPath string) error {
	seen := make(map[string]bool, len(s.Checks))
	for _, row := range s.Checks {
		if row.Name == "" || seen[row.Name] {
			return fmt.Errorf("empty or duplicate status check %q", row.Name)
		}
		seen[row.Name] = true
	}
	for _, name := range RequiredChecks(nativeDNS) {
		if !seen[name] {
			return fmt.Errorf("status receipt missing check %q", name)
		}
	}
	data, err := boundedRead(domainPath)
	if err != nil {
		return err
	}
	names := lines(data)
	if len(names) == 0 || len(names) > 256 {
		return errors.New("invalid domain list for status acceptance")
	}
	clear(seen)
	for _, row := range s.Domains {
		seen[row.Name] = true
	}
	for _, name := range names {
		if !seen[name] {
			return fmt.Errorf("status receipt missing domain %q", name)
		}
	}
	return nil
}

// RecordFailure uses the existing user log when publication fails. The status
// worker has no root-owned stdout/stderr files and must not need root to start.
func RecordFailure(statePath, logPath string, cause error) error {
	if !filepath.IsAbs(statePath) || !filepath.IsAbs(logPath) || statePath == logPath {
		return errors.New("invalid status failure log paths")
	}
	release, err := healthcheck.LockState(statePath + ".lock")
	if err != nil {
		return err
	}
	defer release()
	detail := strings.ReplaceAll(cause.Error(), "\n", " ")
	if len(detail) > 4096 {
		detail = detail[:4096]
	}
	return appendLog(logPath, fmt.Sprintf("%s state=ERROR details=%q\n", time.Now().Format("2006-01-02 15:04:05"), detail))
}

// appendLog bounds the program's own history to one file and three archives.
// Unknown paths and oversized preexisting archives are preserved for review.
func appendLog(path, line string) error {
	if len(line) > 8192 {
		return errors.New("status log entry too large")
	}
	slot := 3
	for i := 0; i <= 3; i++ {
		name := path
		if i > 0 {
			name = fmt.Sprintf("%s.%d", path, i)
		}
		if err := writableFile(name); err != nil {
			return err
		}
		info, err := os.Stat(name)
		switch {
		case os.IsNotExist(err):
			slot = min(slot, i)
		case err != nil:
			return err
		case info.Size() > logLimit:
			return errors.New("preexisting status log exceeds limit; review before migration")
		}
	}
	if info, err := os.Stat(path); err == nil && info.Size()+int64(len(line)) > logLimit {
		// A partial rotation leaves an empty slot. Resume there to preserve archives
		// that moved successfully on the previous attempt.
		for i := slot - 1; i >= 0; i-- {
			from := path
			if i > 0 {
				from = fmt.Sprintf("%s.%d", path, i)
			}
			to := fmt.Sprintf("%s.%d", path, i+1)
			if err := os.Rename(from, to); err != nil {
				return err
			}
		}
	}
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

// Publish serializes manual and launchd writers and atomically replaces the
// existing page. The summary excludes volatile timings, avoiding a log per tick.
func (r Report) Publish(htmlPath, statePath, logPath string) error {
	for _, path := range []string{htmlPath, statePath, logPath} {
		if !filepath.IsAbs(path) {
			return errors.New("status outputs require absolute paths")
		}
	}
	if htmlPath == statePath || htmlPath == logPath || statePath == logPath {
		return errors.New("status output paths must differ")
	}
	release, err := healthcheck.LockState(statePath + ".lock")
	if err != nil {
		return err
	}
	defer release()
	html, err := r.HTML()
	if err != nil {
		return err
	}
	if err := atomicWrite(htmlPath, html); err != nil {
		return err
	}
	digest := sha256.Sum256(html)
	summary := Snapshot{State: r.State, Checks: append([]Row(nil), r.Checks...), Domains: r.Domains,
		Checked: r.Updated, Published: time.Now(), HTMLPath: htmlPath, HTMLSHA256: fmt.Sprintf("%x", digest), HTMLBytes: int64(len(html))}
	for i := range summary.Checks {
		if strings.HasPrefix(summary.Checks[i].Name, "https://") {
			summary.Checks[i].Detail, _, _ = strings.Cut(summary.Checks[i].Detail, ";")
		}
	}
	data, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	previous, err := boundedRead(statePath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var prior Snapshot
	if json.Unmarshal(previous, &prior) == nil && prior.State == summary.State && slices.Equal(prior.Checks, summary.Checks) && slices.Equal(prior.Domains, summary.Domains) {
		return atomicWrite(statePath, data)
	}
	var issues []Row
	count := 0
	for _, row := range slices.Concat(r.Checks, r.Domains) {
		if row.State != "bad" && row.State != "drift" && row.State != "unknown" {
			continue
		}
		count++
		if len(issues) < 6 {
			row.Name = row.Name[:min(len(row.Name), 128)]
			row.Detail = row.Detail[:min(len(row.Detail), 256)]
			row.Address = row.Address[:min(len(row.Address), 45)]
			issues = append(issues, row)
		}
	}
	issueData, err := json.Marshal(issues)
	if err != nil {
		return err
	}
	for len(issueData) > 6000 {
		issues = issues[:len(issues)-1]
		issueData, _ = json.Marshal(issues)
	}
	line := fmt.Sprintf("%s state=%s checks=%d domains=%d issues=%d details=%s\n", r.Updated.Format("2006-01-02 15:04:05"), r.State, len(r.Checks), len(r.Domains), count, issueData)
	if err := appendLog(logPath, line); err != nil {
		return err
	}
	return atomicWrite(statePath, data)
}
