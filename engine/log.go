package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

type privateLog struct {
	mu           sync.Mutex
	path         string
	limit        int64
	archives     int
	file         *os.File
	size         int64
	closed       bool
	needsNewline bool
}

func openPrivateLog(path string, limit int64, archives int) (*privateLog, error) {
	if limit < 1024 || archives < 0 || archives > 32 {
		return nil, errors.New("invalid log retention")
	}
	l := &privateLog{path: path, limit: limit, archives: archives}
	for i := 0; i <= archives; i++ {
		info, err := os.Lstat(l.name(i))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil && !info.Mode().IsRegular() {
			return nil, errors.New("log path is not a regular file")
		}
	}
	if err := l.open(); err != nil {
		return nil, err
	}
	if l.size > limit {
		if err := l.rotate(); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, nil
}

func (l *privateLog) name(index int) string {
	if index == 0 {
		return l.path
	}
	return fmt.Sprintf("%s.%d", l.path, index)
}
func (l *privateLog) open() error {
	fd, err := syscall.Open(l.path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), l.path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return errors.New("unsafe log file")
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	l.needsNewline = false
	if info.Size() > 0 {
		var tail [1]byte
		if _, err := f.ReadAt(tail[:], info.Size()-1); err != nil {
			f.Close()
			return err
		}
		l.needsNewline = tail[0] != '\n'
	}
	l.file = f
	l.size = info.Size()
	return nil
}
func (l *privateLog) rotate() error {
	// Each rename leaves an empty slot. On retry, fill the nearest one so
	// archives that already moved keep their place, even after a restart.
	slot := l.archives
	for i := 0; i <= l.archives; i++ {
		info, err := os.Lstat(l.name(i))
		if errors.Is(err, os.ErrNotExist) {
			slot = min(slot, i)
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("unsafe log archive")
		}
	}
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		if err != nil {
			return err
		}
	}
	if l.archives == 0 {
		if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for i := slot; i > 0; i-- {
		if err := os.Rename(l.name(i-1), l.name(i)); err != nil {
			return err
		}
	}
	return l.open()
}
func (l *privateLog) Write(data []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	original := len(data)
	if l.closed {
		return 0, os.ErrClosed
	}
	if int64(len(data)) > l.limit {
		marker := []byte(" [entry truncated]\n")
		data = append(append([]byte{}, data[:int(l.limit)-len(marker)]...), marker...)
	}
	size := int64(len(data))
	if l.needsNewline {
		size++
	}
	if l.file == nil || l.size+size > l.limit {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	if l.needsNewline && len(data) > 0 {
		n, err := l.file.Write([]byte{'\n'})
		l.size += int64(n)
		if err != nil {
			return 0, err
		}
		l.needsNewline = false
	}
	n, err := l.file.Write(data)
	l.size += int64(n)
	if err != nil {
		if n > 0 {
			l.needsNewline = data[n-1] != '\n'
		}
		return n, err
	}
	return original, nil
}
func (l *privateLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

type eventLog struct {
	writer io.Writer
	mu     sync.Mutex
}

// A missing timing group identifies a reused or unmeasured connection.
// Zero durations on a measured connection must still be recorded.
type connectionTiming struct {
	TCP       float64 `json:"tcp_connect_ms"`
	Total     float64 `json:"dial_total_ms"`
	Attempts  int     `json:"dial_attempts"`
	Selection string  `json:"node_selection"`
}

type logEntry struct {
	Time        string `json:"time"`
	Event       string `json:"event"`
	ID          uint64 `json:"id,omitempty"`
	From        string `json:"from,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Target      string `json:"target,omitempty"`
	Interface   string `json:"interface,omitempty"`
	Outbound    string `json:"outbound,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Reused      *bool  `json:"reused,omitempty"`
	*connectionTiming
	Error    string `json:"error,omitempty"`
	Version  string `json:"version,omitempty"`
	Listener string `json:"listener,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

var logEntries = sync.Pool{New: func() any { return new(logEntry) }}

func (l *eventLog) write(event string, id uint64, fields *logEntry) {
	entry := logEntries.Get().(*logEntry)
	if fields != nil {
		*entry = *fields
	}
	defer func() {
		// Drop addresses and timing pointers before reusing the encoder input.
		*entry = logEntry{}
		logEntries.Put(entry)
	}()
	entry.Time, entry.Event, entry.ID = time.Now().UTC().Format(time.RFC3339Nano), event, id
	// Encoder writes one complete JSON line. The file writer already
	// serializes that write together with size checks and rotation.
	if _, private := l.writer.(*privateLog); !private {
		l.mu.Lock()
		defer l.mu.Unlock()
	}
	if err := json.NewEncoder(l.writer).Encode(entry); err != nil {
		fmt.Fprintln(os.Stderr, "engine log write failed:", err)
	}
}
