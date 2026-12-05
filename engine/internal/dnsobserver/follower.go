package dnsobserver

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"
)

const (
	MaxQueryLogBytes = 64 << 20
	maxPartialLine   = 64 << 10
)

// Follower starts at the query log's end and reclaims consumed data at a high
// water mark. External rotation starts a new stream; our own reclaim keeps
// the reader and pending query identities. Configuration changes reload suffixes.
type Follower struct {
	LogPath, ConfigPath string
	MaxBytes            int64
	NativeWriter        bool
	Correlator          *Correlator
	Log                 *Logger
	Sleep               func(time.Duration)

	configInfo os.FileInfo
	file       *os.File
	reader     *bufio.Reader
	inode      uint64
	position   int64
	partial    []byte
	lineBytes  int64
}

// Run returns only on context cancellation or when the configuration cannot
// be read at startup; later errors are logged and retried.
func (f *Follower) Run(ctx context.Context) error {
	suffixes, info, err := loadSuffixes(f.ConfigPath)
	if err != nil {
		return err
	}
	f.Correlator.Suffixes, f.configInfo = suffixes, info
	f.Log.Info("started suffixes=%d", len(suffixes))
	defer f.closeLog()
	for ctx.Err() == nil {
		wait, err := f.Step()
		switch {
		case errors.Is(err, fs.ErrNotExist):
			wait = 200 * time.Millisecond
		case err != nil:
			f.Log.Error("observer error=%v", err)
			wait = 200 * time.Millisecond
		}
		if wait > 0 {
			f.Sleep(wait)
		}
	}
	return nil
}

// Step processes at most one complete line and returns how long to wait.
func (f *Follower) Step() (time.Duration, error) {
	info, err := os.Stat(f.ConfigPath)
	if err != nil {
		return 0, err
	}
	if f.configInfo == nil || !os.SameFile(info, f.configInfo) || info.Size() != f.configInfo.Size() || !info.ModTime().Equal(f.configInfo.ModTime()) || info.Sys().(*syscall.Stat_t).Ctimespec != f.configInfo.Sys().(*syscall.Stat_t).Ctimespec {
		suffixes, loaded, err := loadSuffixes(f.ConfigPath)
		if err != nil {
			return 0, err
		}
		f.Correlator.Suffixes, f.configInfo = suffixes, loaded
		f.Correlator.Clear()
		f.Log.Info("reloaded suffixes=%d", len(suffixes))
	}
	var status syscall.Stat_t
	if err := syscall.Stat(f.LogPath, &status); err != nil {
		return 0, err
	}
	if f.file == nil || f.inode != status.Ino || status.Size < f.position {
		f.Correlator.Clear()
		if err := f.openAtEnd(); err != nil {
			return 0, err
		}
	}
	chunk, err := f.reader.ReadSlice('\n')
	f.position += int64(len(chunk))
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		f.closeLog()
		return 0, err
	}
	if len(chunk) != 0 {
		complete := err == nil
		if complete {
			chunk = chunk[:len(chunk)-1]
		}
		f.consume(chunk, complete)
		return 0, nil
	}
	limit := f.MaxBytes
	if limit <= 0 {
		limit = MaxQueryLogBytes
	}
	highWater := limit - limit/4
	if f.position >= highWater && (f.lineBytes == 0 || f.NativeWriter) {
		partial := f.lineBytes
		reclaimed, err := f.reclaim()
		if err != nil {
			return 0, err
		}
		if reclaimed > 0 {
			if partial != 0 {
				f.Log.Error("query log discarded incomplete native record bytes=%d", partial)
			}
			f.Log.Info("query log reclaimed bytes=%d high_water_bytes=%d limit_bytes=%d", reclaimed, highWater, limit)
			return 0, nil
		}
	}
	return 50 * time.Millisecond, nil
}

// Count an oversized record through its newline without retaining it. A
// fragment from its tail must never be interpreted as a separate DNS reply.
func (f *Follower) consume(chunk []byte, complete bool) {
	f.lineBytes += int64(len(chunk))
	if f.lineBytes > maxPartialLine {
		f.partial = nil
	} else if !complete || len(f.partial) != 0 {
		f.partial = append(f.partial, chunk...)
		chunk = f.partial
	}
	if complete {
		if f.lineBytes > maxPartialLine {
			f.Log.Error("query log skipped oversized record bytes=%d", f.lineBytes)
		} else {
			f.Correlator.ProcessLine(string(chunk))
		}
		f.partial, f.lineBytes = nil, 0
	}
}

// Recheck the opened file under the writer's lock. An append since EOF must be
// consumed first; truncating by path could instead erase a replacement file.
func (f *Follower) reclaim() (int64, error) {
	fd, err := syscall.Open(f.LogPath, syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	writer := os.NewFile(uintptr(fd), f.LogPath)
	defer writer.Close()
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return 0, nil
		}
		return 0, err
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	opened, err := writer.Stat()
	if err != nil {
		return 0, err
	}
	read, err := f.file.Stat()
	if err != nil {
		return 0, err
	}
	current, err := os.Lstat(f.LogPath)
	if err != nil {
		return 0, err
	}
	if !opened.Mode().IsRegular() || opened.Sys().(*syscall.Stat_t).Nlink != 1 ||
		!os.SameFile(opened, read) || !os.SameFile(opened, current) ||
		opened.Size() != f.position || f.reader.Buffered() != 0 || (f.lineBytes != 0 && !f.NativeWriter) {
		return 0, nil
	}
	if err := writer.Truncate(0); err != nil {
		return 0, err
	}
	reclaimed := f.position
	f.position = 0
	// A native writer holds this lock for the whole newline-terminated batch.
	// A fragment at verified EOF cannot still be in flight.
	f.partial, f.lineBytes = nil, 0
	if _, err := f.file.Seek(0, io.SeekStart); err != nil {
		f.closeLog()
		return 0, err
	}
	f.reader.Reset(f.file)
	return reclaimed, nil
}

func (f *Follower) openAtEnd() error {
	f.closeLog()
	file, err := os.Open(f.LogPath)
	if err != nil {
		return err
	}
	var status syscall.Stat_t
	if err := syscall.Fstat(int(file.Fd()), &status); err != nil {
		file.Close()
		return err
	}
	position, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		file.Close()
		return err
	}
	f.file, f.reader, f.inode, f.position = file, bufio.NewReader(file), status.Ino, position
	return nil
}

func (f *Follower) closeLog() {
	if f.file != nil {
		f.file.Close()
	}
	f.file, f.reader, f.inode, f.position, f.partial, f.lineBytes = nil, nil, 0, 0, nil, 0
}
