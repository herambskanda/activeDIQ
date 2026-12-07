//go:build !windows

package harnessdocker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// defaultSlotDir is fixed rather than os.TempDir(), so processes with different TMPDIRs still share
// the slots; the uid keeps two users on one host from fighting over file permissions.
func defaultSlotDir() string {
	return filepath.Join("/tmp", "activediq-pg-slots-"+strconv.Itoa(os.Getuid()))
}

// acquireSlot takes an exclusive flock on one of n files in dir and returns the function that gives it
// back; the holder writes its pid into the file. It returns a no-op when n == 0 (limit configured off) or
// when an ancestor of this process holds one of the files. It never returns a go-ahead without a slot: if the
// lock files cannot be used, or ctx ends while every slot is taken, it returns an error and no function.
func acquireSlot(ctx context.Context, dir string, n int, poll time.Duration) (func(), error) {
	if n == 0 {
		return func() {}, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("harnessdocker: PostgreSQL slot directory %s is unusable: %w", dir, err)
	}
	start, noticed := time.Now(), false
	for {
		for i := 0; i < n; i++ {
			f, err := os.OpenFile(filepath.Join(dir, "slot-"+strconv.Itoa(i)), os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				return nil, fmt.Errorf("harnessdocker: PostgreSQL slot file in %s is unusable: %w", dir, err)
			}
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				if f.Truncate(0) == nil {
					_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())), 0)
				}
				return func() {
					_ = f.Truncate(0)
					_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
					_ = f.Close()
				}, nil
			}
			var b [20]byte
			read, _ := f.ReadAt(b[:], 0)
			_ = f.Close()
			if holder, err := strconv.Atoi(string(b[:read])); err == nil && isAncestor(holder) {
				return func() {}, nil
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("harnessdocker: no PostgreSQL slot: waited %s for one of %d slots in %s (all taken by other test processes) until the context ended: %w",
				time.Since(start).Round(time.Second), n, dir, err)
		}
		if !noticed && time.Since(start) >= noticeAt {
			noticed = true
			fmt.Fprintf(os.Stderr, "harnessdocker: waiting for one of %d PostgreSQL slots in %s (%s=%d)\n", n, dir, MaxEnv, n)
		}
		select {
		case <-ctx.Done():
		case <-time.After(poll):
		}
	}
}

// isAncestor reports whether pid is a parent, grandparent, ... of this process, by /proc. Where there is no
// /proc it says no, and the bounded wait still ends.
func isAncestor(pid int) bool {
	for p, i := os.Getppid(), 0; p > 1 && i < 64; i++ {
		if p == pid {
			return true
		}
		b, err := os.ReadFile("/proc/" + strconv.Itoa(p) + "/stat")
		if err != nil {
			return false
		}
		// "pid (command) state ppid ...": the command may hold spaces and parentheses.
		f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		if len(f) < 2 {
			return false
		}
		if p, err = strconv.Atoi(f[1]); err != nil {
			return false
		}
	}
	return false
}
