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
// back; the holder writes its pid into the file. It takes nothing (and returns a no-op) when n == 0, when
// the lock files cannot be used, when an ancestor of this process holds one of them, or after maxWait or the
// end of ctx: a limiter must never stop the tests from running.
func acquireSlot(ctx context.Context, dir string, n int, poll, maxWait time.Duration) func() {
	if n == 0 {
		return func() {}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "harnessdocker: PostgreSQL slot limit off: %v\n", err)
		return func() {}
	}
	start, noticed := time.Now(), false
	for {
		for i := 0; i < n; i++ {
			f, err := os.OpenFile(filepath.Join(dir, "slot-"+strconv.Itoa(i)), os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				fmt.Fprintf(os.Stderr, "harnessdocker: PostgreSQL slot limit off: %v\n", err)
				return func() {}
			}
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				if f.Truncate(0) == nil {
					_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())), 0)
				}
				return func() {
					_ = f.Truncate(0)
					_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
					_ = f.Close()
				}
			}
			var b [20]byte
			read, _ := f.ReadAt(b[:], 0)
			_ = f.Close()
			if holder, err := strconv.Atoi(string(b[:read])); err == nil && isAncestor(holder) {
				return func() {}
			}
		}
		if time.Since(start) >= maxWait || ctx.Err() != nil {
			fmt.Fprintf(os.Stderr, "harnessdocker: going on without a PostgreSQL slot after %s (all %d in %s are taken)\n", time.Since(start).Round(time.Second), n, dir)
			return func() {}
		}
		if !noticed && time.Since(start) >= noticeAt {
			noticed = true
			fmt.Fprintf(os.Stderr, "harnessdocker: waiting for one of %d PostgreSQL slots in %s (%s=%d)\n", n, dir, MaxEnv, n)
		}
		time.Sleep(poll)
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
