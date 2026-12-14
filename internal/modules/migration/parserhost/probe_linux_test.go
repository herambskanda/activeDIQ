//go:build linux

package parserhost_test

// The probe stands in for the parser binary in the sandbox integration test: this test binary, copied
// under the parser's name. It speaks the protocol through the real parser skeleton and, told by the
// file's content, does what a compromised parser would.

import (
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skenzeriq/activediq/internal/migrationparser"
	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// leaked names the variables of the parent that are visible here; it must be empty.
func leaked() string {
	var seen []string
	if _, ok := os.LookupEnv("ACTIVEDIQ_TEST_CANARY"); ok {
		seen = append(seen, "ACTIVEDIQ_TEST_CANARY")
	}
	if _, ok := os.LookupEnv("PATH"); ok {
		seen = append(seen, "PATH")
	}
	if _, ok := os.LookupEnv("HOME"); ok {
		seen = append(seen, "HOME")
	}
	return strings.Join(seen, " ")
}

func probeMain() {
	if err := migrationparser.Serve(os.Stdin, os.Stdout, map[string]migrationparser.ParseFunc{"csv": probeParse}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func fact(emit func(wire.Record) error, ref string, value any) error {
	return emit(wire.Record{Ref: ref, Kind: "probe", Name: fmt.Sprint(value), Declared: wire.DeclaredExact})
}

func probeParse(r io.Reader, _ wire.Job, emit func(wire.Record) error) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	command, args, _ := strings.Cut(string(raw), "\n")
	switch command {
	case "echo":
		return fact(emit, "echo", len(raw))
	case "attempts":
		return attempts(strings.Split(args, "\n"), emit)
	case "oom":
		var hold [][]byte
		for {
			b := make([]byte, 4<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			hold = append(hold, b)
			runtime.KeepAlive(hold)
		}
	case "sleep":
		time.Sleep(time.Hour)
	case "threads":
		for {
			go func() {
				runtime.LockOSThread()
				time.Sleep(time.Hour)
			}()
			time.Sleep(time.Millisecond)
		}
	case "die":
		os.Exit(3)
	case "reject":
		return &migrationparser.Rejected{Code: "doctype"}
	case "garbage":
		_, _ = os.Stdout.WriteString("not a frame at all")
		os.Exit(0)
	case "flood":
		for i := 0; ; i++ {
			if err := fact(emit, strconv.Itoa(i), i); err != nil {
				return err
			}
		}
	}
	return &migrationparser.Rejected{Code: "unknown_command"}
}

// attempts reports the outcome of every thing the sandbox must refuse. args: a TCP address that listens
// on the host, and a host directory that is writable by everyone.
func attempts(args []string, emit func(wire.Record) error) error {
	outcome := func(err error) string {
		if err == nil {
			return "succeeded"
		}
		return "failed: " + err.Error()
	}
	dial := func(network, address string) string {
		c, err := net.DialTimeout(network, address, 2*time.Second)
		if err == nil {
			_ = c.Close()
		}
		return outcome(err)
	}
	write := func(path string) string { return outcome(os.WriteFile(path, []byte("x"), 0o600)) }
	root, err := os.ReadDir("/")
	if err != nil {
		return err
	}
	var names []string
	for _, e := range root {
		names = append(names, e.Name())
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return err
	}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &caps[0]); err != nil {
		return err
	}
	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil {
		return err
	}
	seccomp, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
	if err != nil {
		return err
	}
	_, _, clone3 := unix.RawSyscall(unix.SYS_CLONE3, 0, 0, 0)
	_, _, x32 := unix.RawSyscall(0x40000000|unix.SYS_GETPID, 0, 0, 0)
	socket := func(domain int) string {
		fd, err := unix.Socket(domain, unix.SOCK_STREAM, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
		return outcome(err)
	}
	_, pairErr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	for ref, v := range map[string]any{
		"socket_unix":      socket(unix.AF_UNIX),
		"socket_inet":      socket(unix.AF_INET),
		"socket_vsock":     socket(unix.AF_VSOCK),
		"socketpair":       outcome(pairErr),
		"seccomp":          seccomp,
		"threads":          startThreads(8),
		"unshare_user":     outcome(unix.Unshare(unix.CLONE_NEWUSER)),
		"clone_user":       outcome(rawClone(unix.CLONE_NEWUSER)),
		"clone_net":        outcome(rawClone(unix.CLONE_NEWNET)),
		"clone3":           outcome(clone3),
		"x32_table":        outcome(x32),
		"core_limit":       core.Max,
		"connect_host":     dial("tcp", args[0]),
		"connect_external": dial("tcp", "192.0.2.1:80"),
		"write_new":        write("/evil"),
		"write_self":       write("/confined"),
		"write_host_dir":   write(args[1] + "/evil"),
		"mkdir":            outcome(os.Mkdir("/d", 0o700)),
		"mount":            outcome(unix.Mount("tmpfs", "/", "tmpfs", 0, "")),
		"root":             strings.Join(names, ","),
		"pid":              os.Getpid(),
		"no_new_privs":     nnp,
		"capabilities":     caps[0].Effective | caps[1].Effective | caps[0].Permitted | caps[1].Permitted,
		"environment":      leaked(),
	} {
		if err := fact(emit, ref, v); err != nil {
			return err
		}
	}
	return nil
}

// rawClone forks with the namespace flag; a child that should not exist ends at once.
func rawClone(flag uintptr) error {
	pid, _, errno := unix.RawSyscall6(unix.SYS_CLONE, flag|uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	if pid == 0 {
		unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
	}
	return nil
}

// startThreads holds n goroutines on their own threads at once and returns how many threads that took.
func startThreads(n int) int {
	ids, release := make(chan int, n), make(chan struct{})
	defer close(release)
	for range n {
		go func() {
			runtime.LockOSThread()
			ids <- unix.Gettid()
			<-release
		}()
	}
	seen := map[int]bool{}
	for range n {
		seen[<-ids] = true
	}
	return len(seen)
}
