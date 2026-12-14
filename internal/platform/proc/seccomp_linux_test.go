//go:build linux

package proc

import (
	"testing"

	"golang.org/x/sys/unix"
)

// decide interprets the filter for one system call, with the instructions seccompFilter uses.
func decide(t *testing.T, f []unix.SockFilter, arch, nr, arg0 uint32) uint32 {
	t.Helper()
	var acc uint32
	for i := 0; i < len(f); i++ {
		in := f[i]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = map[uint32]uint32{dataNr: nr, dataArch: arch, dataArg0: arg0}[in.K]
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			holds := acc == in.K
			if in.Code&unix.BPF_JSET == unix.BPF_JSET {
				holds = acc&in.K != 0
			}
			if holds {
				i += int(in.Jt)
			} else {
				i += int(in.Jf)
			}
		default:
			t.Fatalf("instruction %d: unknown code %#x", i, in.Code)
		}
	}
	t.Fatal("the filter ran off its end")
	return 0
}

// The program's own answers, on any host. That the kernel applies it is proven inside the sandbox
// (parserhost, make test-parser-sandbox).
func TestSeccompFilterDeniesSockets(t *testing.T) {
	const arch = unix.AUDIT_ARCH_X86_64
	f := seccompFilter(arch)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	for name, nr := range map[string]uint32{"socket": unix.SYS_SOCKET, "socketpair": unix.SYS_SOCKETPAIR, "io_uring_setup": unix.SYS_IO_URING_SETUP} {
		if got := decide(t, f, arch, nr, unix.AF_UNIX); got != deny {
			t.Errorf("%s = %#x, want EPERM", name, got)
		}
	}
	for name, nr := range map[string]uint32{"read": unix.SYS_READ, "write": unix.SYS_WRITE, "execve": unix.SYS_EXECVE} {
		if got := decide(t, f, arch, nr, 0); got != unix.SECCOMP_RET_ALLOW {
			t.Errorf("%s = %#x, want allow", name, got)
		}
	}
}
