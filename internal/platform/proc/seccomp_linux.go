//go:build linux

package proc

// The seccomp filter of the confined child. This is the one non-Windows file that imports unsafe, because the
// seccomp system call takes a pointer to the filter program; fitness-safeprim names exactly this file.

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// seccompArch is the architecture each build's system call numbers belong to. Any other refuses to start.
var seccompArch = map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}

const (
	// Offsets in struct seccomp_data. Both architectures are little-endian, so args[0] starts with its low half.
	dataNr, dataArch, dataArg0 = 0, 4, 16
	// x32Bit marks a call through amd64's second system call table, which would pass by number.
	x32Bit = 0x40000000
	// namespaceFlags are the clone flags that make a namespace.
	namespaceFlags = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
		unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET
)

// deniedCalls fail with EPERM whatever their arguments.
var deniedCalls = []uint32{
	unix.SYS_UNSHARE, unix.SYS_SETNS,
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT,
	unix.SYS_FSPICK, unix.SYS_OPEN_TREE, unix.SYS_MOVE_MOUNT, unix.SYS_MOUNT_SETATTR,
	unix.SYS_PTRACE, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	// No socket of any family: a new network namespace does not confine every one of them (AF_VSOCK). The
	// child's only channels are the three pipes it inherits.
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR,
}

// seccompFilter is the program for arch. It allows what it does not name: the child runs a parser it was
// shipped with, and the filter removes the routes to new privileges and to the kernel's larger surfaces.
func seccompFilter(arch uint32) []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	// jump skips jt instructions when the test holds and jf when it does not.
	jump := func(test uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | test | unix.BPF_K, Jt: jt, Jf: jf, K: k}
	}
	const load, ret = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, unix.BPF_RET | unix.BPF_K
	deny := stmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	allow := stmt(ret, unix.SECCOMP_RET_ALLOW)
	f := []unix.SockFilter{
		stmt(load, dataArch),
		jump(unix.BPF_JEQ, arch, 1, 0),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		stmt(load, dataNr),
		jump(unix.BPF_JSET, x32Bit, 0, 1),
		deny,
		// clone3 passes its flags in memory, which a filter cannot read: ENOSYS makes callers use clone.
		jump(unix.BPF_JEQ, unix.SYS_CLONE3, 0, 1),
		stmt(ret, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)),
	}
	for _, nr := range deniedCalls {
		f = append(f, jump(unix.BPF_JEQ, nr, 0, 1), deny)
	}
	// clone stays, for threads, without any namespace flag.
	return append(f,
		jump(unix.BPF_JEQ, unix.SYS_CLONE, 0, 3),
		stmt(load, dataArg0),
		jump(unix.BPF_JSET, namespaceFlags, 0, 1),
		deny,
		allow,
	)
}

// installSeccomp puts the filter on every thread of the process (TSYNC); it survives the execve of the
// parser. The caller has set no_new_privs.
func installSeccomp() error {
	arch, ok := seccompArch[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("install seccomp: no filter for %s", runtime.GOARCH)
	}
	filter := seccompFilter(arch)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	thread, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("install seccomp: %w", errno)
	}
	if thread != 0 {
		return fmt.Errorf("install seccomp: thread %d could not take the filter", thread)
	}
	return nil
}
