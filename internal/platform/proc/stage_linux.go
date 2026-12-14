//go:build linux

package proc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// stageExit is the exit status of a launcher stage that could not isolate itself.
const stageExit = 125

// innerArg marks the second stage, the one inside the new namespaces.
const innerArg = stageArg + "-inner"

// Stage is the launcher stage. The program that starts confined children calls it with os.Args at the
// start of main: it returns when args do not select the stage, and otherwise never returns.
//
// It runs twice. The first run is a fresh process that holds no secret: it makes itself dumpable (a
// non-dumpable parent, as the server is, cannot write its child's user map) and starts the second in new
// user, pid, network, mount, IPC and UTS namespaces. The second forbids further namespaces, makes a
// read-only root that holds the child's binary and nothing else, drops every capability, sets no_new_privs,
// installs the seccomp filter and executes the binary. Any step that fails ends the process.
func Stage(args []string) {
	if len(args) != 3 || args[1] != stageArg && args[1] != innerArg {
		return
	}
	var err error
	if !parserBinary(args[2]) {
		fmt.Fprintln(os.Stderr, "sandbox:", ErrNotParserBinary)
		os.Exit(stageExit)
	}
	switch args[1] {
	case stageArg:
		err = enterNamespaces(args[2]) // only returns on failure
	case innerArg:
		err = isolate(args[2]) // only returns on failure
	}
	fmt.Fprintln(os.Stderr, "sandbox:", err)
	os.Exit(stageExit)
}

// enterNamespaces runs the second stage and exits as it did.
func enterNamespaces(binary string) error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("make the launcher dumpable: %w", err)
	}
	cmd := exec.Command("/proc/self/exe", innerArg, binary)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS |
			syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("create the namespaces: %w", err)
	}
	// This process holds no end of the pipes, so that the parent sees the child close them.
	_, _ = os.Stdin.Close(), os.Stdout.Close()
	err := cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(max(1, exit.ExitCode()))
	}
	if err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

func isolate(binary string) error {
	// Capabilities and no_new_privs belong to a thread: they are set on the thread that executes.
	runtime.LockOSThread()
	// Never change mounts outside the sandbox: the stage is pid 1 of a new pid namespace, in a user
	// namespace that maps exactly one user.
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if f := strings.Fields(string(uidMap)); err != nil || os.Getpid() != 1 || len(f) != 3 || f[2] != "1" {
		return errors.New("not started inside the sandbox namespaces")
	}
	step := func(name string, err error) error {
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	// A user namespace made inside this one would give the child every capability again. The three limits are
	// this user namespace's own and need the capabilities still held here.
	for _, limit := range []string{"/proc/sys/user/max_user_namespaces", "/proc/sys/user/max_mnt_namespaces",
		"/proc/sys/user/max_cgroup_namespaces"} {
		if err := step("write "+limit, writeControl(limit, "0")); err != nil {
			return err
		}
	}
	if err := step("make mounts private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")); err != nil {
		return err
	}
	var st unix.Statfs_t
	if err := step("stat the binary", unix.Statfs(binary, &st)); err != nil {
		return err
	}
	// The binary is held open, because the new root hides its path when it lies under /proc.
	bin, err := unix.Open(binary, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return step("open the binary", err)
	}
	// /proc exists on every Linux system and the child needs none of it.
	const root, target = "/proc", "/proc/confined"
	self, err := unix.Open("/proc/self/fd", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return step("open /proc/self/fd", err)
	}
	if err := step("mount the new root", unix.Mount("tmpfs", root, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=64k,mode=755")); err != nil {
		return err
	}
	f, err := unix.Open(target, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0o500)
	if err != nil {
		return step("create the mount point", err)
	}
	_ = unix.Close(f)
	// The source is named through the /proc/self/fd handle taken before /proc was covered.
	if err := step("reach the open files", unix.Fchdir(self)); err != nil {
		return err
	}
	if err := step("bind the binary", unix.Mount(strconv.Itoa(bin), target, "", unix.MS_BIND, "")); err != nil {
		return err
	}
	// A remount in a user namespace must keep the flags the source mount is locked with.
	keep := uintptr(0)
	for _, f := range []struct{ st, ms uintptr }{{unix.ST_NOEXEC, unix.MS_NOEXEC}, {unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME}, {unix.ST_RELATIME, unix.MS_RELATIME}} {
		if uintptr(st.Flags)&f.st != 0 {
			keep |= f.ms
		}
	}
	const ro = unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV
	if err := step("make the binary read-only", unix.Mount("", target, "", ro|keep, "")); err != nil {
		return err
	}
	if err := step("make the root read-only", unix.Mount("", root, "", ro, "")); err != nil {
		return err
	}
	if err := step("enter the new root", unix.Chdir(root)); err != nil {
		return err
	}
	if err := step("pivot the root", unix.PivotRoot(".", ".")); err != nil {
		return err
	}
	if err := step("detach the old root", unix.Unmount(".", unix.MNT_DETACH)); err != nil {
		return err
	}
	if err := step("enter the root", unix.Chdir("/")); err != nil {
		return err
	}
	if err := dropPrivileges(); err != nil {
		return err
	}
	// Nothing but the three standard streams survives into the child.
	if err := step("close inherited files", unix.CloseRange(3, ^uint(0)>>1, unix.CLOSE_RANGE_CLOEXEC)); err != nil {
		return err
	}
	return step("execute the binary", unix.Exec("/confined", []string{"confined"}, childEnv()))
}

// childEnv is the whole environment of the parser: the two runtime limits the host set and nothing else.
func childEnv() []string {
	return []string{"GOMAXPROCS=" + os.Getenv("GOMAXPROCS"), "GOMEMLIMIT=" + os.Getenv("GOMEMLIMIT")}
}

func dropPrivileges() error {
	// SECBIT_NOROOT and SECBIT_NO_SETUID_FIXUP with their locks: executing as uid 0 grants nothing.
	const securebits = 1 | 2 | 4 | 8
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, securebits, 0, 0, 0); err != nil {
		return fmt.Errorf("lock securebits: %w", err)
	}
	for c := 0; c <= unix.CAP_LAST_CAP; c++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("drop the capability bounding set: %w", err)
		}
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("clear ambient capabilities: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	var data [2]unix.CapUserData
	if err := unix.Capset(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &data[0]); err != nil {
		return fmt.Errorf("drop capabilities: %w", err)
	}
	return installSeccomp()
}
