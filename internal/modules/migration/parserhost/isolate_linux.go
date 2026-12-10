//go:build linux

package parserhost

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// stageArg selects the launcher stage in a re-execution of the running binary.
const stageArg = "activediq-parser-sandbox"

// stageExit is the exit status of a launcher stage that could not isolate itself.
const stageExit = 125

const (
	cgroupRoot = "/sys/fs/cgroup"
	hostLeaf   = "activediq-server" // where the server moves itself so its cgroup can have children
	childName  = "parser-"
)

var delegateMu sync.Mutex

// delegatedCgroup returns a cgroup v2 directory whose children get the memory, pids and cpu controllers.
// It is the server's own cgroup, delegated to it (systemd: Delegate=yes). The server moves only itself;
// when other processes share the cgroup it is not delegated to the server, and the host refuses.
func delegatedCgroup() (string, error) {
	delegateMu.Lock()
	defer delegateMu.Unlock()
	var fs unix.Statfs_t
	if err := unix.Statfs(cgroupRoot, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return "", errors.New("cgroup v2 is not mounted at " + cgroupRoot)
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Errorf("read the own cgroup: %w", err)
	}
	own, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "0::")
	if !ok || strings.Contains(own, "\n") {
		return "", errors.New("the server is not in a single cgroup v2 group")
	}
	base := filepath.Join(cgroupRoot, own)
	if filepath.Base(base) == hostLeaf {
		base = filepath.Dir(base)
	}
	have, err := os.ReadFile(filepath.Join(base, "cgroup.subtree_control"))
	if err != nil {
		return "", fmt.Errorf("read the delegated cgroup: %w", err)
	}
	enabled := strings.Fields(string(have))
	has := func(c string) bool {
		for _, e := range enabled {
			if e == c {
				return true
			}
		}
		return false
	}
	if has("memory") && has("pids") && has("cpu") {
		return base, nil
	}
	procs, err := os.ReadFile(filepath.Join(base, "cgroup.procs"))
	if err != nil {
		return "", fmt.Errorf("read the delegated cgroup: %w", err)
	}
	self := strconv.Itoa(os.Getpid())
	if p := strings.Fields(string(procs)); len(p) > 1 || len(p) == 1 && p[0] != self {
		return "", errors.New("the server's cgroup is not delegated to it: other processes share " + base)
	} else if len(p) == 1 {
		leaf := filepath.Join(base, hostLeaf)
		if err := os.Mkdir(leaf, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("cgroup delegation: create the server group: %w", err)
		}
		if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte(self), 0o644); err != nil {
			return "", fmt.Errorf("cgroup delegation: move the server: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte("+memory +pids +cpu"), 0o644); err != nil {
		return "", fmt.Errorf("cgroup delegation: enable memory, pids and cpu in %s: %w", base, err)
	}
	return base, nil
}

type linuxChild struct {
	cmd   *exec.Cmd
	group string
	in    *os.File
	out   *os.File
	diag  *diagnostics
	once  sync.Once
}

func (c *linuxChild) stdin() io.WriteCloser { return c.in }
func (c *linuxChild) stdout() io.Reader     { return c.out }

// kill writes cgroup.kill, which ends every process of the group at once. After finish removed the group
// there is nothing left to end.
func (c *linuxChild) kill() {
	_ = os.WriteFile(filepath.Join(c.group, "cgroup.kill"), []byte("1"), 0o200)
}

func (c *linuxChild) finish() (clean bool, limit, diagnostic string, err error) {
	c.once.Do(func() {
		// A process that has closed its output may still be exiting: wait first, kill after a grace.
		grace := time.AfterFunc(2*time.Second, c.kill)
		werr := c.cmd.Wait()
		grace.Stop()
		clean = werr == nil
		switch {
		case event(c.group, "memory.events", "oom_kill") > 0:
			limit = LimitMemory
		case event(c.group, "pids.events", "max") > 0 && !clean:
			limit = LimitProcesses
		}
		c.kill()
		_ = c.in.Close()
		_ = c.out.Close()
		err = removeGroup(c.group)
	})
	return clean, limit, c.diag.String(), err
}

func event(group, file, key string) int {
	raw, err := os.ReadFile(filepath.Join(group, file))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == key {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return 0
}

// removeGroup removes an emptied group; the kernel may report it busy for a moment after the last exit.
func removeGroup(group string) (err error) {
	for range 200 {
		if err = os.Remove(group); err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return err
}

// newGroup makes the cgroup of one child with every limit set. Any limit that cannot be set refuses.
func newGroup(l Limits) (string, error) {
	base, err := delegatedCgroup()
	if err != nil {
		return "", err
	}
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	group := filepath.Join(base, childName+hex.EncodeToString(id[:]))
	if err := os.Mkdir(group, 0o755); err != nil {
		return "", fmt.Errorf("create the parser cgroup: %w", err)
	}
	for _, kv := range [][2]string{
		{"memory.max", strconv.FormatInt(l.MemoryBytes, 10)},
		{"memory.swap.max", "0"},
		{"memory.oom.group", "1"},
		{"pids.max", strconv.Itoa(l.PIDs)},
		{"cpu.max", strconv.Itoa(l.CPUs*100_000) + " 100000"},
	} {
		// O_WRONLY without O_CREATE: a control file the kernel does not offer is an error, never a new file.
		if err := writeControl(filepath.Join(group, kv[0]), kv[1]); err != nil {
			_ = os.Remove(group)
			return "", fmt.Errorf("set %s: %w", kv[0], err)
		}
	}
	if _, err := os.Stat(filepath.Join(group, "cgroup.kill")); err != nil {
		_ = os.Remove(group)
		return "", fmt.Errorf("cgroup.kill is not available: %w", err)
	}
	return group, nil
}

func writeControl(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	return errors.Join(err, f.Close())
}

// launch starts the launcher stage, born in its cgroup and its new namespaces, which then becomes the
// parser (SandboxStage).
func launch(binary string, l Limits) (child, error) {
	group, err := newGroup(l)
	if err != nil {
		return nil, err
	}
	c := &linuxChild{group: group, diag: &diagnostics{}}
	fail := func(err error, files ...*os.File) (child, error) {
		for _, f := range files {
			_ = f.Close()
		}
		_ = removeGroup(group)
		return nil, err
	}
	dir, err := os.Open(group)
	if err != nil {
		return fail(err)
	}
	defer dir.Close()
	inR, inW, err := os.Pipe()
	if err != nil {
		return fail(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return fail(err, inR, inW)
	}
	cmd := exec.Command("/proc/self/exe", stageArg, binary)
	cmd.Env = []string{"GOMAXPROCS=" + strconv.Itoa(l.CPUs), "GOMEMLIMIT=" + strconv.FormatInt(l.MemoryBytes/10*9, 10)}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, c.diag
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS |
			syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		UseCgroupFD: true,
		CgroupFD:    int(dir.Fd()),
		Pdeathsig:   syscall.SIGKILL,
		Setsid:      true,
	}
	if err := cmd.Start(); err != nil {
		return fail(fmt.Errorf("start the parser in new namespaces and its cgroup: %w", err), inR, inW, outR, outW)
	}
	_ = inR.Close()
	_ = outW.Close()
	c.cmd, c.in, c.out = cmd, inW, outR
	return c, nil
}

// SandboxStage is the launcher stage of the parser sandbox. The program that hosts parsers calls it with
// os.Args first thing in main: it returns when args do not select the stage, and otherwise never returns.
// In the new namespaces it makes a read-only root that holds the parser binary and nothing else, drops
// every capability, sets no_new_privs and executes the parser. Any step that fails ends the process.
func SandboxStage(args []string) {
	if len(args) != 3 || args[1] != stageArg {
		return
	}
	err := isolate(args[2])
	fmt.Fprintln(os.Stderr, "parser sandbox:", err) // isolate only returns on failure
	os.Exit(stageExit)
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
	if err := step("make mounts private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")); err != nil {
		return err
	}
	var st unix.Statfs_t
	if err := step("stat the parser binary", unix.Statfs(binary, &st)); err != nil {
		return err
	}
	// The binary is held open, because the new root hides its path when it lies under /proc.
	bin, err := unix.Open(binary, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return step("open the parser binary", err)
	}
	// /proc exists on every Linux system and the child needs none of it.
	const root, target = "/proc", "/proc/parser"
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
	if err := step("bind the parser binary", unix.Mount(strconv.Itoa(bin), target, "", unix.MS_BIND, "")); err != nil {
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
	if err := step("make the parser binary read-only", unix.Mount("", target, "", ro|keep, "")); err != nil {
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
	// Nothing but the three standard streams survives into the parser.
	if err := step("close inherited files", unix.CloseRange(3, ^uint(0)>>1, unix.CLOSE_RANGE_CLOEXEC)); err != nil {
		return err
	}
	return step("execute the parser", unix.Exec("/parser", []string{"migration-parser"}, os.Environ()))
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
	return nil
}
