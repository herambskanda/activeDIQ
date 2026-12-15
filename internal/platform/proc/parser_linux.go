//go:build linux

package proc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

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
	once  sync.Once
}

func (c *linuxChild) Stdin() io.WriteCloser { return c.in }
func (c *linuxChild) Stdout() io.Reader     { return c.out }

// Kill writes cgroup.kill, which ends every process of the group at once. After finish removed the group
// there is nothing left to end.
func (c *linuxChild) Kill() {
	_ = os.WriteFile(filepath.Join(c.group, "cgroup.kill"), []byte("1"), 0o200)
}

func (c *linuxChild) Finish() (clean bool, hit Hit, err error) {
	c.once.Do(func() {
		// A process that has closed its output may still be exiting: wait first, kill after a grace.
		grace := time.AfterFunc(2*time.Second, c.Kill)
		werr := c.cmd.Wait()
		grace.Stop()
		clean = werr == nil
		switch {
		case event(c.group, "memory.events", "oom_kill") > 0:
			hit = HitMemory
		case event(c.group, "pids.events", "max") > 0 && !clean:
			hit = HitProcesses
		}
		c.Kill()
		_ = c.in.Close()
		_ = c.out.Close()
		err = removeGroup(c.group)
	})
	return clean, hit, err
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
func newGroup(l ParserLimits) (string, error) {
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

// stageCommand is the one command StartParser runs on Linux: this program again, as the launcher stage,
// with a constant argv and the checked parser path.
func stageCommand(binary string) *exec.Cmd { return exec.Command("/proc/self/exe", stageArg, binary) }

// startParser starts the launcher stage, born in its cgroup, which enters the new namespaces and becomes
// the parser (Stage).
func startParser(binary string, l ParserLimits, stderr io.Writer) (Parser, error) {
	group, err := newGroup(l)
	if err != nil {
		return nil, err
	}
	c := &linuxChild{group: group}
	fail := func(err error, files ...*os.File) (Parser, error) {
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
	cmd := stageCommand(binary)
	cmd.Env = []string{"GOMAXPROCS=" + strconv.Itoa(l.CPUs), "GOMEMLIMIT=" + strconv.FormatInt(l.MemoryBytes/10*9, 10)}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, stderr
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd()), Pdeathsig: syscall.SIGKILL, Setsid: true}
	if err := cmd.Start(); err != nil {
		return fail(fmt.Errorf("start the parser launcher in its cgroup: %w", err), inR, inW, outR, outW)
	}
	_ = inR.Close()
	_ = outW.Close()
	c.cmd, c.in, c.out = cmd, inW, outR
	return c, nil
}
