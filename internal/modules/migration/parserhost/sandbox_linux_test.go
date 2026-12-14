//go:build linux

package parserhost_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
	"github.com/skenzeriq/activediq/internal/platform/proc"
	"github.com/skenzeriq/activediq/internal/platform/prochardening"
)

// requireEnv forbids the skip: `make test-parser-sandbox` sets it.
const requireEnv = "ACTIVEDIQ_REQUIRE_PARSER_SANDBOX"

func TestMain(m *testing.M) {
	// Inside the sandbox this binary is the probe: proc executes the parser with argv "confined". It is
	// answered before anything else, so the probe measures only what the sandbox gave it.
	if len(os.Args) == 1 && os.Args[0] == "confined" {
		probeMain()
		os.Exit(0)
	}
	// The server is non-dumpable before it starts a parser; the test is too, or it would prove less.
	if err := prochardening.Apply(os.Getenv); err != nil {
		panic(err)
	}
	proc.Stage(os.Args) // the test binary is the program that hosts parsers here
	os.Exit(m.Run())
}

// build returns a static binary named as the parser, made by `go <args> -o <path> <pkg>`. The prebuilt
// path serves a run without a Go toolchain.
func build(t *testing.T, env, pkg string, args ...string) string {
	t.Helper()
	if p := os.Getenv(env); p != "" {
		return p
	}
	out := filepath.Join(t.TempDir(), proc.ParserBinaryName())
	cmd := exec.Command("go", append(args, "-o", out, pkg)...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, b)
	}
	return out
}

func newHost(t *testing.T, binary string, l parserhost.Limits) *parserhost.Host {
	t.Helper()
	h, err := parserhost.New(parserhost.Config{Binary: binary, Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// sandboxed returns the probe binary, or skips when this host cannot confine a process.
func sandboxed(t *testing.T) string {
	t.Helper()
	probe := build(t, "ACTIVEDIQ_TEST_PROBE", ".", "test", "-c")
	if err := newHost(t, probe, parserhost.Limits{}).Probe(t.Context()); err != nil {
		if !errors.Is(err, parserhost.ErrUnavailable) || os.Getenv(requireEnv) == "1" {
			t.Fatal(err)
		}
		t.Skipf("NOT PROVEN on this host, the parser sandbox cannot be applied: %v", err)
	}
	return probe
}

func run(h *parserhost.Host, input string) (map[string]string, error) {
	got := map[string]string{}
	err := h.Run(context.Background(), "job-1", wire.Job{Kind: "csv"}, strings.NewReader(input), func(r wire.Record) error {
		got[r.Ref] = r.Name
		return nil
	})
	return got, err
}

func TestSandbox_ConnectAndWriteFailInsideTheChild(t *testing.T) {
	probe := sandboxed(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	got, err := run(newHost(t, probe, parserhost.Limits{}), "attempts\n"+l.Addr().String()+"\n"+dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("inside the child: %v", got)
	for _, ref := range []string{"connect_host", "connect_external", "write_new", "write_self", "write_host_dir", "mkdir", "mount"} {
		if !strings.HasPrefix(got[ref], "failed: ") {
			t.Errorf("%s = %q, want a failure", ref, got[ref])
		}
	}
	for ref, want := range map[string]string{"root": "confined", "pid": "1", "no_new_privs": "1", "capabilities": "0", "core_limit": "0"} {
		if got[ref] != want {
			t.Errorf("%s = %q, want %q", ref, got[ref], want)
		}
	}
	for _, v := range strings.Fields(got["environment"]) {
		if !strings.HasPrefix(v, "GOMAXPROCS=") && !strings.HasPrefix(v, "GOMEMLIMIT=") {
			t.Errorf("environment variable %q reached the child", v)
		}
	}
	// The seccomp filter's own answers: without it these fail differently or succeed.
	for ref, want := range map[string]string{
		"seccomp": "2", "threads": "8",
		"unshare_user": "failed: operation not permitted", "mount": "failed: operation not permitted",
		"clone_user": "failed: operation not permitted", "clone_net": "failed: operation not permitted",
		"clone3": "failed: function not implemented", "x32_table": "failed: operation not permitted",
		"socket_unix": "failed: operation not permitted", "socket_inet": "failed: operation not permitted",
		"socket_vsock": "failed: operation not permitted", "socketpair": "failed: operation not permitted",
	} {
		if got[ref] != want {
			t.Errorf("%s = %q, want %q", ref, got[ref], want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the child wrote to the host: %v", err)
	}
}

func TestSandbox_BreachesKillTheChild(t *testing.T) {
	probe := sandboxed(t)
	cases := []struct {
		input, limit string
		limits       parserhost.Limits
	}{
		{"oom", parserhost.LimitMemory, parserhost.Limits{MemoryBytes: 96 << 20}},
		{"sleep", parserhost.LimitWallTime, parserhost.Limits{WallTime: time.Second}},
		{"threads", parserhost.LimitProcesses, parserhost.Limits{PIDs: 24}},
		{"flood", parserhost.LimitOutputRecords, parserhost.Limits{Records: 100}},
		{"die", parserhost.ParserDied, parserhost.Limits{}},
		{"garbage", parserhost.OutputInvalid, parserhost.Limits{}},
		{"reject", parserhost.ParserRejected, parserhost.Limits{}},
	}
	for _, c := range cases {
		t.Run(c.input, func(t *testing.T) {
			started := time.Now()
			_, err := run(newHost(t, probe, c.limits), c.input)
			var b *parserhost.Breach
			if !errors.As(err, &b) || b.Limit != c.limit {
				t.Fatalf("err = %v, want breach %s", err, c.limit)
			}
			if d := time.Since(started); d > 20*time.Second {
				t.Fatalf("the breach took %s to end the child", d)
			}
			noGroupLeft(t)
		})
	}
}

// noGroupLeft: every child group was removed, so no process of it is alive (a populated group cannot be).
func noGroupLeft(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	own := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(strings.TrimSpace(string(raw)), "0::"))
	left, err := filepath.Glob(filepath.Join(filepath.Dir(own), "parser-*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("parser groups left behind: %v %v", left, err)
	}
}

// The shipped parser binary starts in the sandbox and parses a file there.
func TestSandbox_ShippedBinary(t *testing.T) {
	sandboxed(t)
	bin := build(t, "ACTIVEDIQ_TEST_PARSER", "github.com/skenzeriq/activediq/cmd/migration-parser", "build")
	job := wire.Job{Kind: "csv", Secrets: wire.Secrets{Attrs: []string{"unicodePwd"}, Labels: []string{"password"}}}
	var names []string
	err := newHost(t, bin, parserhost.Limits{}).Run(t.Context(), "job-2", job, strings.NewReader("Name\r\nPC1\r\n"), func(r wire.Record) error {
		names = append(names, r.Name)
		return nil
	})
	if err != nil || len(names) != 1 || names[0] != "PC1" {
		t.Fatalf("%q %v", names, err)
	}
}

type untouched struct{ read bool }

func (u *untouched) Read([]byte) (int, error) { u.read = true; return 0, io.EOF }

// Fail closed, on every host: when the child cannot be confined and started nothing is read or parsed.
func TestUnavailableRefusesWithoutReadingTheFile(t *testing.T) {
	h := newHost(t, filepath.Join(t.TempDir(), proc.ParserBinaryName()), parserhost.Limits{})
	if err := h.Probe(t.Context()); !errors.Is(err, parserhost.ErrUnavailable) {
		t.Fatalf("probe = %v", err)
	}
	src := &untouched{}
	err := h.Run(t.Context(), "job-3", wire.Job{Kind: "csv"}, src, func(wire.Record) error { t.Fatal("a record"); return nil })
	if !errors.Is(err, parserhost.ErrUnavailable) || src.read {
		t.Fatalf("err = %v, source read = %v", err, src.read)
	}
	t.Log(err)
}
