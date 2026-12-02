package storetest

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/testlab/harnessdocker"
)

// A version key of its own, so the child never shares a cached server with another test.
const startFailVersion = "startfail"

// A start that fails must not leave a half-provisioned server behind: every later test of the package would
// then fail on a missing role instead of on the start error. start fails its *testing.T, so the two calls
// run in a child test process and this test reads what each of them said.
func TestFailedStartIsRememberedAndLeavesNoContainer(t *testing.T) {
	if os.Getenv("ACTIVEDIQ_STORETEST_STARTFAIL_CHILD") != "" {
		failedStartChild(t)
		return
	}
	if _, err := exec.LookPath("docker"); err != nil {
		unavailable(t, "docker not found")
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		unavailable(t, "the Docker daemon is not reachable: "+strings.TrimSpace(string(out)))
	}
	versions := Versions()
	v := versions[len(versions)-1]
	image := os.Getenv("ACTIVEDIQ_TEST_PG_IMAGE_" + v)
	if image == "" {
		image = images[v]
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=5m")
	t.Setenv("ACTIVEDIQ_TEST_PG_IMAGE_"+startFailVersion, image) // the child inherits it
	cmd.Env = append(os.Environ(), "ACTIVEDIQ_STORETEST_STARTFAIL_CHILD=1")
	b, err := cmd.CombinedOutput()
	out := string(b)
	if err == nil {
		t.Fatalf("the child passed, its first start must fail:\n%s", out)
	}
	_, rest, ok := strings.Cut(out, "=== RUN   "+t.Name()+"/first")
	first, second, ok2 := strings.Cut(rest, "=== RUN   "+t.Name()+"/second")
	if !ok || !ok2 {
		t.Fatalf("child output without both calls:\n%s", out)
	}
	startError := func(s string) string {
		for _, line := range strings.Split(s, "\n") {
			if i := strings.Index(line, "storetest: PostgreSQL "+startFailVersion+" did not become ready"); i >= 0 {
				return line[i:]
			}
		}
		return ""
	}
	if startError(first) == "" {
		t.Fatalf("first call did not report the start error:\n%s", out)
	}
	if got := startError(second); got != startError(first) {
		t.Errorf("second call: want the first start error %q, got %q", startError(first), got)
	}
	if strings.Contains(second, "does not exist") {
		t.Errorf("second call ran against a half-provisioned server")
	}
	if !strings.Contains(out, "containers left: []") {
		t.Errorf("the failed start left a container behind")
	}
	if t.Failed() {
		t.Log(out)
	}
}

func failedStartChild(t *testing.T) {
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range servers {
			s.stop()
		}
	})
	normal := readyTimeout
	readyTimeout = time.Nanosecond // expired before the first attempt
	t.Run("first", func(t *testing.T) { start(t, startFailVersion) })
	readyTimeout = normal
	t.Run("second", func(t *testing.T) {
		s := start(t, startFailVersion) // must fail here
		// Reached only when a half-built server was cached: use it as the next test of a package would.
		for deadline := time.Now().Add(normal); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
			if c, err := s.connect(context.Background(), "postgres", s.adminPass, "postgres"); err == nil {
				_ = c.Close(context.Background())
				break
			}
		}
		s.NewDatabase(t)
	})
	out, err := exec.Command("docker", "ps", "-aq", "--filter",
		"label="+harnessdocker.OwnerLabel+"="+strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("containers left: %v", strings.Fields(string(out)))
}
