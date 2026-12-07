package pgharness

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/testlab/harnessdocker"
)

const slotChild = "ACTIVEDIQ_PGHARNESS_SLOT_CHILD"

// A test process that holds the only PostgreSQL slot and runs a program that starts a server through this
// package (a fitness tool, a child test binary) must not wait for itself. The child would wait for a slot until
// its context ends, so it finishes in time only by sharing its parent's.
func TestServerInAChildOfASlotHolderStarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), harnessdocker.StartTimeout+5*time.Minute)
	defer cancel()
	if os.Getenv(slotChild) != "" {
		s, err := StartServer(context.Background(), "18", nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Stop()
		return
	}
	if err := DockerAvailable(ctx); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	t.Setenv(harnessdocker.SlotDirEnv, t.TempDir())
	t.Setenv(harnessdocker.PoolEnv, "")
	t.Setenv(harnessdocker.MaxEnv, "1")
	if err := harnessdocker.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer harnessdocker.Release()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), slotChild+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) || strings.Contains(string(out), "without a PostgreSQL slot") {
		t.Fatalf("the child did not start its server while the parent held the only slot: %v\n%s", err, out)
	}
}
