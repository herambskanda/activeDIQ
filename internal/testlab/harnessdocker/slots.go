package harnessdocker

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Host-wide limit on test processes that run harness PostgreSQL containers at once. Several factory
// workers each running `go test -p 3` started 10+ containers together; their concurrent initdb runs
// saturated the disk so badly that one container took minutes to start and longer to remove.
//
// A process takes one slot (an exclusive flock on one of N files) before its first container and
// gives it back when its last container is removed. One slot per process, not per container, so a
// process that needs PG16 and PG18 never waits while already holding a slot. The kernel drops a flock
// when its process dies, so a killed run never keeps a slot.
//
// The limit smooths the load; it is not a guarantee, and it can never stop a run:
//   - a process whose ancestor holds a slot shares it (a test that runs another test binary or a fitness
//     tool would otherwise wait for its own parent);
//   - a process waits at most WaitEnv in total, and never more than a quarter of the time its context has
//     left, then goes on without a slot. So no cycle of waiters can deadlock. The wait does count against
//     `go test -timeout` (the timer runs from before the first test, and cmd/go kills the binary itself), so
//     it is kept small against the shortest timeout in use, 10m (make prescreen).
const (
	// MaxEnv sets the number of slots; 0 means no limit. The default matches `go test -p 3`, so one
	// run is not slowed down and only concurrent runs queue.
	MaxEnv = "ACTIVEDIQ_TEST_PG_MAX"
	// PoolEnv names a pool with slots of its own. The merge gate sets it (factory/lib/premerge.mjs), so it
	// never queues behind workers and quick checks, which share the unnamed pool.
	PoolEnv = "ACTIVEDIQ_TEST_PG_POOL"
	// WaitEnv bounds the total time one process waits for a slot (a Go duration; 0 = do not wait).
	WaitEnv = "ACTIVEDIQ_TEST_PG_WAIT"
	// SlotDirEnv overrides the directory that holds the slot lock files (a named pool appends its name).
	SlotDirEnv = "ACTIVEDIQ_TEST_PG_SLOT_DIR"

	defaultMax  = 3
	defaultWait = 2 * time.Minute
	pollEvery   = 500 * time.Millisecond
	noticeAt    = 30 * time.Second
)

var (
	slotMu      sync.Mutex
	slotRefs    int
	slotRelease func()
	slotWaited  time.Duration // by this process, over all its acquisitions
)

// Acquire waits until this process holds a PostgreSQL slot, shares an ancestor's, or has waited as long as
// it may (see above). Calls nest: pair each with Release.
func Acquire(ctx context.Context) {
	slotMu.Lock()
	defer slotMu.Unlock()
	if slotRefs == 0 {
		budget := max(maxWait()-slotWaited, 0)
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, max(time.Until(deadline)/4, 0))
		}
		start := time.Now()
		slotRelease = acquireSlot(ctx, slotDir(), maxSlots(), pollEvery, budget)
		slotWaited += time.Since(start)
	}
	slotRefs++
}

// Release undoes one Acquire; the slot is given back when the last one is undone.
func Release() {
	slotMu.Lock()
	defer slotMu.Unlock()
	if slotRefs == 0 {
		return
	}
	slotRefs--
	if slotRefs == 0 && slotRelease != nil {
		slotRelease()
		slotRelease = nil
	}
}

func maxSlots() int {
	v := strings.TrimSpace(os.Getenv(MaxEnv))
	if v == "" {
		return defaultMax
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		fmt.Fprintf(os.Stderr, "harnessdocker: ignoring %s=%q (want a whole number, 0 = no limit); using %d\n", MaxEnv, v, defaultMax)
		return defaultMax
	}
	return n
}

func maxWait() time.Duration {
	v := strings.TrimSpace(os.Getenv(WaitEnv))
	if v == "" {
		return defaultWait
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		fmt.Fprintf(os.Stderr, "harnessdocker: ignoring %s=%q (want a duration such as 90s); using %s\n", WaitEnv, v, defaultWait)
		return defaultWait
	}
	return d
}

var poolName = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

func slotDir() string {
	dir := strings.TrimSpace(os.Getenv(SlotDirEnv))
	if dir == "" {
		dir = defaultSlotDir()
	}
	pool := strings.TrimSpace(os.Getenv(PoolEnv))
	if pool == "" {
		return dir
	}
	if !poolName.MatchString(pool) {
		fmt.Fprintf(os.Stderr, "harnessdocker: ignoring %s=%q (want letters, digits, _ or -)\n", PoolEnv, pool)
		return dir
	}
	return dir + "-" + pool
}
