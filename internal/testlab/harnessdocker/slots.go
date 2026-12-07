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
// The limit smooths the load and it is a hard one: Acquire returns only when this process holds a slot, shares
// an ancestor's, or the limit is configured off (MaxEnv=0); it never goes on without one. If the slots stay
// taken until ctx ends (the test's own deadline, in the end the package's `go test -timeout`) it returns an
// error that names the wait, so a run fails loudly instead of overloading the daemon. No cycle of waiters can
// deadlock: a process whose ancestor holds a slot shares it (a test that runs another test binary or a fitness
// tool would otherwise wait for its own parent).
const (
	// MaxEnv sets the number of slots; 0 means no limit. The default matches `go test -p 3`, so one
	// run is not slowed down and only concurrent runs queue.
	MaxEnv = "ACTIVEDIQ_TEST_PG_MAX"
	// PoolEnv names a pool with slots of its own. The merge gate sets it (factory/lib/premerge.mjs), so it
	// never queues behind workers and quick checks, which share the unnamed pool.
	PoolEnv = "ACTIVEDIQ_TEST_PG_POOL"
	// SlotDirEnv overrides the directory that holds the slot lock files (a named pool appends its name).
	SlotDirEnv = "ACTIVEDIQ_TEST_PG_SLOT_DIR"

	// StartTimeout bounds one container start (docker run, port, readiness, roles), counted from the moment
	// the slot is held. It is an infrastructure bound only: on this shared daemon `docker run -d` was seen
	// taking over 135 s under a full `make ci`. It is below the 45m `go test -timeout` of every package that
	// starts a container (ci.mk), and no assertion runs under it: callers give each assertion its own bound.
	StartTimeout = 10 * time.Minute

	// SlotWaitLimit bounds the wait for a slot when the caller's context has no deadline of its own: the
	// `go run ./tools/fitness/...` checks and tools/ci/gotest run outside any `go test -timeout`, so a slot
	// that never frees would hang the gate. Past it the wait ends in an error naming the wait. A context with
	// a deadline (a test's own, in the end the package's `go test -timeout`) is never lengthened or shortened.
	SlotWaitLimit = 30 * time.Minute

	defaultMax = 3
	pollEvery  = 500 * time.Millisecond
	noticeAt   = 30 * time.Second
)

var (
	slotMu      sync.Mutex
	slotRefs    int
	slotRelease func()
)

// Acquire waits until this process holds a PostgreSQL slot or shares an ancestor's, and returns an error if
// ctx ends first or the slots cannot be used. Calls nest: pair each successful call with Release.
func Acquire(ctx context.Context) error {
	slotMu.Lock()
	defer slotMu.Unlock()
	if slotRefs == 0 {
		ctx, cancel := boundSlotWait(ctx, slotWaitLimit)
		defer cancel()
		release, err := acquireSlot(ctx, slotDir(), maxSlots(), pollEvery)
		if err != nil {
			return err
		}
		slotRelease = release
	}
	slotRefs++
	return nil
}

// slotWaitLimit is SlotWaitLimit, a variable so a test can shorten it.
var slotWaitLimit = SlotWaitLimit

// boundSlotWait gives a context without a deadline the limit; one that has a deadline is returned as is.
func boundSlotWait(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, limit)
}

// AcquireForStart is Acquire plus the container-start context: the returned context ends StartTimeout after
// the slot is held, not StartTimeout after ctx began, so time queued for a slot never eats into the start.
// On error no slot is held; on success the caller calls cancel when the start is over and Release when the
// last container is removed.
func AcquireForStart(ctx context.Context) (context.Context, context.CancelFunc, error) {
	return acquireForStart(ctx, Acquire, time.Now)
}

func acquireForStart(ctx context.Context, acquire func(context.Context) error, now func() time.Time) (context.Context, context.CancelFunc, error) {
	if err := acquire(ctx); err != nil {
		return nil, nil, err
	}
	startCtx, cancel := context.WithDeadline(ctx, now().Add(StartTimeout))
	return startCtx, cancel, nil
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
