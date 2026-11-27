package harnessdocker

import (
	"fmt"
	"os"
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
// process that needs PG16 and PG18 never waits while already holding a slot and two processes cannot
// deadlock. The kernel drops a flock when its process dies, so a killed run never keeps a slot.
const (
	// MaxEnv sets the number of slots; 0 means no limit. The default matches `go test -p 3`, so one
	// run is not slowed down and only concurrent runs queue.
	MaxEnv = "ACTIVEDIQ_TEST_PG_MAX"
	// SlotDirEnv overrides the directory that holds the slot lock files.
	SlotDirEnv = "ACTIVEDIQ_TEST_PG_SLOT_DIR"

	defaultMax = 3
	pollEvery  = 500 * time.Millisecond
	noticeAt   = 30 * time.Second
)

var (
	slotMu      sync.Mutex
	slotRefs    int
	slotRelease func()
)

// Acquire blocks until this process holds a PostgreSQL slot. Calls nest: pair each with Release.
func Acquire() {
	slotMu.Lock()
	defer slotMu.Unlock()
	if slotRefs == 0 {
		slotRelease = acquireSlot(slotDir(), maxSlots(), pollEvery)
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

func slotDir() string {
	if d := strings.TrimSpace(os.Getenv(SlotDirEnv)); d != "" {
		return d
	}
	return defaultSlotDir()
}
