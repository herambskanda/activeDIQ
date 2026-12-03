package hostcheck

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What P6 creates must not outlive the run: every network takes a subnet from Docker's address pool, and
// leftovers exhaust it (2026-12-03). A run that is told to stop tears down at once (the gate kills it a few
// seconds later), and the next run removes what one that was killed outright left behind.

const (
	p6NetPrefix  = "activediq-p6-"
	p6OwnerLabel = "activediq.p6.pid"
	// p6UnownedAge is how old a network without an owner label (made before there was one) must be before it
	// is taken for a leftover: longer than the 30 minutes a run may take.
	p6UnownedAge = time.Hour
)

// p6Docker runs one docker command and returns its output.
type p6Docker func(ctx context.Context, args ...string) (string, error)

func p6CLI(ctx context.Context, args ...string) (string, error) { return docker(ctx, nil, args...) }

func p6OwnerArgs() []string {
	return []string{"--label", p6OwnerLabel + "=" + strconv.Itoa(os.Getpid())}
}

// createP6Volume makes a volume that names the run that owns it, ahead of the container that mounts it.
func createP6Volume(ctx context.Context, name string) error {
	_, err := docker(ctx, nil, append(append([]string{"volume", "create"}, p6OwnerArgs()...), name)...)
	return err
}

// p6teardown runs the cleanups of a run once, newest first. One added after that runs at once, so nothing
// created while a stopped run unwinds is kept.
type p6teardown struct {
	mu    sync.Mutex
	steps []func()
	done  bool
}

func (t *p6teardown) add(f func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		f()
		return
	}
	t.steps = append(t.steps, f)
}

// run runs first (if any) and then the steps. A second caller waits for the first to finish and does nothing.
func (t *p6teardown) run(first func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return
	}
	t.done = true
	if first != nil {
		first()
	}
	for i := len(t.steps) - 1; i >= 0; i-- {
		t.steps[i]()
	}
}

// removeP6Network removes a network of one run together with the containers on it, which only that run
// starts or attaches.
func removeP6Network(ctx context.Context, d p6Docker, name string) {
	if out, err := d(ctx, "ps", "-aq", "--filter", "network="+name); err == nil {
		for _, id := range strings.Fields(out) {
			_, _ = d(ctx, "rm", "-f", "-v", id)
		}
	}
	_, _ = d(ctx, "network", "rm", name)
}

// reapP6 removes the networks and volumes of P6 runs whose process is gone. A network with no owner label is
// removed only when its name says it is older than p6UnownedAge, and never with containers: Docker refuses to
// remove one that is in use. Liveness is a pid check, so it assumes the runs share one pid namespace.
func reapP6(ctx context.Context, d p6Docker, alive func(pid string) bool, now time.Time) {
	format := `{{.Name}} {{.Label "` + p6OwnerLabel + `"}}`
	if out, err := d(ctx, "network", "ls", "--filter", "name="+p6NetPrefix, "--format", format); err == nil {
		for _, line := range strings.Split(out, "\n") {
			name, owner, _ := strings.Cut(strings.TrimSpace(line), " ")
			nonce, ours := strings.CutPrefix(name, p6NetPrefix)
			switch {
			case !ours:
			case owner != "":
				if !alive(owner) {
					removeP6Network(ctx, d, name)
				}
			default:
				if ns, err := strconv.ParseInt(nonce, 36, 64); err == nil && now.Sub(time.Unix(0, ns)) > p6UnownedAge {
					_, _ = d(ctx, "network", "rm", name)
				}
			}
		}
	}
	if out, err := d(ctx, "volume", "ls", "--filter", "label="+p6OwnerLabel, "--format", format); err == nil {
		for _, line := range strings.Split(out, "\n") {
			name, owner, _ := strings.Cut(strings.TrimSpace(line), " ")
			if name != "" && owner != "" && !alive(owner) {
				_, _ = d(ctx, "volume", "rm", name)
			}
		}
	}
}
