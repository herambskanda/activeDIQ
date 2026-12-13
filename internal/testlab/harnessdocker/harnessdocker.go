// Package harnessdocker is the single place test Postgres containers are labelled, removed and reaped
// (T-0377). The postgres image declares an anonymous data volume, so a container removed without -v
// leaks ~74 MB each; a test process killed before cleanup leaks the container itself.
package harnessdocker

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	// Label marks every container a test harness starts.
	Label = "activediq.harness"
	// OwnerLabel records the pid of the test process that owns the container.
	OwnerLabel = "activediq.harness.pid"
)

// RunArgs returns the label arguments to insert into `docker run` for the current process.
func RunArgs() []string { return runArgs(Label, OwnerLabel) }

func runArgs(label, owner string) []string {
	return []string{"--label", label + "=1", "--label", owner + "=" + strconv.Itoa(os.Getpid())}
}

// Remove force-removes a container together with its anonymous volumes. It is best effort: callers are
// cleaning up and have nothing to do with a failure.
func Remove(id string) { _ = removeErr(id) }

// removeErr is Remove for a caller that asserts the removal happened.
func removeErr(id string) error {
	if id == "" {
		return nil
	}
	if out, err := exec.Command("docker", "rm", "-f", "-v", id).CombinedOutput(); err != nil {
		return fmt.Errorf("docker rm %s: %w: %s", id, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// OwnerAlive reports whether the process an owner label names still runs.
func OwnerAlive(pid string) bool { return ownerAlive(pid) }

// Reap removes harness containers (and volumes) whose owning process is gone, i.e. leftovers of a
// killed test run. Containers of live sibling processes (parallel packages) are left alone.
// Liveness is a pid check, so it assumes all test processes share one pid namespace.
func Reap() { reap(Label, OwnerLabel) }

// reap is parameterised so this package's own test can use a private label that the production
// reaper (run by every other test package in parallel) can never see.
func reap(label, owner string) {
	out, err := exec.Command("docker", "ps", "-a", "--filter", "label="+label+"=1",
		"--format", `{{.ID}} {{.Label "`+owner+`"}}`).Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		id, pid, _ := strings.Cut(strings.TrimSpace(line), " ")
		if id == "" || ownerAlive(pid) {
			continue
		}
		Remove(id)
	}
}
