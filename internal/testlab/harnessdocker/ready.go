package harnessdocker

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// InitArgs returns the `docker run` arguments that make a throw-away PostgreSQL initialise faster: initdb
// otherwise ends by syncing the whole new data directory to disk, which stalls on a busy machine.
func InitArgs() []string { return []string{"-e", "POSTGRES_INITDB_ARGS=--no-sync"} }

// MemoryEnv set to "1" keeps a throw-away PostgreSQL's data directory in memory instead of on the disk.
const MemoryEnv = "ACTIVEDIQ_TEST_PG_TMPFS"

// DataArgs returns the `docker run` arguments that put the data of a PostgreSQL container of image on a
// tmpfs, or none unless MemoryEnv asks for it. The directory is the volume the image itself declares (it moved
// up in 18), so an overridden or oddly labelled image is mounted where it keeps its data. An image that is not
// here yet cannot be asked, and keeps its data on the disk.
func DataArgs(image string) []string {
	if os.Getenv(MemoryEnv) != "1" {
		return nil
	}
	out, err := exec.Command("docker", "image", "inspect", "-f", "{{range $dir, $_ := .Config.Volumes}}{{println $dir}}{{end}}", image).Output()
	if err != nil {
		return nil
	}
	return tmpfsArgs(strings.Fields(string(out)))
}

// tmpfsArgs mounts a tmpfs on each PostgreSQL directory among the declared volumes.
func tmpfsArgs(volumes []string) []string {
	var args []string
	for _, dir := range volumes {
		if dir == "/var/lib/postgresql" || dir == "/var/lib/postgresql/data" {
			args = append(args, "--tmpfs", dir+":size=2g")
		}
	}
	return args
}

const (
	// ReadyTimeout bounds how long a new PostgreSQL container may take to answer. With --no-sync, 20 starts
	// on a busy 24-core machine (load 13 to 40) took 1.8 to 4.9 s; with initdb's sync up to 11 s. Heavier
	// load has exceeded 90 s, and a healthy start returns as soon as it answers, so the bound is generous.
	ReadyTimeout = 3 * time.Minute
	// attemptTimeout bounds one probe: the published port accepts TCP before PostgreSQL listens, and a
	// connection that is never answered must not use up the whole deadline.
	attemptTimeout = 10 * time.Second
	retryPause     = 300 * time.Millisecond
	exitCheckEvery = 2 * time.Second
)

// WaitReady calls probe until it succeeds. It gives up when timeout passes, when ctx ends, or as soon as
// the container id is no longer running; the error then carries the end of the container's log.
func WaitReady(ctx context.Context, id string, timeout time.Duration, probe func(context.Context) error) error {
	return waitReady(ctx, id, timeout, attemptTimeout, probe)
}

func waitReady(ctx context.Context, id string, timeout, perAttempt time.Duration, probe func(context.Context) error) error {
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	checked := time.Now()
	for wait.Err() == nil {
		attempt, done := context.WithTimeout(wait, perAttempt)
		err := probe(attempt)
		done()
		if err == nil {
			return nil
		}
		// An attempt cut short by the overall deadline says less than the one before it.
		if wait.Err() == nil || last == nil {
			last = err
		}
		if time.Since(checked) >= exitCheckEvery {
			checked = time.Now()
			if why, stopped := exited(wait, id); stopped {
				return fmt.Errorf("the container exited: %s (last attempt: %w)", why, last)
			}
		}
		select {
		case <-wait.Done():
		case <-time.After(retryPause):
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if why, stopped := exited(ctx, id); stopped {
		return fmt.Errorf("the container exited: %s (last attempt: %v)", why, last)
	}
	if last == nil {
		last = wait.Err()
	}
	return fmt.Errorf("no answer within %s: %w", timeout, last)
}

// exited reports whether the container has stopped or is gone. A docker command that fails for any other
// reason (a slow or busy daemon) is not taken as an exit.
func exited(ctx context.Context, id string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", id).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if strings.Contains(strings.ToLower(text), "no such") {
			return "it no longer exists", true
		}
		return "", false
	}
	code, stopped := strings.CutPrefix(text, "false ")
	if !stopped {
		return "", false
	}
	return "exit code " + code + ", log: " + Logs(ctx, id), true
}

// Logs returns the last lines of a container's log, for an error message.
func Logs(ctx context.Context, id string) string {
	out, err := exec.CommandContext(ctx, "docker", "logs", "--tail", "15", id).CombinedOutput()
	if err != nil {
		return "(unavailable)"
	}
	return strings.TrimSpace(string(out))
}
