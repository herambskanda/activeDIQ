package harnessdocker

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A probe that is never answered is cut off by its own timeout and retried, not left to use the deadline.
func TestWaitReadyGivesEachAttemptItsOwnTimeout(t *testing.T) {
	attempts := 0
	err := waitReady(context.Background(), "", time.Minute, 20*time.Millisecond, func(ctx context.Context) error {
		if attempts++; attempts < 3 {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("attempts %d, err %v", attempts, err)
	}
}

// A container that has stopped ends the wait at once, with its log in the error.
func TestWaitReadyStopsWhenTheContainerExited(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil || exec.Command("docker", "info").Run() != nil {
		t.Skip("docker unavailable")
	}
	const img = "postgres:16-alpine"
	id := docker(t, append(append([]string{"create"}, RunArgs()...), "--entrypoint", "sh", img, "-c", "echo broken-start; exit 3")...)
	t.Cleanup(func() { Remove(id) })
	docker(t, "start", id)
	refused := errors.New("connection refused")
	began := time.Now()
	err := WaitReady(context.Background(), id, 2*time.Minute, func(context.Context) error { return refused })
	if !errors.Is(err, refused) || !strings.Contains(err.Error(), "exit code 3") || !strings.Contains(err.Error(), "broken-start") {
		t.Fatalf("err = %v", err)
	}
	if took := time.Since(began); took > time.Minute {
		t.Fatalf("took %s", took)
	}
}
