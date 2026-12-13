package harnessdocker

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %s", args, out)
	}
	return strings.TrimSpace(string(out))
}

// VolumesOf lists the volume names mounted into a container.
func volumesOf(t *testing.T, id string) []string {
	return strings.Fields(docker(t, "inspect", "-f", "{{range .Mounts}}{{.Name}} {{end}}", id))
}

func volumeExists(t *testing.T, name string) bool {
	return exec.Command("docker", "volume", "inspect", name).Run() == nil
}

// TestRemoveAndReapLeaveNoContainerOrVolume proves the acceptance criteria: a labelled container
// with an anonymous volume is gone, with its volume, after Remove; and a leftover owned by a dead pid
// is reaped while one owned by this live process is not.
func TestRemoveAndReapLeaveNoContainerOrVolume(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil || exec.Command("docker", "info").Run() != nil {
		t.Skip("docker unavailable")
	}
	const img = "postgres:16-alpine" // declares an anonymous data volume, like the harness image
	run := func(extra ...string) string {
		a := append([]string{"run", "-d", "-e", "POSTGRES_PASSWORD=x"}, extra...)
		return docker(t, append(a, img)...)
	}
	// Owned by a pid that cannot exist: a killed test run's leftover.
	const tl, to = "activediq.harness.selftest", "activediq.harness.selftest.pid"
	dead := run("--label", tl+"=1", "--label", to+"=2147483646")
	// Owned by this live process: a sibling package's container must survive Reap.
	live := run(runArgs(tl, to)...)
	t.Cleanup(func() { Remove(dead); Remove(live) })
	deadVols, liveVols := volumesOf(t, dead), volumesOf(t, live)
	if len(deadVols) == 0 || len(liveVols) == 0 {
		t.Fatal("test image has no anonymous volume; the proof would be vacuous")
	}

	reap(tl, to)
	if got := docker(t, "ps", "-aq", "--filter", "id="+dead); got != "" {
		t.Fatalf("leftover container of a dead owner survived Reap: %s", got)
	}
	if got := docker(t, "ps", "-aq", "--filter", "id="+live); got == "" {
		t.Fatal("Reap removed a container owned by a live process")
	}
	if err := removeErr(live); err != nil {
		t.Fatal(err)
	}
	if got := docker(t, "ps", "-aq", "--filter", "id="+live); got != "" {
		t.Fatalf("harness container still present: %s", got)
	}
	for _, v := range append(deadVols, liveVols...) {
		if volumeExists(t, v) {
			t.Fatalf("anonymous volume %s leaked", v)
		}
	}
}

// A failed `docker rm` must reach the asserting caller with docker's own message, not surface later as a
// container that is "still present" with no cause. A fake docker on PATH: needs no daemon.
func TestRemoveErrReportsDockersMessage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake docker is a shell script")
	}
	dir := t.TempDir()
	const script = "#!/bin/sh\necho 'Error response from daemon: device or resource busy' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	err := removeErr("abc123")
	if err == nil || !strings.Contains(err.Error(), "device or resource busy") || !strings.Contains(err.Error(), "abc123") {
		t.Fatalf("removeErr = %v, want docker's message and the container id", err)
	}
	if err := removeErr(""); err != nil {
		t.Fatalf("removeErr with no id = %v, want nil without running docker", err)
	}
}
