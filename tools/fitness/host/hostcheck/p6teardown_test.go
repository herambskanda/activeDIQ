package hostcheck

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeDockerCLI puts a `docker` on PATH that records every call. Its control probe cannot get out, and
// building the lab DC image never ends.
const fakeDockerCLI = `#!/bin/sh
echo "$*" >> "$FAKE_DOCKER_LOG"
case "$*" in
  "network inspect"*) echo "172.30.0.0/16 " ;;
  *"wget -q"*) exit 1 ;;
  "ps -aq --filter network="*) echo attached1 ;;
  "build "*) : > "$FAKE_DOCKER_LOG.building"; exec sleep 60 ;;
esac
`

func fakeDocker(t *testing.T) (calls func() []string, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fakeDockerCLI), 0o755); err != nil { //nolint:gosec // an executable test double
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_DOCKER_LOG", log)
	return func() []string {
		b, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}, log
}

// A P6 run that is told to stop (SIGTERM cancels its context) takes down its network, and the containers on
// it, before anything else.
func TestP6StoppedMidRunRemovesItsNetwork(t *testing.T) {
	calls, log := fakeDocker(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(log + ".building"); err == nil {
				cancel()
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	began := time.Now()
	if err := P6(ctx, P6Options{Repo: t.TempDir()}); err == nil {
		t.Fatal("a stopped run passed")
	}
	if d := time.Since(began); d > 20*time.Second {
		t.Fatalf("the stopped run took %s to end", d)
	}
	got := calls()
	var network string
	for _, c := range got {
		if f := strings.Fields(c); strings.HasPrefix(c, "network create ") {
			network = f[len(f)-1]
			if !strings.Contains(c, "--label "+p6OwnerLabel+"="+strconv.Itoa(os.Getpid())) {
				t.Errorf("the network does not name its owner: %s", c)
			}
		}
	}
	if network == "" {
		t.Fatalf("no network was created: %q", got)
	}
	rm, net := slices.Index(got, "rm -f -v attached1"), slices.Index(got, "network rm "+network)
	if rm < 0 || net < rm {
		t.Fatalf("want the attached container and then the network removed: %q", got)
	}
}

func TestP6TeardownRunsOnceInReverseAndAtOnceWhenLate(t *testing.T) {
	var down p6teardown
	var got []string
	say := func(s string) func() { return func() { got = append(got, s) } }
	down.add(say("network"))
	down.add(say("container"))
	down.run(say("first"))
	down.run(say("again"))
	down.add(say("late"))
	if want := []string{"first", "container", "network", "late"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Leftovers of runs that were killed outright are removed by the next one; what a live run owns is not.
func TestP6ReapRemovesOnlyWhatNoLiveRunOwns(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return "activediq-p6-" + strconv.FormatInt(now.Add(-d).UnixNano(), 36) }
	dead, live, oldNoOwner, newNoOwner := at(time.Minute), at(2*time.Minute), at(3*time.Hour), at(10*time.Minute)
	var calls []string
	docker := func(_ context.Context, args ...string) (string, error) {
		c := strings.Join(args, " ")
		calls = append(calls, c)
		switch {
		case strings.HasPrefix(c, "network ls"):
			return dead + " 111\n" + live + " 222\n" + oldNoOwner + " \n" + newNoOwner + " \nactivediq-p6-notanonce! \n", nil
		case strings.HasPrefix(c, "volume ls"):
			return "p6-dc-state-a 111\np6-dc-state-b 222\n", nil
		case c == "ps -aq --filter network="+dead:
			return "c1\n", nil
		}
		return "", nil
	}
	reapP6(context.Background(), docker, func(pid string) bool { return pid == "222" }, now)
	var removed []string
	for _, c := range calls {
		if strings.Contains(c, "rm ") {
			removed = append(removed, c)
		}
	}
	want := []string{"rm -f -v c1", "network rm " + dead, "network rm " + oldNoOwner, "volume rm p6-dc-state-a"}
	if !slices.Equal(removed, want) {
		t.Fatalf("removed %q, want %q", removed, want)
	}
}
