package connector

// M2a-F1 S5: a refused first open leaves refused.mark, and a restart with the same credential files
// makes no open call. The marks go through ownerfile, so these tests use a real state directory.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
)

// markBuild is a build over a fresh state directory whose fingerprint is *fp.
func markBuild(t *testing.T, fp *string) (*build, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "data")
	d, err := ownerfile.CreateDir(data)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	b := &build{loc: Local{DataDir: data}, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		guard: NewGuard(func() (string, error) { return *fp, nil })}
	return b, data
}

// refusingOpen is an opener the DC refuses: it records the refusal as the production opener does.
func refusingOpen(b *build, fp *string, calls *int) func(context.Context) (service.Backend, error) {
	return func(context.Context) (service.Backend, error) {
		*calls++
		b.guard.Record(service.CredentialRefused, *fp)
		return service.Backend{}, fmt.Errorf("connector: open directory session: code BIND_FAILED: %w", service.ErrCredentialRefused)
	}
}

func readMark(t *testing.T, data string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(data, refusedMarkFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBootRefusedKeytabLeavesMark(t *testing.T) {
	fp := "aa11"
	b, data := markBuild(t, &fp)
	var calls int
	_, err := b.serve(context.Background(), refusingOpen(b, &fp, &calls))
	if !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("serve = %v, want ErrCredentialRefused", err)
	}
	if calls != 1 {
		t.Fatalf("open calls = %d, want 1", calls)
	}
	if got := readMark(t, data); got != refusedMarkPrefix+fp+"\n" {
		t.Fatalf("mark = %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(data, refusedMarkFile)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("mark mode = %v, %v; want owner-only", fi, err)
		}
	}
}

func TestBootRefusedKeytabHoldsMark(t *testing.T) {
	fp := "aa11"
	b, data := markBuild(t, &fp)
	var calls int
	if _, err := b.serve(context.Background(), refusingOpen(b, &fp, &calls)); !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("first start = %v", err)
	}
	// The supervisor restarts the process: a new build, the same credential files.
	b2 := &build{loc: b.loc, log: b.log, guard: NewGuard(func() (string, error) { return fp, nil })}
	var calls2 int
	if _, err := b2.serve(context.Background(), refusingOpen(b2, &fp, &calls2)); !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("second start = %v, want ErrCredentialRefused", err)
	}
	if calls2 != 0 {
		t.Fatalf("second start made %d open calls, want 0", calls2)
	}
	if got := readMark(t, data); got != refusedMarkPrefix+fp+"\n" {
		t.Fatalf("mark changed: %q", got)
	}
}

// A changed keytab or configuration changes the fingerprint: the start opens normally and the old mark
// no longer holds.
func TestBootChangedKeytabStartsNormally(t *testing.T) {
	fp := "aa11"
	b, data := markBuild(t, &fp)
	var calls int
	if _, err := b.serve(context.Background(), refusingOpen(b, &fp, &calls)); !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("first start = %v", err)
	}
	fp = "bb22" // the keytab was replaced
	b2 := &build{loc: b.loc, log: b.log, guard: NewGuard(func() (string, error) { return fp, nil })}
	var calls2 int
	errDown := errors.New("dc unreachable")
	_, err := b2.serve(context.Background(), func(context.Context) (service.Backend, error) {
		calls2++
		return service.Backend{}, errDown
	})
	if !errors.Is(err, errDown) || calls2 != 1 {
		t.Fatalf("start = %v after %d open calls; want the open's own error after exactly 1", err, calls2)
	}
	if errors.Is(err, ErrCredentialRefused) {
		t.Fatal("an unreachable DC must not read as a refused credential")
	}
	if got := strings.TrimSpace(readMark(t, data)); got != "" {
		t.Fatalf("stale mark not cleared: %q", got)
	}
}

// A mark whose owner or mode is wrong is refused, never trusted and never ignored: no open call.
func TestBootMarkWithWrongPermissionsIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode bits; Windows DACLs are covered by the ownerfile windows tests")
	}
	fp := "aa11"
	b, data := markBuild(t, &fp)
	path := filepath.Join(data, refusedMarkFile)
	// A mark that matches the current fingerprint, but group-readable.
	if err := os.WriteFile(path, []byte(refusedMarkPrefix+fp+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	var calls int
	_, err := b.serve(context.Background(), refusingOpen(b, &fp, &calls))
	if !errors.Is(err, ErrRefusedMarkUnsafe) || !errors.Is(err, ownerfile.ErrUnsafe) {
		t.Fatalf("serve = %v, want ErrRefusedMarkUnsafe wrapping ownerfile.ErrUnsafe", err)
	}
	if calls != 0 {
		t.Fatalf("open calls = %d, want 0", calls)
	}
	// Content this process did not write is refused too, even with the right mode.
	if err := os.WriteFile(path, []byte("not a mark"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.serve(context.Background(), refusingOpen(b, &fp, &calls)); !errors.Is(err, ErrRefusedMarkUnsafe) || calls != 0 {
		t.Fatalf("serve = %v after %d calls, want ErrRefusedMarkUnsafe and 0", err, calls)
	}
}

// The mark holds a fingerprint and nothing else, and a refusal text carries no secret.
func TestRefusedMarkHoldsNoSecret(t *testing.T) {
	fp := "aa11"
	b, data := markBuild(t, &fp)
	var calls int
	_, err := b.serve(context.Background(), refusingOpen(b, &fp, &calls))
	if err == nil || strings.Contains(err.Error(), fp) {
		t.Fatalf("error %v must not carry the fingerprint", err)
	}
	if got := readMark(t, data); strings.Count(got, "\n") != 1 || !strings.HasPrefix(got, refusedMarkPrefix) {
		t.Fatalf("mark = %q", got)
	}
}
