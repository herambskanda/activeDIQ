package connector

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/service"
)

var _ service.Guard = (*Guard)(nil)

type guardFixture struct {
	t       *testing.T
	g       *Guard
	cfg     string
	keytab  string
	now     atomic.Int64
	reads   atomic.Int32
	failFP  atomic.Bool
	fpCalls atomic.Int32
}

func newGuardFixture(t *testing.T) *guardFixture {
	t.Helper()
	dir := t.TempDir()
	f := &guardFixture{t: t, cfg: filepath.Join(dir, "connector.json"), keytab: filepath.Join(dir, "svc.keytab")}
	f.write(f.cfg, "config-1")
	f.write(f.keytab, "keytab-1")
	fp := FileFingerprint(f.cfg, f.keytab)
	f.g = NewGuard(func() (string, error) {
		f.fpCalls.Add(1)
		if f.failFP.Load() {
			return "", errors.New("unreadable")
		}
		return fp()
	})
	epoch := time.Unix(1_700_000_000, 0)
	f.g.now = func() time.Time { return epoch.Add(time.Duration(f.now.Load())) }
	return f
}

func (f *guardFixture) write(path, content string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *guardFixture) advance(d time.Duration) { f.now.Add(int64(d)) }

// fp is the fingerprint the opener takes BEFORE an open.
func (f *guardFixture) fp() string {
	f.t.Helper()
	s, err := f.g.Fingerprint()
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func wantLatched(t *testing.T, g *Guard, want bool) {
	t.Helper()
	if got, _ := g.Latched(); got != want {
		t.Fatalf("latched = %v, want %v", got, want)
	}
}

func TestGuardRefusalLatchesAtOnce(t *testing.T) {
	f := newGuardFixture(t)
	wantLatched(t, f.g, false)
	f.g.Record(service.CredentialRefused, f.fp())
	latched, reason := f.g.Latched()
	if !latched || reason == "" {
		t.Fatalf("latched = %v reason %q, want latched with a reason", latched, reason)
	}
}

func TestGuardUnlistedLatchesOnTheThirdWithTheSameFingerprint(t *testing.T) {
	f := newGuardFixture(t)
	fp := f.fp()
	f.g.Record(service.CredentialUnclassified, fp)
	f.g.Record(service.CredentialUnclassified, fp)
	wantLatched(t, f.g, false)
	f.g.Record(service.CredentialUnclassified, fp)
	wantLatched(t, f.g, true)
}

func TestGuardDifferentFingerprintResetsTheCount(t *testing.T) {
	f := newGuardFixture(t)
	f.g.Record(service.CredentialUnclassified, "a")
	f.g.Record(service.CredentialUnclassified, "a")
	f.g.Record(service.CredentialUnclassified, "b") // the files changed: count restarts at 1
	f.g.Record(service.CredentialUnclassified, "b")
	wantLatched(t, f.g, false)
	f.g.Record(service.CredentialUnclassified, "b")
	wantLatched(t, f.g, true)
}

func TestGuardSuccessResetsTheCount(t *testing.T) {
	f := newGuardFixture(t)
	fp := f.fp()
	f.g.Record(service.CredentialUnclassified, fp)
	f.g.Record(service.CredentialUnclassified, fp)
	f.g.Record(service.OpenOK, fp)
	f.g.Record(service.CredentialUnclassified, fp)
	f.g.Record(service.CredentialUnclassified, fp)
	wantLatched(t, f.g, false) // not three in a row
}

func TestGuardLatchHoldsWhileFilesAreUnchangedAndClearsOnChange(t *testing.T) {
	for name, change := range map[string]func(*guardFixture){
		"keytab": func(f *guardFixture) { f.write(f.keytab, "keytab-2") },
		"config": func(f *guardFixture) { f.write(f.cfg, "config-2") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newGuardFixture(t)
			f.g.Record(service.CredentialRefused, f.fp())
			for range 5 {
				f.advance(time.Hour)
				wantLatched(t, f.g, true) // same bytes: stays latched however long
			}
			change(f)
			f.advance(time.Second)
			wantLatched(t, f.g, false)
			// A cleared guard starts from zero: one unlisted failure does not latch.
			f.g.Record(service.CredentialUnclassified, f.fp())
			wantLatched(t, f.g, false)
		})
	}
}

// The fingerprint taken before the open is the one stored: a keytab replaced between the bind and the
// record differs from it, so the latch clears instead of never clearing.
func TestGuardKeepsThePreOpenFingerprint(t *testing.T) {
	f := newGuardFixture(t)
	before := f.fp()
	f.write(f.keytab, "keytab-2") // replaced while the bind was in flight
	f.g.Record(service.CredentialRefused, before)
	f.advance(time.Second)
	wantLatched(t, f.g, false)
}

func TestGuardRechecksAtMostOncePerSecond(t *testing.T) {
	f := newGuardFixture(t)
	f.g.Record(service.CredentialRefused, f.fp())
	wantLatched(t, f.g, true)
	f.advance(time.Second)
	wantLatched(t, f.g, true)
	base := f.fpCalls.Load()
	f.write(f.keytab, "keytab-2")
	for range 20 {
		f.advance(40 * time.Millisecond) // 0.8 s in all
		wantLatched(t, f.g, true)        // inside the window: answered from memory
	}
	if f.fpCalls.Load() != base {
		t.Fatalf("fingerprint re-read %d times inside one second", f.fpCalls.Load()-base)
	}
	f.advance(300 * time.Millisecond)
	wantLatched(t, f.g, false)
	if f.fpCalls.Load() != base+1 {
		t.Fatalf("fingerprint reads = %d, want one", f.fpCalls.Load()-base)
	}
}

// An unreadable file during the check is no change: the latch stays (fail safe against lockout).
func TestGuardStaysLatchedWhenTheFingerprintCannotBeRead(t *testing.T) {
	f := newGuardFixture(t)
	f.g.Record(service.CredentialRefused, f.fp())
	f.failFP.Store(true)
	f.advance(time.Second)
	wantLatched(t, f.g, true)
	f.failFP.Store(false)
	f.advance(time.Second)
	wantLatched(t, f.g, true) // same bytes as before
}

func TestGuardConcurrentCallersSeeOneState(t *testing.T) {
	f := newGuardFixture(t)
	fp := f.fp()
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(2)
		go func() { defer wg.Done(); f.g.Record(service.CredentialRefused, fp) }()
		go func() { defer wg.Done(); f.g.Latched() }()
	}
	wg.Wait()
	wantLatched(t, f.g, true)
	f.write(f.keytab, "keytab-2")
	f.advance(time.Second)
	var latched atomic.Int32
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l, _ := f.g.Latched(); l {
				latched.Add(1)
			}
		}()
	}
	wg.Wait()
	if latched.Load() != 0 {
		t.Fatalf("%d of 32 callers still saw the latch after the clear", latched.Load())
	}
}

func TestFileFingerprint(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for p, c := range map[string]string{a: "ab", b: "c"} {
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	x, err := FileFingerprint(a, b)()
	if err != nil || len(x) != 64 {
		t.Fatalf("fingerprint %q %v, want 64 hex digits", x, err)
	}
	// Moving a byte across the file boundary must change it: files are length-framed, not concatenated.
	if err := os.WriteFile(a, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("bc"), 0o600); err != nil {
		t.Fatal(err)
	}
	y, _ := FileFingerprint(a, b)()
	if x == y {
		t.Fatal("same fingerprint for different file contents")
	}
	if _, err := FileFingerprint(a, filepath.Join(dir, "missing"))(); err == nil {
		t.Fatal("a missing file must be an error, not an empty hash")
	}
}

// An empty fingerprint means the opener could not read the files before the open: unknown, so the
// latch must not clear on the next readable fingerprint (fail safe against lockout).
func TestGuardEmptyFingerprintNeverClears(t *testing.T) {
	for _, class := range []service.FailureClass{service.CredentialRefused, service.CredentialUnclassified} {
		f := newGuardFixture(t)
		for range unlistedLatchAfter {
			f.g.Record(class, "")
			if class == service.CredentialRefused {
				break
			}
		}
		wantLatched(t, f.g, true)
		f.advance(time.Second)
		wantLatched(t, f.g, true)
		f.write(f.keytab, "keytab-2")
		f.advance(time.Second)
		wantLatched(t, f.g, true)
	}
}
