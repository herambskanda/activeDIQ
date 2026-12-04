package connector

import (
	"os"
	"testing"
)

// privDir is a state directory as ownerfile.EnsureDir makes it: OpenAppend and ReadFile refuse a
// parent with group or other access (T-1218), and t.TempDir() is 0755 under the process umask.
func privDir(t testing.TB) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}
