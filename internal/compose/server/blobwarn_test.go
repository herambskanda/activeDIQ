package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// With no blob directory the server still starts, and says in the log that exports are off and which
// setting turns them on (M2a-F5 S2). With one set, it says nothing.
func TestWarnNoBlobDir(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, nil))
	warnNoBlobDir(l, "/var/lib/activediq/blobs")
	if buf.Len() != 0 {
		t.Fatalf("a configured directory must not warn: %s", buf.String())
	}
	warnNoBlobDir(l, "")
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "ACTIVEDIQ_BLOB_DIR") {
		t.Fatalf("want a WARN naming ACTIVEDIQ_BLOB_DIR, got %q", out)
	}
}
