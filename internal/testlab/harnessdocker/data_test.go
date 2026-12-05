package harnessdocker

import (
	"strings"
	"testing"
)

func TestDataArgs(t *testing.T) {
	t.Setenv(MemoryEnv, "")
	if got := DataArgs("16"); got != nil {
		t.Fatalf("off by default, got %v", got)
	}
	t.Setenv(MemoryEnv, "1")
	for major, want := range map[string]string{
		"16": "--tmpfs /var/lib/postgresql/data:size=2g",
		"18": "--tmpfs /var/lib/postgresql:size=2g",
	} {
		if got := strings.Join(DataArgs(major), " "); got != want {
			t.Errorf("DataArgs(%s) = %q, want %q", major, got, want)
		}
	}
}
