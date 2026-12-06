package harnessdocker

import (
	"strings"
	"testing"
)

func TestTmpfsArgsFollowTheDeclaredVolume(t *testing.T) {
	for volume, want := range map[string]string{
		"/var/lib/postgresql/data": "--tmpfs /var/lib/postgresql/data:size=2g", // up to 17
		"/var/lib/postgresql":      "--tmpfs /var/lib/postgresql:size=2g",      // 18
		"/srv/other":               "",
	} {
		if got := strings.Join(tmpfsArgs([]string{volume}), " "); got != want {
			t.Errorf("tmpfsArgs(%s) = %q, want %q", volume, got, want)
		}
	}
}

func TestDataArgsOffByDefaultAndForAnUnknownImage(t *testing.T) {
	t.Setenv(MemoryEnv, "")
	if got := DataArgs("postgres:16-alpine"); got != nil {
		t.Fatalf("off by default, got %v", got)
	}
	t.Setenv(MemoryEnv, "1")
	if got := DataArgs("activediq-no-such-image:none"); got != nil {
		t.Fatalf("an image that cannot be asked stays on the disk, got %v", got)
	}
}
