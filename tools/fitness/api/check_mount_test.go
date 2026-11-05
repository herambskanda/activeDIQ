package main

import (
	"strings"
	"testing"
	"time"
)

const unmountedMsg = "no non-test file under internal/compose or cmd binds it"

func mountBase() map[string]string {
	f := base()
	f["internal/modules/users/api/h.gen.go"] = genFile
	return f
}

func mountMsgs(t *testing.T, f map[string]string) []string {
	var out []string
	for _, v := range run(t, f) {
		if v.Check == "A4" {
			out = append(out, v.String())
		}
	}
	return out
}

func TestMountUnmountedTagFails(t *testing.T) {
	ms := mountMsgs(t, mountBase())
	if len(ms) != 1 || !strings.Contains(ms[0], `tag "users"`) || !strings.Contains(ms[0], unmountedMsg) {
		t.Fatalf("want one violation naming tag users, got %v", ms)
	}
}

func TestMountedTagPasses(t *testing.T) {
	f := mountBase()
	f["internal/compose/server/users.go"] = "package server\n\nimport \"github.com/skenzeriq/activediq/internal/modules/users/api\"\n\nvar _ = api.Bind\n"
	if ms := mountMsgs(t, f); len(ms) != 0 {
		t.Fatalf("mounted via the api package must pass: %v", ms)
	}
	f = mountBase()
	f["internal/compose/server/users.go"] = "package server\n\nimport \"github.com/skenzeriq/activediq/internal/modules/users\"\n\nvar _ = users.H{}.Bind()\n"
	if ms := mountMsgs(t, f); len(ms) != 0 {
		t.Fatalf("mounted via the module's Bind must pass: %v", ms)
	}
}

func TestMountTestFileDoesNotCount(t *testing.T) {
	f := mountBase()
	f["internal/compose/server/users_test.go"] = "package server\n\nimport \"github.com/skenzeriq/activediq/internal/modules/users/api\"\n\nvar _ = api.Bind\n"
	if ms := mountMsgs(t, f); len(ms) != 1 {
		t.Fatalf("a test file must not count as a mount: %v", ms)
	}
}

func TestMountImportWithoutBindDoesNotCount(t *testing.T) {
	f := mountBase()
	f["internal/compose/server/users.go"] = "package server\n\nimport _ \"github.com/skenzeriq/activediq/internal/modules/users\"\n"
	if ms := mountMsgs(t, f); len(ms) != 1 {
		t.Fatalf("importing the module without binding must not count: %v", ms)
	}
}

func TestMountAllowList(t *testing.T) {
	old := today
	defer func() { today = old }()
	today = func() time.Time { return time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC) }
	list := func(l string) map[string]string {
		f := mountBase()
		f[unmountedAllowlistRel] = l
		return f
	}
	if ms := mountMsgs(t, list("users | 2026-12-01 | T-2000 | waiting for the handler\n")); len(ms) != 0 {
		t.Fatalf("a dated, owned entry must allow the tag: %v", ms)
	}
	for name, c := range map[string]struct{ line, want string }{
		"expired":         {"users | 2026-11-01 | T-2000 | x\n", "expired on 2026-11-01"},
		"no ticket":       {"users | 2026-12-01 | soon | x\n", "not a ticket id"},
		"no date":         {"users | someday | T-2000 | x\n", "not a YYYY-MM-DD date"},
		"no reason":       {"users | 2026-12-01 | T-2000\n", "must be: tag"},
		"stale (mounted)": {"ghost | 2026-12-01 | T-2000 | x\n", "remove the entry"},
	} {
		ms := strings.Join(mountMsgs(t, list(c.line)), "\n")
		if !strings.Contains(ms, c.want) {
			t.Errorf("%s: want %q in %s", name, c.want, ms)
		}
	}
}
