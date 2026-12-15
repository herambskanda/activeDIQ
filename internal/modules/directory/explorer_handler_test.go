package directory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	jsonv2 "encoding/json/v2"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
)

type fakeExplorer struct{ err error }

func (f fakeExplorer) Roots(context.Context, directory.ExplorerCall) (directory.ExplorerRootsView, error) {
	return directory.ExplorerRootsView{}, f.err
}

func (f fakeExplorer) Node(context.Context, directory.ExplorerCall) (directory.ExplorerNodeAnswer, error) {
	return directory.ExplorerNodeAnswer{}, f.err
}

func (f fakeExplorer) Children(context.Context, directory.ExplorerCall) (directory.ExplorerChildrenView, error) {
	return directory.ExplorerChildrenView{}, f.err
}

var explorerPaths = []string{
	"/directory/explorer/roots",
	"/directory/explorer/nodes/" + objGUID,
	"/directory/explorer/nodes/" + objGUID + "/children",
}

func TestExplorerNoLonger501(t *testing.T) {
	w := getObject(t, directory.Handlers{Explorer: fakeExplorer{}}, ports{}, ports{}, explorerPaths[0])
	if w.Code != 200 {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	for _, p := range explorerPaths[1:] {
		w := getObject(t, directory.Handlers{Explorer: fakeExplorer{err: errors.New("boom")}}, ports{}, ports{}, p)
		if w.Code != 503 || strings.Contains(w.Body.String(), "boom") {
			t.Errorf("%s: status = %d, body %s", p, w.Code, w.Body)
		}
	}
}

func TestExplorerRefusesBeforeTheServiceIsReached(t *testing.T) {
	h := directory.Handlers{Explorer: fakeExplorer{}}
	for _, p := range explorerPaths {
		if w := getObject(t, h, failAuthn{}, ports{}, p); w.Code != 401 {
			t.Errorf("%s unauthenticated: %d", p, w.Code)
		}
		if w := getObject(t, h, ports{}, denyAll{}, p); w.Code != 403 {
			t.Errorf("%s no permission: %d", p, w.Code)
		}
		if w := getObject(t, h, tokenPorts{}, ports{}, p); w.Code != 403 {
			t.Errorf("%s token: %d", p, w.Code)
		}
	}
}

func TestExplorerHiddenEqualsMissing404(t *testing.T) {
	h := directory.Handlers{Explorer: fakeExplorer{err: inventory.ErrExplorerNotFound}}
	var bodies []string
	for _, p := range []string{explorerPaths[1], explorerPaths[2], "/directory/explorer/nodes/00000000-0000-4000-8000-000000000099"} {
		w := getObject(t, h, ports{}, ports{}, p)
		if w.Code != 404 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
		var m map[string]any
		if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "instance")
		delete(m, "traceId")
		b, err := jsonv2.Marshal(m, jsonv2.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, string(b))
	}
	if bodies[0] != bodies[1] || bodies[0] != bodies[2] {
		t.Fatalf("answers differ: %v", bodies)
	}
}

func TestExplorerCursorBoundToScopeAndNode(t *testing.T) {
	c, err := directory.NewExplorerCursors([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	b := directory.ExplorerBinding{Tenant: "t", Principal: "p", Object: objGUID, Connection: objConn, Scope: [32]byte{1}}
	pos := inventory.ExplorerPosition{Leaf: true, SortName: "cn=hidden person", Object: objGUID}
	s, err := c.Seal(pos, b)
	if err != nil {
		t.Fatal(err)
	}
	got, left, err := c.Open(s, b)
	if err != nil || left || got != pos {
		t.Fatalf("%+v %v %v", got, left, err)
	}
	for name, change := range map[string]func(*directory.ExplorerBinding){
		"tenant":     func(b *directory.ExplorerBinding) { b.Tenant = "u" },
		"principal":  func(b *directory.ExplorerBinding) { b.Principal = "q" },
		"node":       func(b *directory.ExplorerBinding) { b.Object = objConn },
		"connection": func(b *directory.ExplorerBinding) { b.Connection = "" },
		"view":       func(b *directory.ExplorerBinding) { b.ContainersOnly = true },
		"scope":      func(b *directory.ExplorerBinding) { b.Scope[0] = 2 },
	} {
		other := b
		change(&other)
		if _, _, err := c.Open(s, other); !errors.Is(err, directory.ErrExplorerCursorInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"", "x", s[:len(s)-4], "A" + s[1:]} {
		if bad == s {
			continue
		}
		if _, _, err := c.Open(bad, b); !errors.Is(err, directory.ErrExplorerCursorInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The position may name a hidden row: the cursor neither shows it nor varies in length with it.
	long := pos
	long.SortName = strings.Repeat("n", 2000)
	s2, err := c.Seal(long, b)
	if err != nil || len(s2) != len(s) || len(s) > 512 {
		t.Fatalf("lengths %d %d %v", len(s), len(s2), err)
	}
	if _, left, err := c.Open(s2, b); err != nil || !left {
		t.Fatal(left, err)
	}
}
