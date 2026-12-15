package connection_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	rootOU1  = "11111111-aaaa-4bbb-8ccc-000000000001"
	rootOU2  = "11111111-aaaa-4bbb-8ccc-000000000002"
	rootHead = "11111111-aaaa-4bbb-8ccc-0000000000ff" // a Tier-0 object (a naming-context head)
	rootGone = "11111111-aaaa-4bbb-8ccc-00000000dead"
	rootLeaf = "11111111-aaaa-4bbb-8ccc-0000000000ee" // a user or group
)

func newRootSvc(t *testing.T, s *storetest.Server) *svcEnv {
	t.Helper()
	e := newSvc(t, s)
	e.cl.set(passing(), nil)
	return e
}

// seedRoots puts a set in the two tables. The product writes them only through the Action
// connections.managedroots.update; these tests are about what reads the set.
func (e *svcEnv) seedRoots(t *testing.T, tid tenant.ID, id connection.ID, roots ...string) {
	t.Helper()
	at := time.Now().Truncate(time.Microsecond)
	exec := func(q string, args ...any) {
		if _, err := e.raw(tid, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM public.connection_managed_roots WHERE connection_id = $1::uuid`, string(id))
	for _, g := range roots {
		exec(`INSERT INTO public.connection_managed_roots (tenant_id, connection_id, root_guid, added_by, added_at)
			VALUES ($1::uuid, $2::uuid, $3, 'alice', $4)`, tid.String(), string(id), g, at)
	}
	exec(`INSERT INTO public.connection_managed_root_state (tenant_id, connection_id, roots_changed_at)
		VALUES ($1::uuid, $2::uuid, $3)
		ON CONFLICT (tenant_id, connection_id) DO UPDATE SET roots_changed_at = EXCLUDED.roots_changed_at`, tid.String(), string(id), at)
}

// setRoots seeds the set and then does what follows a committed change of it.
func (e *svcEnv) setRoots(t *testing.T, id connection.ID, roots ...string) error {
	t.Helper()
	e.seedRoots(t, e.a, id, roots...)
	return e.svc.VerifyAfterRootsChange(context.Background(), e.a, id, human("alice"))
}

func (e *svcEnv) roots(t *testing.T, id connection.ID) []string {
	t.Helper()
	m, err := e.reg.ManagedRoots(context.Background(), e.a, id)
	if err != nil {
		t.Fatal(err)
	}
	return m.Roots
}

// B8: the writer takes only the runner's Step.
func TestReplaceManagedRootsZeroStep(t *testing.T) {
	var zero step.Step
	err := connection.Store{}.ReplaceManagedRoots(context.Background(), zero, connection.ID(rootOU2),
		[]string{rootOU1}, nil, time.Now())
	if !errors.Is(err, step.ErrZeroStep) {
		t.Fatalf("err = %v", err)
	}
}

func TestCanonRoots(t *testing.T) {
	got, err := connection.CanonRoots([]string{strings.ToUpper(rootOU2), rootOU1, rootOU2})
	if err != nil || !slices.Equal(got, []string{rootOU1, rootOU2}) {
		t.Fatalf("%v %v", got, err)
	}
	many := make([]string, connection.MaxManagedRoots+1)
	for i := range many {
		many[i] = fmt.Sprintf("22222222-aaaa-4bbb-8ccc-%012d", i+1)
	}
	if _, err := connection.CanonRoots(many); !errors.Is(err, connection.ErrTooManyRoots) {
		t.Errorf("over cap: %v", err)
	}
	for _, bad := range []string{"OU=x,DC=corp", "00000000-0000-0000-0000-000000000000", ""} {
		if _, err := connection.CanonRoots([]string{bad}); !errors.Is(err, connection.ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestRootsSettable(t *testing.T) {
	for _, st := range []connection.State{connection.StateDraft, connection.StateVerifying, connection.StateActive, connection.StateSuspended} {
		if err := connection.RootsSettable(connection.Connection{Kind: connection.KindADForest, State: st}); err != nil {
			t.Errorf("%s: %v", st, err)
		}
	}
	for _, c := range []connection.Connection{
		{Kind: connection.KindEntraTenant, State: connection.StateActive},
		{Kind: connection.KindADForest, State: connection.StateDiscarded},
	} {
		if err := connection.RootsSettable(c); !errors.Is(err, connection.ErrRootsNotSettable) || !errors.Is(err, connection.ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// A draft runs an onboarding check after a change; a connection in service runs a manual one.
func TestVerifyAfterRootsChangeKind(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		c := e.draft(t)
		e.cl.set(judged(rootOU1), nil)
		wantKind := func(kind connection.VerificationKind) {
			t.Helper()
			n := len(e.cl.reqs)
			if err := e.setRoots(t, c.ID, rootOU1); err != nil {
				t.Fatal(err)
			}
			if len(e.cl.reqs) != n+1 || e.cl.reqs[n].Kind != kind {
				t.Fatalf("runs = %+v, want one more of kind %s", e.cl.reqs, kind)
			}
		}
		wantKind(connection.KindOnboarding)
		e.bind(t, e.a, c.ID) // DM-10.I3: the database wants a binding before active
		for _, step := range [][2]connection.State{{connection.StateDraft, connection.StateActive}, {connection.StateActive, connection.StateSuspended}} {
			if _, err := e.reg.Transition(context.Background(), e.a, c.ID, step[0], step[1]); err != nil {
				t.Fatal(err)
			}
			wantKind(connection.KindManual)
		}
	})
}

// The set stands although the verification that should follow cannot run: the caller is told.
func TestVerifyAfterRootsChangeNotStarted(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		c := e.draft(t)
		if _, err := e.reg.Transition(context.Background(), e.a, c.ID, connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}
		if err := e.setRoots(t, c.ID, rootOU1); !errors.Is(err, connection.ErrRootsNotVerified) || !slices.Equal(e.roots(t, c.ID), []string{rootOU1}) || e.cl.calls != 0 {
			t.Fatalf("err %v, roots %v, calls %d", err, e.roots(t, c.ID), e.cl.calls)
		}
	})
}

func TestManagedRootsTenantIsolation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		e.seedRoots(t, e.a, c.ID, rootOU1)
		if _, err := e.reg.ManagedRoots(ctx, e.b, c.ID); !errors.Is(err, connection.ErrNotFound) {
			t.Fatalf("other tenant read: %v", err)
		}
		for _, q := range []string{`SELECT 1 FROM public.connection_managed_roots`, `SELECT 1 FROM public.connection_managed_root_state`} {
			if got, err := e.raw(e.a, q); err != nil || got != 1 {
				t.Fatalf("own rows: %d %v", got, err)
			}
			if got, err := e.raw(e.b, q); err != nil || got != 0 {
				t.Fatalf("other tenant rows: %d %v", got, err)
			}
		}
		// The database refuses on its own: another tenant's row, and a non-canonical GUID.
		ins := `INSERT INTO public.connection_managed_roots (tenant_id, connection_id, root_guid, added_by, added_at) VALUES ($1::uuid, $2::uuid, $3, 'x', now())`
		if _, err := e.raw(e.b, ins, e.a.String(), string(c.ID), rootOU2); err == nil {
			t.Fatal("RLS let another tenant's row in")
		}
		if _, err := e.raw(e.a, ins, e.a.String(), string(c.ID), strings.ToUpper(rootOU2)); err == nil {
			t.Fatal("non-canonical root stored")
		}
		if !slices.Equal(e.roots(t, c.ID), []string{rootOU1}) {
			t.Fatalf("roots = %v", e.roots(t, c.ID))
		}
	})
}

// A12: no SQL, GUID or DN in the managed-roots code is built by formatting or concatenation.
func TestManagedRootsNoStringBuilding(t *testing.T) {
	for _, file := range []string{"managedroots.go", "../client/rootprobe.go", "../../modules/connections/managedroots.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == "strings" || p == "text/template" {
				t.Errorf("%s imports %s", file, p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				for _, side := range []ast.Expr{x.X, x.Y} {
					if l, ok := side.(*ast.BasicLit); ok && l.Kind == token.STRING && x.Op == token.ADD {
						t.Errorf("%s concatenates %s", file, l.Value)
					}
				}
			case *ast.SelectorExpr:
				if p, ok := x.X.(*ast.Ident); ok && p.Name == "fmt" && strings.HasPrefix(x.Sel.Name, "Sprint") {
					t.Errorf("%s calls fmt.%s", file, x.Sel.Name)
				}
			}
			return true
		})
	}
}
