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

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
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

type fakeProbe struct {
	err    error
	probed []string
}

func (p *fakeProbe) ProbeRoot(_ context.Context, _ tenant.ID, _ connection.Connection, guid string) (connection.RootState, error) {
	p.probed = append(p.probed, guid)
	if p.err != nil {
		return connection.RootState{}, p.err
	}
	return connection.RootState{Exists: guid != rootGone, Tier0: guid == rootHead, Container: guid != rootLeaf}, nil
}

func newRootSvc(t *testing.T, s *storetest.Server, probe connection.RootProbe) *svcEnv {
	t.Helper()
	e := newSvc(t, s)
	var opts []connection.Option
	if probe != nil {
		opts = append(opts, connection.WithRootProbe(probe))
	}
	svc, err := connection.NewService(e.reg, e.cl, e.rec, opts...)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	e.cl.set(passing(), nil)
	return e
}

func (e *svcEnv) roots(t *testing.T, id connection.ID) []string {
	t.Helper()
	m, err := e.reg.ManagedRoots(context.Background(), e.a, id)
	if err != nil {
		t.Fatal(err)
	}
	return m.Roots
}

func (e *svcEnv) rootEvents() []audit.Event {
	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	var out []audit.Event
	for _, ev := range e.rec.evs {
		if ev.Kind == connection.AuditManagedRootsChanged {
			out = append(out, ev)
		}
	}
	return out
}

func TestSetManagedRootsStoresAndAudits(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s, &fakeProbe{})
		ctx := context.Background()
		c := e.draft(t)

		before, err := e.reg.ManagedRoots(ctx, e.a, c.ID)
		if err != nil || len(before.Roots) != 0 || before.ChangedAt != nil {
			t.Fatalf("fresh connection: %+v %v", before, err)
		}
		// Upper case and duplicates are canonicalised to one set.
		got, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{strings.ToUpper(rootOU2), rootOU1, rootOU2}, human("alice"))
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{rootOU1, rootOU2}; !slices.Equal(got.Roots, want) || !slices.Equal(e.roots(t, c.ID), want) || got.ChangedAt == nil {
			t.Fatalf("set = %+v stored = %v", got, e.roots(t, c.ID))
		}
		// A verification is requested after the commit.
		if e.cl.calls != 1 || e.cl.reqs[0].Kind != connection.KindOnboarding {
			t.Fatalf("verify calls = %d %+v", e.cl.calls, e.cl.reqs)
		}
		second, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU2}, human("bob"))
		if err != nil {
			t.Fatal(err)
		}
		if !second.ChangedAt.After(*got.ChangedAt) || !slices.Equal(e.roots(t, c.ID), []string{rootOU2}) {
			t.Fatalf("replace: %+v after %v", second, got.ChangedAt)
		}
		evs := e.rootEvents()
		if len(evs) != 2 {
			t.Fatalf("events = %d", len(evs))
		}
		ev := evs[1]
		if ev.Outcome != audit.Success || ev.Actor.Requester.ID != "bob" || ev.Target.GUID != string(c.ID) || len(ev.Changes) != 1 ||
			!slices.Equal(ev.Changes[0].Before, []string{rootOU1, rootOU2}) || !slices.Equal(ev.Changes[0].After, []string{rootOU2}) {
			t.Fatalf("event = %+v", ev)
		}
		// An empty list is allowed and means no roots.
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, nil, human("alice")); err != nil || len(e.roots(t, c.ID)) != 0 {
			t.Fatalf("clear: %v %v", err, e.roots(t, c.ID))
		}
	})
}

// Whichever slice lands second removes the ErrV7eNotBuilt refusal; V7e is built (S1b), so a non-empty
// list is accepted.
func TestSetManagedRootsAcceptsAfterV7e(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s, &fakeProbe{})
		c := e.draft(t)
		if _, err := e.svc.SetManagedRoots(context.Background(), e.a, c.ID, []string{rootOU1}, human("alice")); err != nil {
			t.Fatalf("non-empty list refused: %v", err)
		}
	})
}

func refusedRoot(t *testing.T, root string, want error) {
	t.Helper()
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s, &fakeProbe{})
		ctx := context.Background()
		c := e.draft(t)
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("alice")); err != nil {
			t.Fatal(err)
		}
		calls := e.cl.calls
		// One bad root refuses the whole list.
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU2, root}, human("alice")); !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
		if !slices.Equal(e.roots(t, c.ID), []string{rootOU1}) || e.cl.calls != calls {
			t.Fatalf("stored = %v, calls %d", e.roots(t, c.ID), e.cl.calls)
		}
		evs := e.rootEvents()
		if len(evs) != 2 || evs[1].Outcome != audit.Denied || evs[1].Reason == "" {
			t.Fatalf("events = %+v", evs)
		}
	})
}

func TestSetManagedRootsRefusesTier0(t *testing.T) {
	refusedRoot(t, rootHead, connection.ErrRootTier0)
}

func TestSetManagedRootsRefusesMissing(t *testing.T) {
	refusedRoot(t, rootGone, connection.ErrRootNotFound)
}

func TestSetManagedRootsRefusesLeaf(t *testing.T) {
	refusedRoot(t, rootLeaf, connection.ErrRootNotContainer)
}

func TestSetManagedRootsFailsClosed(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		probe := &fakeProbe{}
		e := newRootSvc(t, s, probe)
		ctx := context.Background()
		c := e.draft(t)
		many := make([]string, connection.MaxManagedRoots+1)
		for i := range many {
			many[i] = fmt.Sprintf("22222222-aaaa-4bbb-8ccc-%012d", i+1)
		}
		for name, tc := range map[string]struct {
			roots []string
			actor string
			want  error
		}{
			"not a GUID": {[]string{"OU=x,DC=corp"}, "alice", connection.ErrInvalid},
			"zero GUID":  {[]string{"00000000-0000-0000-0000-000000000000"}, "alice", connection.ErrInvalid},
			"over cap":   {many, "alice", connection.ErrTooManyRoots},
		} {
			if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, tc.roots, human(tc.actor)); !errors.Is(err, tc.want) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("")); err == nil {
			t.Error("no actor accepted")
		}
		if len(probe.probed) != 0 {
			t.Errorf("probed %v for refused input", probe.probed)
		}
		probe.err = errors.New("dc unreachable")
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("alice")); !errors.Is(err, probe.err) {
			t.Errorf("probe error: %v", err)
		}
		entra, err := e.reg.Create(ctx, e.a, connection.New{Kind: connection.KindEntraTenant, DisplayName: "cloud", CredentialID: c.CredentialID})
		if err != nil {
			t.Fatal(err)
		}
		probe.err = nil
		if _, err := e.svc.SetManagedRoots(ctx, e.a, entra.ID, []string{rootOU1}, human("alice")); !errors.Is(err, connection.ErrInvalid) {
			t.Errorf("entra: %v", err)
		}
		if _, err := e.reg.Transition(ctx, e.a, c.ID, connection.StateDraft, connection.StateDiscarded); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("alice")); !errors.Is(err, connection.ErrInvalid) {
			t.Errorf("discarded: %v", err)
		}
		if len(e.roots(t, c.ID)) != 0 || len(e.rootEvents()) != 0 || e.cl.calls != 0 {
			t.Errorf("state changed: %v %d %d", e.roots(t, c.ID), len(e.rootEvents()), e.cl.calls)
		}
	})
}

// Without a probe nothing can be checked, so no root is accepted; clearing still works.
func TestSetManagedRootsWithoutProbeRefuses(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s, nil)
		c := e.draft(t)
		ctx := context.Background()
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("alice")); !errors.Is(err, connection.ErrNoRootProbe) {
			t.Fatalf("err = %v", err)
		}
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, nil, human("alice")); err != nil {
			t.Fatalf("clear: %v", err)
		}
	})
}

// The set is committed even if the verification that should follow cannot run: the caller is told.
func TestSetManagedRootsReportsUnstartedVerification(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s, &fakeProbe{})
		c := e.draft(t)
		ctx := context.Background()
		if _, err := e.reg.Transition(ctx, e.a, c.ID, connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}
		got, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("alice"))
		if !errors.Is(err, connection.ErrRootsNotVerified) || !slices.Equal(got.Roots, []string{rootOU1}) || !slices.Equal(e.roots(t, c.ID), got.Roots) {
			t.Fatalf("got %+v err %v", got, err)
		}
	})
}

func TestManagedRootsTenantIsolation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s, &fakeProbe{})
		ctx := context.Background()
		c := e.draft(t)
		if _, err := e.svc.SetManagedRoots(ctx, e.a, c.ID, []string{rootOU1}, human("alice")); err != nil {
			t.Fatal(err)
		}
		n := len(e.rootEvents())
		if _, err := e.svc.SetManagedRoots(ctx, e.b, c.ID, []string{rootOU2}, human("mallory")); !errors.Is(err, connection.ErrNotFound) {
			t.Fatalf("other tenant set: %v", err)
		}
		if _, err := e.reg.ManagedRoots(ctx, e.b, c.ID); !errors.Is(err, connection.ErrNotFound) {
			t.Fatalf("other tenant read: %v", err)
		}
		if len(e.rootEvents()) != n {
			t.Fatal("other tenant wrote an event")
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
	for _, file := range []string{"managedroots.go", "../client/rootprobe.go"} {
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
