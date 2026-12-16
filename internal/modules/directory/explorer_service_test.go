package directory_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ExplorerService's own rules over a recording port: what it asks the inventory, in which order. The same
// service over the real reader is explorer_service_pg_test.go.

type portCalls struct {
	calls    []string
	node     error
	sortName error
	next     *inventory.ExplorerPosition
	after    *inventory.ExplorerPosition
	reached  []inventory.ConnectionID
}

func (p *portCalls) Roots(context.Context, store.Tx, tenant.ID, authz.ReadScope, string) (inventory.ExplorerRootList, error) {
	p.calls = append(p.calls, "roots")
	return inventory.ExplorerRootList{Connections: p.reached}, nil
}

func (p *portCalls) Node(context.Context, store.Tx, tenant.ID, authz.ReadScope, string, string) (inventory.ExplorerNodeView, error) {
	p.calls = append(p.calls, "node")
	return inventory.ExplorerNodeView{Node: inventory.ExplorerEntry{Connection: objConn, Object: objGUID}}, p.node
}

func (p *portCalls) Children(_ context.Context, _ store.Tx, _ tenant.ID, _ authz.ReadScope, req inventory.ExplorerPageRequest) (inventory.ExplorerPage, error) {
	p.calls = append(p.calls, "children")
	p.after = req.After
	return inventory.ExplorerPage{More: p.next != nil, Next: p.next}, nil
}

func (p *portCalls) SortName(context.Context, store.Tx, tenant.ID, string, string) (string, error) {
	p.calls = append(p.calls, "sortName")
	return "read from the row", p.sortName
}

type noTx struct{}

func (noTx) WithTenant(ctx context.Context, _ tenant.ID, fn func(context.Context, store.Tx) error) error {
	return fn(ctx, nil)
}

type heldScope struct{ scope *authz.ReadScope }

func (f heldScope) ReadScope(context.Context, tenant.ID, authority.Chain, authz.Permission) (authz.ReadScope, error) {
	return *f.scope, nil
}

type explorerKey struct{}

func (explorerKey) CursorKey(context.Context, tenant.ID) ([]byte, error) {
	return []byte("0123456789abcdef0123456789abcdef"), nil
}

func subtree(t *testing.T, conn, root string) authz.ReadScope {
	t.Helper()
	return authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{
		{Kind: authz.TermSubtree, Connection: mustGUID(t, conn), Root: mustGUID(t, root)}}})
}

func explorerCallBy(tid tenant.ID, principal, object string) directory.ExplorerCall {
	return directory.ExplorerCall{Tenant: tid, Object: object, Limit: 1,
		Chain: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(principal), Kind: authority.Human}}}
}

type serviceRig struct {
	s     directory.ExplorerService
	port  *portCalls
	fresh *fakeFresh
	scope *authz.ReadScope
}

func newServiceRig(t *testing.T) serviceRig {
	scope := subtree(t, objConn, objGUID)
	r := serviceRig{port: &portCalls{}, fresh: &fakeFresh{}, scope: &scope}
	r.s = directory.ExplorerService{DB: noTx{}, Scopes: heldScope{r.scope}, Reader: r.port, Fresh: r.fresh, Cursors: explorerKey{}, Now: time.Now}
	return r
}

// mint returns a cursor the service sealed for the call, and forgets the calls it took.
func (r serviceRig) mint(t *testing.T, c directory.ExplorerCall, sortName string) string {
	t.Helper()
	r.port.next = &inventory.ExplorerPosition{SortName: sortName, Object: objGUID}
	v, err := r.s.Children(context.Background(), c)
	if err != nil || v.NextCursor == "" {
		t.Fatalf("%+v %v", v, err)
	}
	r.port.next, r.port.calls = nil, nil
	return v.NextCursor
}

func TestExplorerServiceAsksNodeBeforeChildren(t *testing.T) {
	r := newServiceRig(t)
	r.port.node = inventory.ErrExplorerNotFound
	_, err := r.s.Children(context.Background(), explorerCallBy(tenant.New(), "p", objGUID))
	if !errors.Is(err, inventory.ErrExplorerNotFound) || !slices.Equal(r.port.calls, []string{"node"}) || r.fresh.asked != nil {
		t.Fatalf("%v %v %v", err, r.port.calls, r.fresh.asked)
	}
}

func TestExplorerServiceRefusesACursorBeforeAnyInventoryRead(t *testing.T) {
	r := newServiceRig(t)
	tid := tenant.New()
	call := explorerCallBy(tid, "p", objGUID)
	cursor := r.mint(t, call, "ou=a")
	before := *r.scope
	for name, c := range map[string]struct {
		call  directory.ExplorerCall
		scope authz.ReadScope
		text  string
	}{
		"garbage":           {call, before, "x"},
		"another tenant":    {explorerCallBy(tenant.New(), "p", objGUID), before, cursor},
		"another principal": {explorerCallBy(tid, "q", objGUID), before, cursor},
		"another node":      {explorerCallBy(tid, "p", objConn), before, cursor},
		"changed scope":     {call, subtree(t, objConn, objConn), cursor},
	} {
		*r.scope, r.port.calls = c.scope, nil
		c.call.Cursor = c.text
		if _, err := r.s.Children(context.Background(), c.call); !errors.Is(err, directory.ErrExplorerCursorInvalid) || len(r.port.calls) != 0 {
			t.Errorf("%s: %v %v", name, err, r.port.calls)
		}
	}
	*r.scope = before
	call.Cursor = cursor
	if _, err := r.s.Children(context.Background(), call); err != nil || r.port.after == nil || r.port.after.SortName != "ou=a" {
		t.Fatalf("%+v %v", r.port.after, err)
	}
}

func TestExplorerServiceReadsALongSortNameFromItsRow(t *testing.T) {
	r := newServiceRig(t)
	call := explorerCallBy(tenant.New(), "p", objGUID)
	call.Cursor = r.mint(t, call, strings.Repeat("n", 301))
	if _, err := r.s.Children(context.Background(), call); err != nil || !slices.Equal(r.port.calls, []string{"node", "sortName", "children"}) ||
		r.port.after.SortName != "read from the row" {
		t.Fatalf("%v %v %+v", err, r.port.calls, r.port.after)
	}
	r.port.sortName, r.port.calls = inventory.ErrExplorerNotFound, nil
	if _, err := r.s.Children(context.Background(), call); !errors.Is(err, directory.ErrExplorerCursorInvalid) || slices.Contains(r.port.calls, "children") {
		t.Fatalf("a vanished resume row: %v %v", err, r.port.calls)
	}
}

func TestExplorerServiceRootsFreshnessIsOfTheReachedConnectionsOnly(t *testing.T) {
	r := newServiceRig(t)
	call := explorerCallBy(tenant.New(), "p", "")
	v, err := r.s.Roots(context.Background(), call)
	if err != nil || r.fresh.asked != nil || !v.AsOf.IsZero() {
		t.Fatalf("nothing reached: %v %v %v", r.fresh.asked, v.AsOf, err)
	}
	r.port.reached = []inventory.ConnectionID{objConn}
	if _, err := r.s.Roots(context.Background(), call); err != nil || !slices.Equal(r.fresh.asked, r.port.reached) {
		t.Fatalf("%v %v", r.fresh.asked, err)
	}
}
