package directory

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The AD Explorer operations (ADM-004, spec ad-explorer-read-api.md section 3).

const (
	defaultExplorerLimit = 100
	// explorerTimeout bounds one request; past it the answer is a generic 503 (spec section 4).
	explorerTimeout = 2 * time.Second
)

// ExplorerReads answers the three Explorer reads. *ExplorerService implements it.
type ExplorerReads interface {
	Roots(ctx context.Context, c ExplorerCall) (ExplorerRootsView, error)
	Node(ctx context.Context, c ExplorerCall) (ExplorerNodeAnswer, error)
	Children(ctx context.Context, c ExplorerCall) (ExplorerChildrenView, error)
}

// ExplorerCall is one request of the caller identified by Tenant and Chain. Object and Connection are
// canonical GUID text or empty.
type ExplorerCall struct {
	Tenant             tenant.ID
	Chain              authority.Chain
	Object, Connection string
	ContainersOnly     bool
	Limit              int
	Cursor             string
}

// ExplorerRootsView is the roots with the oldest last sync of the connections they come from.
type ExplorerRootsView struct {
	List inventory.ExplorerRootList
	AsOf time.Time
}

// ExplorerNodeAnswer is one node with its connection's last sync.
type ExplorerNodeAnswer struct {
	View inventory.ExplorerNodeView
	AsOf time.Time
}

// ExplorerChildrenView is one page with its connection's last sync.
type ExplorerChildrenView struct {
	Page       inventory.ExplorerPage
	NextCursor string
	AsOf       time.Time
}

// ExplorerService reads the tree trimmed to the caller's scope and seals the page cursor.
type ExplorerService struct {
	DB      TenantRunner
	Scopes  ReadScopes
	Reader  inventory.Explorer
	Fresh   ObjectFreshness
	Cursors CursorKeyer
	Now     func() time.Time
}

var _ ExplorerReads = ExplorerService{}

func (s ExplorerService) scope(ctx context.Context, c ExplorerCall) (authz.ReadScope, error) {
	scope, err := s.Scopes.ReadScope(ctx, c.Tenant, c.Chain, ReadPermission)
	if err != nil {
		return authz.ReadScope{}, fmt.Errorf("directory: explorer read scope: %w", err)
	}
	return scope, nil
}

// asOf is the oldest last sync of the connections; zero when there are none or none has synced.
func (s ExplorerService) asOf(ctx context.Context, tid tenant.ID, cs []inventory.ConnectionID) (time.Time, error) {
	if len(cs) == 0 {
		return time.Time{}, nil
	}
	res, err := s.Fresh.Freshness(ctx, tid, inventory.FreshnessQuery{Connections: cs, Now: s.Now()})
	if err != nil {
		return time.Time{}, fmt.Errorf("directory: explorer freshness: %w", err)
	}
	return res.Label.AsOf, nil
}

// Roots implements ExplorerReads. The freshness covers only connections the scope reaches.
func (s ExplorerService) Roots(ctx context.Context, c ExplorerCall) (ExplorerRootsView, error) {
	var out ExplorerRootsView
	ctx, cancel := context.WithTimeout(ctx, explorerTimeout)
	defer cancel()
	scope, err := s.scope(ctx, c)
	if err != nil {
		return out, err
	}
	err = s.DB.WithTenant(ctx, c.Tenant, func(ctx context.Context, tx store.Tx) (err error) {
		out.List, err = s.Reader.Roots(ctx, tx, c.Tenant, scope, c.Connection)
		return err
	})
	if err != nil {
		return ExplorerRootsView{}, err
	}
	var cs []inventory.ConnectionID
	for _, id := range scope.Connections() {
		cid := inventory.ConnectionID(report.GUIDString(id))
		if c.Connection == "" || string(cid) == c.Connection {
			cs = append(cs, cid)
		}
	}
	slices.Sort(cs)
	if out.AsOf, err = s.asOf(ctx, c.Tenant, cs); err != nil {
		return ExplorerRootsView{}, err
	}
	return out, nil
}

// Node implements ExplorerReads.
func (s ExplorerService) Node(ctx context.Context, c ExplorerCall) (ExplorerNodeAnswer, error) {
	var out ExplorerNodeAnswer
	ctx, cancel := context.WithTimeout(ctx, explorerTimeout)
	defer cancel()
	scope, err := s.scope(ctx, c)
	if err != nil {
		return out, err
	}
	err = s.DB.WithTenant(ctx, c.Tenant, func(ctx context.Context, tx store.Tx) (err error) {
		out.View, err = s.Reader.Node(ctx, tx, c.Tenant, scope, c.Connection, c.Object)
		return err
	})
	if err != nil {
		return ExplorerNodeAnswer{}, err
	}
	if out.AsOf, err = s.asOf(ctx, c.Tenant, []inventory.ConnectionID{inventory.ConnectionID(out.View.Node.Connection)}); err != nil {
		return ExplorerNodeAnswer{}, err
	}
	return out, nil
}

// Children implements ExplorerReads. The cursor is authenticated before anything of the inventory is read,
// and a node the scope does not reach is inventory.ErrExplorerNotFound, the same answer as a missing one.
func (s ExplorerService) Children(ctx context.Context, c ExplorerCall) (ExplorerChildrenView, error) {
	var out ExplorerChildrenView
	ctx, cancel := context.WithTimeout(ctx, explorerTimeout)
	defer cancel()
	scope, err := s.scope(ctx, c)
	if err != nil {
		return out, err
	}
	bind := ExplorerBinding{Tenant: c.Tenant.String(), Object: c.Object, Connection: c.Connection, ContainersOnly: c.ContainersOnly, Scope: scope.Fingerprint()}
	// The cursor key is read at most once, and only when a cursor is opened or minted.
	var cur *ExplorerCursors
	cursors := func() (ExplorerCursors, error) {
		if cur != nil {
			return *cur, nil
		}
		k, err := s.Cursors.CursorKey(ctx, c.Tenant)
		if err != nil {
			return ExplorerCursors{}, fmt.Errorf("directory: explorer cursor key: %w", err)
		}
		ec, err := NewExplorerCursors(k)
		if err != nil {
			return ExplorerCursors{}, err
		}
		cur = &ec
		return ec, nil
	}
	req := inventory.ExplorerPageRequest{Object: c.Object, ContainersOnly: c.ContainersOnly, Limit: c.Limit}
	var nameLeftOut bool
	if c.Cursor != "" {
		ec, err := cursors()
		if err != nil {
			return out, err
		}
		after, left, err := ec.Open(c.Cursor, bind)
		if err != nil {
			return out, err
		}
		req.After, nameLeftOut = &after, left
	}
	err = s.DB.WithTenant(ctx, c.Tenant, func(ctx context.Context, tx store.Tx) error {
		node, err := s.Reader.Node(ctx, tx, c.Tenant, scope, c.Connection, c.Object)
		if err != nil {
			return err
		}
		req.Connection = node.Node.Connection
		if nameLeftOut {
			req.After.SortName, err = s.Reader.SortName(ctx, tx, c.Tenant, req.Connection, req.After.Object)
			if errors.Is(err, inventory.ErrExplorerNotFound) {
				return ErrExplorerCursorInvalid
			}
			if err != nil {
				return err
			}
		}
		out.Page, err = s.Reader.Children(ctx, tx, c.Tenant, scope, req)
		return err
	})
	if err != nil {
		return ExplorerChildrenView{}, err
	}
	if out.Page.Next != nil {
		ec, err := cursors()
		if err != nil {
			return ExplorerChildrenView{}, err
		}
		if out.NextCursor, err = ec.Seal(*out.Page.Next, bind); err != nil {
			return ExplorerChildrenView{}, fmt.Errorf("directory: explorer cursor: %w", err)
		}
	}
	if out.AsOf, err = s.asOf(ctx, c.Tenant, []inventory.ConnectionID{inventory.ConnectionID(req.Connection)}); err != nil {
		return ExplorerChildrenView{}, err
	}
	return out, nil
}

// explorerCall is the caller half of an Explorer request. The permission was checked by the host; the tenant
// and the human come from the session and a token is refused as search and the object read do.
func (h Handlers) explorerCall(ctx context.Context) (ExplorerCall, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" {
		return ExplorerCall{}, apitypes.Unauthenticated("")
	}
	tid, err := tenantref.TenantFromText(p.Tenant)
	if err != nil || h.Explorer == nil || p.Kind != apihost.KindSession {
		return ExplorerCall{}, apitypes.Forbidden("")
	}
	return ExplorerCall{Tenant: tid,
		Chain: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}}, nil
}

// explorerProblem maps a service error. Every miss is one 404; nothing about the node is logged.
func (h Handlers) explorerProblem(err error) error {
	switch {
	case errors.Is(err, inventory.ErrExplorerNotFound):
		return apitypes.NotFound("")
	case errors.Is(err, ErrExplorerCursorInvalid):
		var e apitypes.Errors
		e.Add(apitypes.InQuery, jsontext.Pointer("/cursor"), "cursor_invalid", "The page cursor is not valid for this list. Reload it.")
		return apitypes.ExplorerQueryInvalid("").WithErrors(&e)
	}
	h.log().Error("directory explorer read failed", "error_class", "read")
	return apitypes.ExplorerUnavailable("")
}

// ListExplorerRoots implements api.Handlers: GET /directory/explorer/roots.
func (h Handlers) ListExplorerRoots(ctx context.Context, in api.ListExplorerRootsInput) (api.ListExplorerRootsOutput, error) {
	call, err := h.explorerCall(ctx)
	if err != nil {
		return nil, err
	}
	if in.ConnectionID != nil {
		call.Connection = in.ConnectionID.String()
	}
	v, err := h.Explorer.Roots(ctx, call)
	if err != nil {
		return nil, h.explorerProblem(err)
	}
	items, err := explorerEntries(v.List.Items)
	if err != nil {
		return nil, h.explorerProtocol()
	}
	return api.ListExplorerRoots200{Body: api.ExplorerRoots{Items: items, More: v.List.More, AsOf: explorerTime(v.AsOf)}}, nil
}

// GetExplorerNode implements api.Handlers: GET /directory/explorer/nodes/{objectGuid}.
func (h Handlers) GetExplorerNode(ctx context.Context, in api.GetExplorerNodeInput) (api.GetExplorerNodeOutput, error) {
	call, err := h.explorerCall(ctx)
	if err != nil {
		return nil, err
	}
	call.Object = in.ObjectGUID.String()
	if in.ConnectionID != nil {
		call.Connection = in.ConnectionID.String()
	}
	v, err := h.Explorer.Node(ctx, call)
	if err != nil {
		return nil, h.explorerProblem(err)
	}
	node, err := explorerEntry(v.View.Node)
	if err != nil {
		return nil, h.explorerProtocol()
	}
	body := api.ExplorerNode{Node: node, Path: make([]api.ExplorerPathItem, 0, len(v.View.Path)), AsOf: explorerTime(v.AsOf)}
	for _, p := range v.View.Path {
		id, err := apitypes.ParseUUID(p.Object)
		if err != nil {
			return nil, h.explorerProtocol()
		}
		body.Path = append(body.Path, api.ExplorerPathItem{ObjectGUID: id, Name: p.Name})
	}
	if v.View.Ambiguous {
		t := true
		body.Ambiguous = &t
	}
	return api.GetExplorerNode200{Body: body}, nil
}

// ListExplorerChildren implements api.Handlers: GET /directory/explorer/nodes/{objectGuid}/children.
func (h Handlers) ListExplorerChildren(ctx context.Context, in api.ListExplorerChildrenInput) (api.ListExplorerChildrenOutput, error) {
	call, err := h.explorerCall(ctx)
	if err != nil {
		return nil, err
	}
	call.Object, call.ContainersOnly, call.Limit = in.ObjectGUID.String(), true, defaultExplorerLimit
	if in.ConnectionID != nil {
		call.Connection = in.ConnectionID.String()
	}
	if in.View != nil {
		call.ContainersOnly = *in.View != api.ExplorerViewAll
	}
	if in.Limit != nil {
		call.Limit = int(*in.Limit)
	}
	if in.Cursor != nil {
		call.Cursor = *in.Cursor
	}
	v, err := h.Explorer.Children(ctx, call)
	if err != nil {
		return nil, h.explorerProblem(err)
	}
	items, err := explorerEntries(v.Page.Items)
	if err != nil {
		return nil, h.explorerProtocol()
	}
	body := api.ExplorerChildren{Items: items, More: v.Page.More, AsOf: explorerTime(v.AsOf)}
	if v.NextCursor != "" {
		body.NextCursor = &v.NextCursor
	}
	return api.ListExplorerChildren200{Body: body}, nil
}

func (h Handlers) explorerProtocol() error {
	h.log().Error("directory explorer read: unparseable guid", "error_class", "protocol")
	return apitypes.Internal("")
}

func explorerTime(t time.Time) *apitypes.Timestamp {
	if t.IsZero() {
		return nil
	}
	ts := apitypes.NewTimestamp(t)
	return &ts
}

func explorerEntries(es []inventory.ExplorerEntry) ([]api.ExplorerEntry, error) {
	out := make([]api.ExplorerEntry, 0, len(es))
	for _, e := range es {
		v, err := explorerEntry(e)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func explorerEntry(e inventory.ExplorerEntry) (api.ExplorerEntry, error) {
	oid, err := apitypes.ParseUUID(e.Object)
	if err != nil {
		return api.ExplorerEntry{}, err
	}
	cid, err := apitypes.ParseUUID(e.Connection)
	if err != nil {
		return api.ExplorerEntry{}, err
	}
	kind := api.ExplorerKind(e.Kind)
	if !kind.Valid() {
		kind = api.ExplorerKindOther
	}
	out := api.ExplorerEntry{ObjectGUID: oid, ConnectionID: cid, Kind: kind, ObjectClass: e.ObjectClass, Name: e.Name,
		IsContainer: e.IsContainer, Tier0: e.Tier0, ReadOnly: e.Tier0, SamAccountName: e.SAMAccountName, UPN: e.UPN,
		Enabled: e.Enabled, WhenChanged: explorerTime(e.WhenChanged)}
	if e.Parent != "" {
		pid, err := apitypes.ParseUUID(e.Parent)
		if err != nil {
			return api.ExplorerEntry{}, err
		}
		out.ParentGUID = &pid
	}
	if e.IsContainer {
		b := e.HasChildren
		out.HasChildren = &b
	}
	return out, nil
}
