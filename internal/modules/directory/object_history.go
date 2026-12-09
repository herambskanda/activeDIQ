package directory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"encoding/json/jsontext"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The history read's request errors (M2a-F4 S3). None carries the offending text.
var (
	// ErrHistoryKindInvalid: a changeKind that is not an ObjectChangeKind.
	ErrHistoryKindInvalid = errors.New("directory: history change kind invalid")
	// ErrHistoryTextInvalid: a filter text that cannot be matched (a NUL byte or invalid UTF-8).
	ErrHistoryTextInvalid = errors.New("directory: history filter text invalid")
)

// Page sizes of the history (contract: 50 when absent, at most 100).
const defaultHistoryLimit = 50

// HistoryReads answers the object page's History tab. *HistoryService implements it.
type HistoryReads interface {
	History(ctx context.Context, c HistoryCall) (HistoryView, error)
}

// HistoryCall names one history page: the URL kind, the GUID and the optional connection, still text, for the
// caller identified by Tenant and Chain.
type HistoryCall struct {
	Tenant                   tenant.ID
	Chain                    authority.Chain
	Kind, Object, Connection string
	ChangeKinds              []string
	Text, Cursor             string
	Limit                    int
}

// HistoryView is one page and the cursor of the next, empty on the last page.
type HistoryView struct {
	Changes    inventory.ObjectChanges
	NextCursor string
	// Since is when the first sync of the object's domain completed; zero when not known.
	Since time.Time
}

// HistoryReader is inventory.ObjectHistoryReader.
type HistoryReader interface {
	ListObjectChanges(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, req inventory.ObjectChangesRequest) (inventory.ObjectChanges, error)
}

// CursorKeyer gives the key one tenant's cursors are signed with (the search cursor key; the history purpose
// label keeps the two apart).
type CursorKeyer interface {
	CursorKey(ctx context.Context, tid tenant.ID) ([]byte, error)
}

// HistoryService reads one object's history trimmed to the caller's scope by the report compiler's fourth
// statement family, and signs and verifies the page cursor.
type HistoryService struct {
	DB      TenantRunner
	Scopes  ReadScopes
	Reader  HistoryReader
	Cursors CursorKeyer
}

var _ HistoryReads = HistoryService{}

// History implements HistoryReads. Everything decided by the request text alone is decided before the scope
// producer or the store is reached; the cursor is verified before anything is read. A request the scope does
// not reach is inventory.ErrObjectNotFound, the same answer as a missing object.
func (s HistoryService) History(ctx context.Context, c HistoryCall) (HistoryView, error) {
	oid, err := authz.ParseObjectID(c.Object)
	if err != nil {
		return HistoryView{}, inventory.ErrObjectNotFound
	}
	req := inventory.ObjectChangesRequest{Kind: c.Kind, Object: oid, ChangeKinds: slices.Clone(c.ChangeKinds), Limit: c.Limit}
	if c.Connection != "" {
		cid, err := authz.ParseObjectID(c.Connection)
		if err != nil {
			return HistoryView{}, inventory.ErrObjectNotFound
		}
		req.Connection = &cid
	}
	for _, k := range c.ChangeKinds {
		if !reportsql.ValidObjectChangeKind(k) {
			return HistoryView{}, ErrHistoryKindInvalid
		}
	}
	if c.Text != "" {
		p, err := store.LikePattern{}.Contains(c.Text)
		if err != nil {
			return HistoryView{}, ErrHistoryTextInvalid
		}
		req.Text = &p
	}
	scope, err := s.Scopes.ReadScope(ctx, c.Tenant, c.Chain, ReadPermission)
	if err != nil {
		return HistoryView{}, fmt.Errorf("directory: history read scope: %w", err)
	}
	bind := HistoryBinding{Tenant: c.Tenant.String(), Kind: c.Kind, Object: c.Object, Connection: c.Connection, ChangeKinds: c.ChangeKinds, Text: c.Text, Scope: scope.Fingerprint()}
	// The cursor key is read at most once, and only when a cursor is verified or minted.
	var cur *HistoryCursors
	cursors := func() (HistoryCursors, error) {
		if cur != nil {
			return *cur, nil
		}
		if s.Cursors == nil {
			return HistoryCursors{}, errors.New("directory: history cursor key not configured")
		}
		k, err := s.Cursors.CursorKey(ctx, c.Tenant)
		if err != nil {
			return HistoryCursors{}, fmt.Errorf("directory: history cursor key: %w", err)
		}
		hc, err := NewHistoryCursors(k)
		if err != nil {
			return HistoryCursors{}, err
		}
		cur = &hc
		return hc, nil
	}
	if c.Cursor != "" {
		hc, err := cursors()
		if err != nil {
			return HistoryView{}, err
		}
		after, err := hc.Verify(c.Cursor, bind)
		if err != nil {
			return HistoryView{}, err
		}
		req.After = &after
	}
	var res inventory.ObjectChanges
	err = s.DB.WithTenant(ctx, c.Tenant, func(ctx context.Context, tx store.Tx) (err error) {
		res, err = s.Reader.ListObjectChanges(ctx, tx, c.Tenant, scope, req)
		return err
	})
	if err != nil {
		return HistoryView{}, err
	}
	v := HistoryView{Changes: res}
	if res.More && res.Resume != nil {
		hc, err := cursors()
		if err != nil {
			return HistoryView{}, err
		}
		if v.NextCursor, err = hc.Sign(*res.Resume, bind); err != nil {
			return HistoryView{}, fmt.Errorf("directory: history cursor: %w", err)
		}
	}
	return v, nil
}

// ListDirectoryObjectHistory implements api.Handlers: GET /directory/objects/{kind}/{objectGuid}/history. The
// permission was checked by the host; the tenant and the human come from the session and a token is refused as
// search and the object read do. Every miss is the one 404 of getDirectoryObject (D2). Reads are not audited and
// nothing about the object or the filter is logged.
func (h Handlers) ListDirectoryObjectHistory(ctx context.Context, in api.ListDirectoryObjectHistoryInput) (api.ListDirectoryObjectHistoryOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" {
		return nil, apitypes.Unauthenticated("")
	}
	tid, err := tenantref.TenantFromText(p.Tenant)
	if err != nil || h.History == nil || p.Kind != apihost.KindSession {
		return nil, apitypes.Forbidden("")
	}
	call := HistoryCall{Tenant: tid, Kind: string(in.Kind), Object: in.ObjectGUID.String(), ChangeKinds: in.ChangeKind, Limit: defaultHistoryLimit,
		Chain: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}}
	if in.Connection != nil {
		call.Connection = in.Connection.String()
	}
	if in.Cursor != nil {
		call.Cursor = *in.Cursor
	}
	if in.Limit != nil {
		call.Limit = int(*in.Limit)
	}
	if in.Q != nil {
		call.Text = *in.Q
	}
	v, err := h.History.History(ctx, call)
	switch {
	case errors.Is(err, inventory.ErrObjectNotFound):
		return nil, apitypes.NotFound("")
	case errors.Is(err, ErrHistoryCursorInvalid):
		return nil, historyProblem("/cursor", "cursor_invalid", "The page cursor is not valid for this history. Reload the history.")
	case errors.Is(err, ErrHistoryKindInvalid):
		return nil, historyProblem("/changeKind", "kind_invalid", "One of the change kinds is not known.")
	case errors.Is(err, ErrHistoryTextInvalid):
		return nil, historyProblem("/q", "q_invalid", "The filter text cannot be used.")
	case err != nil:
		h.log().Error("directory object history read failed", "error_class", "read")
		return nil, apitypes.ExplorerUnavailable("")
	}
	body, err := historyBody(v)
	if err != nil {
		h.log().Error("directory object history: unparseable guid", "error_class", "protocol")
		return nil, apitypes.Internal("")
	}
	return api.ListDirectoryObjectHistory200{Body: body}, nil
}

// historyProblem is a 400 of the contract: a code and a fixed sentence, never the request text.
func historyProblem(field, code, detail string) error {
	var e apitypes.Errors
	e.Add(apitypes.InQuery, jsontext.Pointer(field), code, detail)
	return apitypes.Validation("").WithErrors(&e)
}

func historyBody(v HistoryView) (api.ObjectHistory, error) {
	ch := v.Changes
	out := api.ObjectHistory{Items: make([]api.ObjectChange, 0, len(ch.Items)),
		Object:    api.ObjectHistoryHeader{DN: ch.Header.DN, Kind: api.DirectoryObjectKind(ch.Header.Kind), Name: ch.Header.Name, State: api.DirectoryObjectState(ch.Header.State)},
		Retention: api.ObjectHistoryRetention{Policy: api.ObjectHistoryRetentionPolicySinceFirstSync}}
	if ch.Ambiguous {
		t := true
		out.Ambiguous = &t
	}
	if v.NextCursor != "" {
		c := v.NextCursor
		out.NextCursor = &c
	}
	if !v.Since.IsZero() {
		ts := apitypes.NewTimestamp(v.Since)
		out.Retention.Since = &ts
	}
	for _, it := range ch.Items {
		id, err := apitypes.ParseUUID(it.Change)
		if err != nil {
			return api.ObjectHistory{}, err
		}
		oc := api.ObjectChange{ChangeID: id, Source: api.ObjectChangeSourceChange, ChangeKind: api.ObjectChangeKind(it.Kind),
			AttributesChanged: it.Attributes, ObservedAt: apitypes.NewTimestamp(it.ObservedAt),
			Actor:        api.ObjectChangeActor{Kind: api.ObjectChangeActorKindNotRecorded},
			MembersAdded: it.MembersAdded, MembersRemoved: it.MembersRemoved,
			MembersAddedOutOfScope: it.AddedOutOfScope, MembersRemovedOutOfScope: it.RemovedOutOfScope}
		if oc.AttributesChanged == nil {
			oc.AttributesChanged = []string{}
		}
		if it.Principal != "" {
			pr := it.Principal
			oc.Actor = api.ObjectChangeActor{Kind: api.ObjectChangeActorKindActivediq, Principal: &pr}
		}
		if it.DN != "" {
			dn := it.DN
			oc.DN = &dn
		}
		out.Items = append(out.Items, oc)
	}
	return out, nil
}
