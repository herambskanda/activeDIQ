package directory

import (
	"context"
	"errors"
	"fmt"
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

// ObjectReads answers the object page's read (M2a-F4 S2). *ObjectService implements it.
type ObjectReads interface {
	Object(ctx context.Context, c ObjectCall) (ObjectView, error)
}

// ObjectCall names one object: the URL kind, the GUID and the optional connection, both still text, for the
// caller identified by Tenant and Chain.
type ObjectCall struct {
	Tenant     tenant.ID
	Chain      authority.Chain
	Kind       string
	Object     string
	Connection string
}

// ObjectView is the object with the freshness of its own connection (C1).
type ObjectView struct {
	Object         inventory.Object
	ConnectionName string
	// AsOf is the last sync pass of the object's connection; zero when it has never synced.
	AsOf time.Time
	// Stale names the object's connection when it could not be reached; empty when it is current.
	Stale []string
}

// ObjectReader is inventory.ObjectReader.
type ObjectReader interface {
	ReadObject(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, now time.Time, req inventory.ObjectRequest) (inventory.Object, error)
}

// ObjectFreshness is inventory.Reader's freshness read.
type ObjectFreshness interface {
	Freshness(ctx context.Context, tid tenant.ID, q inventory.FreshnessQuery) (inventory.FreshnessResult, error)
}

// TenantRunner is store.DB's tenant transaction.
type TenantRunner interface {
	WithTenant(ctx context.Context, tid tenant.ID, fn func(context.Context, store.Tx) error) error
}

// ObjectService reads one object trimmed to the caller's scope, then the freshness of that object's own
// connection and no other, so a banner never names a connection the object is not in.
type ObjectService struct {
	DB     TenantRunner
	Scopes ReadScopes
	Reader ObjectReader
	// History answers for a deleted object, which Reader does not hold.
	History HistoryReader
	// MemberReader reads a group's members (Members).
	MemberReader GroupMemberReader
	Fresh        ObjectFreshness
	Now          func() time.Time
}

var _ ObjectReads = ObjectService{}

// Object implements ObjectReads. A request the scope does not reach is inventory.ErrObjectNotFound, the same
// answer as a missing object; a failing scope producer is an error and never a not-found.
func (s ObjectService) Object(ctx context.Context, c ObjectCall) (ObjectView, error) {
	oid, err := authz.ParseObjectID(c.Object)
	if err != nil {
		return ObjectView{}, inventory.ErrObjectNotFound
	}
	req := inventory.ObjectRequest{Kind: c.Kind, Object: oid}
	if c.Connection != "" {
		cid, err := authz.ParseObjectID(c.Connection)
		if err != nil {
			return ObjectView{}, inventory.ErrObjectNotFound
		}
		req.Connection = &cid
	}
	scope, err := s.Scopes.ReadScope(ctx, c.Tenant, c.Chain, ReadPermission)
	if err != nil {
		return ObjectView{}, fmt.Errorf("directory: object read scope: %w", err)
	}
	now := s.Now()
	var obj inventory.Object
	err = s.DB.WithTenant(ctx, c.Tenant, func(ctx context.Context, tx store.Tx) (err error) {
		obj, err = s.Reader.ReadObject(ctx, tx, c.Tenant, scope, now, req)
		if errors.Is(err, inventory.ErrObjectNotFound) {
			obj, err = s.deleted(ctx, tx, c.Tenant, scope, req)
		}
		return err
	})
	if err != nil {
		return ObjectView{}, err
	}
	res, err := s.Fresh.Freshness(ctx, c.Tenant, inventory.FreshnessQuery{Connections: []inventory.ConnectionID{inventory.ConnectionID(obj.Connection)}, Now: now})
	if err != nil {
		return ObjectView{}, fmt.Errorf("directory: object freshness: %w", err)
	}
	v := ObjectView{Object: obj, ConnectionName: res.Names[inventory.ConnectionID(obj.Connection)], AsOf: res.Label.AsOf}
	seen := map[string]bool{}
	for _, sn := range res.Label.Stale {
		name := res.Names[inventory.ConnectionID(report.GUIDString(sn.Connection))]
		if name != "" && !seen[name] {
			seen[name] = true
			v.Stale = append(v.Stale, name)
		}
	}
	return v, nil
}

// deleted reads a deleted object from its history header, through the same scope predicate as the history, so
// a caller who cannot see it gets ErrObjectNotFound like any other miss.
func (s ObjectService) deleted(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, req inventory.ObjectRequest) (inventory.Object, error) {
	h, err := s.History.ListObjectChanges(ctx, tx, tid, scope, inventory.ObjectChangesRequest{Kind: req.Kind, Object: req.Object, Connection: req.Connection, Limit: 1})
	if err != nil {
		return inventory.Object{}, err
	}
	o, ok := inventory.DeletedObject(h, req.Kind)
	if !ok {
		return inventory.Object{}, inventory.ErrObjectNotFound
	}
	return o, nil
}

// GetDirectoryObject implements api.Handlers: GET /directory/objects/{kind}/{objectGuid}. The permission was
// checked by the host; the tenant and the human come from the session and a token is refused as search does.
// Every miss (missing, out of scope, another tenant, another kind, a connection that does not hold it) is one
// 404 and never a 403 (D2). Reads are not audited and nothing about the object is logged.
func (h Handlers) GetDirectoryObject(ctx context.Context, in api.GetDirectoryObjectInput) (api.GetDirectoryObjectOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" {
		return nil, apitypes.Unauthenticated("")
	}
	tid, err := tenantref.TenantFromText(p.Tenant)
	if err != nil || h.Objects == nil || p.Kind != apihost.KindSession {
		return nil, apitypes.Forbidden("")
	}
	call := ObjectCall{Tenant: tid, Kind: string(in.Kind), Object: in.ObjectGUID.String(),
		Chain: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}}
	if in.Connection != nil {
		call.Connection = in.Connection.String()
	}
	v, err := h.Objects.Object(ctx, call)
	switch {
	case errors.Is(err, inventory.ErrObjectNotFound):
		return nil, apitypes.NotFound("")
	case err != nil:
		h.log().Error("directory object read failed", "error_class", "read")
		return nil, apitypes.ExplorerUnavailable("")
	}
	body, err := objectBody(v)
	if err != nil {
		h.log().Error("directory object read: unparseable guid", "error_class", "protocol")
		return nil, apitypes.Internal("")
	}
	return api.GetDirectoryObject200{Body: body}, nil
}

// ListDirectoryGroupMembers implements api.Handlers: GET /directory/objects/groups/{objectGuid}/members. Who
// is refused and what a miss answers are those of getDirectoryObject. Reads are not audited.
func (h Handlers) ListDirectoryGroupMembers(ctx context.Context, in api.ListDirectoryGroupMembersInput) (api.ListDirectoryGroupMembersOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" {
		return nil, apitypes.Unauthenticated("")
	}
	tid, err := tenantref.TenantFromText(p.Tenant)
	if err != nil || h.Members == nil || p.Kind != apihost.KindSession {
		return nil, apitypes.Forbidden("")
	}
	call := MembersCall{Tenant: tid, Object: in.ObjectGUID.String(), Effective: in.View != nil && *in.View == api.GroupMembersViewEffective,
		Chain: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}}
	if in.Connection != nil {
		call.Connection = in.Connection.String()
	}
	v, err := h.Members.Members(ctx, call)
	switch {
	case errors.Is(err, inventory.ErrObjectNotFound):
		return nil, apitypes.NotFound("")
	case err != nil:
		h.log().Error("directory group members read failed", "error_class", "read")
		return nil, apitypes.ExplorerUnavailable("")
	}
	body, err := membersBody(v)
	if err != nil {
		h.log().Error("directory group members: unparseable guid", "error_class", "protocol")
		return nil, apitypes.Internal("")
	}
	return api.ListDirectoryGroupMembers200{Body: body}, nil
}

func objectBody(v ObjectView) (api.DirectoryObject, error) {
	o := v.Object
	oid, err := apitypes.ParseUUID(o.Object)
	if err != nil {
		return api.DirectoryObject{}, err
	}
	cid, err := apitypes.ParseUUID(o.Connection)
	if err != nil {
		return api.DirectoryObject{}, err
	}
	out := api.DirectoryObject{ObjectGUID: oid, Kind: api.DirectoryObjectKind(o.Kind), State: api.DirectoryObjectState(o.State),
		Connection: api.DirectoryObjectConnection{ID: cid, Name: v.ConnectionName}, DisplayName: o.DisplayName, Name: o.Name, DN: o.DN,
		Enabled: o.Enabled, Locked: o.Locked}
	if !v.AsOf.IsZero() {
		ts := apitypes.NewTimestamp(v.AsOf)
		out.AsOf = &ts
	}
	if !o.ObservedAt.IsZero() {
		ts := apitypes.NewTimestamp(o.ObservedAt)
		out.LastSyncedAt = &ts
	}
	if !o.PasswordExpiresAt.IsZero() {
		ts := apitypes.NewTimestamp(o.PasswordExpiresAt)
		out.PasswordExpiresAt = &ts
	}
	if !o.AccountExpiresAt.IsZero() {
		ts := apitypes.NewTimestamp(o.AccountExpiresAt)
		out.AccountExpiresAt = &ts
	}
	for _, f := range []struct {
		dst **string
		v   string
	}{{&out.SamAccountName, o.SAMAccountName}, {&out.SID, o.SID}, {&out.UPN, o.UPN}, {&out.Mail, o.Mail}, {&out.Title, o.Title}, {&out.Department, o.Department},
		{&out.Company, o.Company}, {&out.Manager, o.Manager}, {&out.ParentName, o.ParentName}, {&out.GroupScope, o.GroupScope},
		{&out.GroupType, o.GroupType}, {&out.OperatingSystem, o.OperatingSystem}} {
		if f.v != "" {
			s := f.v
			*f.dst = &s
		}
	}
	if o.Ambiguous {
		t := true
		out.Ambiguous = &t
	}
	if len(v.Stale) > 0 {
		out.Stale = &api.DirectoryObjectStale{Connections: v.Stale}
	}
	return out, nil
}
