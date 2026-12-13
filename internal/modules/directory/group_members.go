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
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// GroupMemberReads answers the group page's Members tab (M2a-F4 S5). ObjectService implements it.
type GroupMemberReads interface {
	Members(ctx context.Context, c MembersCall) (MembersView, error)
}

// MembersCall names one group, the optional connection (still text) and the view, for the caller.
type MembersCall struct {
	Tenant             tenant.ID
	Chain              authority.Chain
	Object, Connection string
	Effective          bool
}

// MembersView is the members with the last sync of the group's own connection; zero when it never synced.
type MembersView struct {
	Members inventory.GroupMembers
	AsOf    time.Time
}

// GroupMemberReader is inventory.ObjectReader's member read.
type GroupMemberReader interface {
	ReadGroupMembers(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, req inventory.GroupMembersRequest) (inventory.GroupMembers, error)
}

var _ GroupMemberReads = ObjectService{}

// Members implements GroupMemberReads with the same misses and freshness rules as Object.
func (s ObjectService) Members(ctx context.Context, c MembersCall) (MembersView, error) {
	oid, err := authz.ParseObjectID(c.Object)
	if err != nil {
		return MembersView{}, inventory.ErrObjectNotFound
	}
	req := inventory.GroupMembersRequest{Object: oid, Effective: c.Effective}
	if c.Connection != "" {
		cid, err := authz.ParseObjectID(c.Connection)
		if err != nil {
			return MembersView{}, inventory.ErrObjectNotFound
		}
		req.Connection = &cid
	}
	if s.MemberReader == nil {
		return MembersView{}, errors.New("directory: group member reader not configured")
	}
	scope, err := s.Scopes.ReadScope(ctx, c.Tenant, c.Chain, ReadPermission)
	if err != nil {
		return MembersView{}, fmt.Errorf("directory: group members read scope: %w", err)
	}
	var m inventory.GroupMembers
	err = s.DB.WithTenant(ctx, c.Tenant, func(ctx context.Context, tx store.Tx) (err error) {
		m, err = s.MemberReader.ReadGroupMembers(ctx, tx, c.Tenant, scope, req)
		return err
	})
	if err != nil {
		return MembersView{}, err
	}
	res, err := s.Fresh.Freshness(ctx, c.Tenant, inventory.FreshnessQuery{Connections: []inventory.ConnectionID{inventory.ConnectionID(m.Connection)}, Now: s.Now()})
	if err != nil {
		return MembersView{}, fmt.Errorf("directory: group members freshness: %w", err)
	}
	return MembersView{Members: m, AsOf: res.Label.AsOf}, nil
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

func membersBody(v MembersView) (api.GroupMembers, error) {
	m := v.Members
	out := api.GroupMembers{Items: make([]api.GroupMember, 0, len(m.Items)), More: m.More}
	if m.Listed {
		direct, effective := int64(m.DirectCount), int64(m.EffectiveCount)
		out.DirectCount, out.EffectiveCount = &direct, &effective
	}
	if m.Ambiguous {
		t := true
		out.Ambiguous = &t
	}
	if !v.AsOf.IsZero() {
		ts := apitypes.NewTimestamp(v.AsOf)
		out.AsOf = &ts
	}
	for _, it := range m.Items {
		id, err := apitypes.ParseUUID(it.Object)
		if err != nil {
			return api.GroupMembers{}, err
		}
		gm := api.GroupMember{ObjectGUID: id, Kind: api.ExplorerKind(it.Kind), Name: it.Name, Enabled: it.Enabled, ViaPath: it.ViaPath}
		if gm.ViaPath == nil {
			gm.ViaPath = []string{}
		}
		out.Items = append(out.Items, gm)
	}
	return out, nil
}
