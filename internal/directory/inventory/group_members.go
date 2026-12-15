package inventory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// GroupMembersCap is the most members one read returns (M2a-F4 cut 3: no paging past it).
const GroupMembersCap = 100

// GroupMembersRequest names one group, optionally narrowed to a connection, and the view of its members.
type GroupMembersRequest struct {
	Object     authz.ObjectID
	Connection *authz.ObjectID
	// Effective lists nested members too; otherwise only direct and primary-group members.
	Effective bool
}

// GroupMember is one member the caller may see.
type GroupMember struct {
	Object, Kind, Name string
	// Enabled is nil when the kind has no such state or the sync did not read it.
	Enabled *bool
	// ViaPath is the nested groups an effective member comes through, outermost first; empty for a direct one.
	ViaPath []string
}

// GroupMembers is the first members of a group and the counts over the members the caller may see.
type GroupMembers struct {
	Connection string
	// Listed is false when the membership is too large to expand (closure.go): the counts are then unknown,
	// no member is listed and nothing is claimed.
	Listed                      bool
	DirectCount, EffectiveCount int
	// DirectPartial and EffectivePartial: the count is a lower bound, never exact. The group (or, for the
	// effective count, a nested group the caller may see) has members outside the inventory, or its nesting is
	// deeper than 128 levels.
	DirectPartial, EffectivePartial bool
	Items                           []GroupMember
	More                            bool
	Ambiguous                       bool
}

var groupCountCols = []report.ColumnID{"connection_id", "direct_members", "effective_members", "membership_listing", "observed_at",
	"includes_members_outside_inventory", "nesting_cut"}

var groupMemberCols = []report.ColumnID{"member_guid", "member_name", "member_kind", "member_enabled", "via_path"}

// ReadGroupMembers answers the members of one group, trimmed to scope by the report compiler over the groups
// and group_members datasets (no scope SQL here). The first statement decides admission, so a group that is
// missing, hidden, of another tenant or not a group is ErrObjectNotFound and no member is read. now is the
// instant the derived states are evaluated at.
func (r *ObjectReader) ReadGroupMembers(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, now time.Time, req GroupMembersRequest) (GroupMembers, error) {
	if r == nil {
		return GroupMembers{}, ErrNotConfigured
	}
	if err := checkTenant(ctx, tx, tid); err != nil {
		return GroupMembers{}, err
	}
	terms := []report.Expr{report.Cmp{Column: "object_guid", Op: report.OpEq, Value: report.GUIDV(req.Object)}}
	if req.Connection != nil {
		terms = append(terms, report.Cmp{Column: "connection_id", Op: report.OpEq, Value: report.GUIDV(*req.Connection)})
	}
	groups, err := execDataset(ctx, tx, scope, now, r.byKind[ObjectKindGroups], "group-members-counts", groupCountCols, terms,
		[]report.SortKey{{Column: "observed_at", Dir: report.Desc}}, maxObjectRows)
	if err != nil {
		return GroupMembers{}, err
	}
	if len(groups) == 0 {
		return GroupMembers{}, ErrObjectNotFound
	}
	g := groups[0]
	if g.Cells[0].Kind() != report.CellGUID {
		return GroupMembers{}, fmt.Errorf("inventory: group members: group without a connection")
	}
	cid := g.Cells[0].GUID()
	out := GroupMembers{Connection: report.GUIDString(cid), Ambiguous: len(groups) > 1}
	direct, effective := g.Cells[1], g.Cells[2]
	if direct.Kind() != report.CellInt || effective.Kind() != report.CellInt {
		return out, nil
	}
	out.Listed, out.DirectCount, out.EffectiveCount = true, int(direct.Int()), int(effective.Int())
	out.DirectPartial = isTrue(g.Cells[5])
	out.EffectivePartial = out.DirectPartial || isTrue(g.Cells[6])
	if !out.EffectivePartial {
		if out.EffectivePartial, err = r.nestedOutsideInventory(ctx, tx, scope, now, req.Object, cid); err != nil {
			return GroupMembers{}, err
		}
	}

	edges := []report.Value{report.EnumV("direct"), report.EnumV("primary_group")}
	if req.Effective {
		edges = append(edges, report.EnumV("nested"))
	}
	mterms := []report.Expr{
		report.Cmp{Column: "group_guid", Op: report.OpEq, Value: report.GUIDV(req.Object)},
		report.Cmp{Column: "connection_id", Op: report.OpEq, Value: report.GUIDV(cid)},
		report.Cmp{Column: "edge_kind", Op: report.OpIn, Values: edges},
	}
	if !req.Effective {
		mterms = append(mterms, report.Cmp{Column: "depth", Op: report.OpEq, Value: report.IntV(1)})
	}
	rows, err := execDataset(ctx, tx, scope, now, r.members, "group-members-list", groupMemberCols, mterms,
		[]report.SortKey{{Column: "member_name", Dir: report.Asc}}, GroupMembersCap+1)
	if err != nil {
		return GroupMembers{}, err
	}
	if len(rows) > GroupMembersCap {
		rows, out.More = rows[:GroupMembersCap], true
	}
	for _, row := range rows {
		out.Items = append(out.Items, memberFromRow(row))
	}
	return out, nil
}

func isTrue(c report.Cell) bool { return c.Kind() == report.CellBool && c.Bool() }

// nestedOutsideInventory says whether a group nested in this one, and in the caller's scope, has members outside
// the inventory. More nested groups than one filter takes is answered true: a lower bound is never wrong.
func (r *ObjectReader) nestedOutsideInventory(ctx context.Context, tx store.Tx, scope authz.ReadScope, now time.Time,
	group, connection authz.ObjectID) (bool, error) {
	conn := report.Cmp{Column: "connection_id", Op: report.OpEq, Value: report.GUIDV(connection)}
	nested, err := execDataset(ctx, tx, scope, now, r.members, "group-members-nested", []report.ColumnID{"member_guid"}, []report.Expr{
		report.Cmp{Column: "group_guid", Op: report.OpEq, Value: report.GUIDV(group)}, conn,
		report.Cmp{Column: "edge_kind", Op: report.OpIn, Values: []report.Value{report.EnumV("direct"), report.EnumV("nested")}},
		report.Cmp{Column: "member_kind", Op: report.OpEq, Value: report.EnumV("group")},
	}, []report.SortKey{{Column: "member_guid", Dir: report.Asc}}, report.MaxInValues+1)
	if err != nil || len(nested) == 0 {
		return false, err
	}
	if len(nested) > report.MaxInValues {
		return true, nil
	}
	ids := make([]report.Value, 0, len(nested))
	for _, row := range nested {
		if c := row.Cells[0]; c.Kind() == report.CellGUID {
			ids = append(ids, report.GUIDV(c.GUID()))
		}
	}
	rows, err := execDataset(ctx, tx, scope, now, r.byKind[ObjectKindGroups], "group-members-nested-outside", []report.ColumnID{"object_guid"},
		[]report.Expr{conn, report.Cmp{Column: "object_guid", Op: report.OpIn, Values: ids},
			report.Cmp{Column: "includes_members_outside_inventory", Op: report.OpEq, Value: report.BoolV(true)}},
		[]report.SortKey{{Column: "object_guid", Dir: report.Asc}}, 1)
	return len(rows) > 0, err
}

// memberFromRow reads one row in groupMemberCols order.
func memberFromRow(row report.Row) GroupMember {
	var m GroupMember
	if c := row.Cells[0]; c.Kind() == report.CellGUID {
		m.Object = report.GUIDString(c.GUID())
	}
	if c := row.Cells[1]; c.Kind() == report.CellText {
		m.Name = c.Text()
	}
	if c := row.Cells[2]; c.Kind() == report.CellEnum {
		m.Kind = c.Text()
	}
	if c := row.Cells[3]; c.Kind() == report.CellBool {
		b := c.Bool()
		m.Enabled = &b
	}
	// The dataset joins the names with an arrow; a name holding one reads the same once joined again.
	if c := row.Cells[4]; c.Kind() == report.CellText && c.Text() != "" {
		m.ViaPath = strings.Split(c.Text(), " → ")
	}
	return m
}

// execDataset runs one private, unregistered definition over a dataset through the report compiler.
func execDataset(ctx context.Context, tx store.Tx, scope authz.ReadScope, now time.Time, od objectDataset, id string, cols []report.ColumnID,
	terms []report.Expr, sort []report.SortKey, limit int) ([]report.Row, error) {
	def := report.Definition{ID: report.DefinitionID(id), Version: 1, Category: report.CategoryGroups, Title: "Group members", Dataset: od.src.ID,
		Columns: cols, Presets: []report.Preset{{ID: "one", Where: report.And{Terms: terms}, Sort: sort}}}
	rq, err := report.Resolve(def, "one", report.RunParams{}, od.src)
	if err != nil {
		return nil, fmt.Errorf("inventory: group members: %w", err)
	}
	cq, err := reportsql.Compile(rq, od.ds, scope, reportsql.Inputs{Now: now, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("inventory: group members: %w", err)
	}
	rows, err := reportsql.ExecAll(ctx, tx, cq, limit)
	if err != nil {
		return nil, fmt.Errorf("inventory: group members: %w", err)
	}
	return rows, nil
}
