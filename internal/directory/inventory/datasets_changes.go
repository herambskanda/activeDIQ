package inventory

import (
	"github.com/skenzeriq/activediq/internal/platform/report"
)

// DatasetObjectChangeMembers lists the members one group change added or removed, one row per member and
// side (T-2591, for the row detail read T-2551). A row exists only while the member is in the runner's
// scope (RowAnchor on the member's current row), so a member outside it is never named; the counts of
// the change dataset (members_*_out_of_scope) say how many were left out.
const DatasetObjectChangeMembers report.DatasetID = "inventory.object_change_members"

// memberChangeTotal counts the member changes of one side of the change row, in scope or not (a count
// names nobody); memberChangeScoped counts those whose member is in the runner's scope.
const (
	memberChangeTotal  = "(SELECT count(*) FROM {rel.mchg} WHERE mchg.change_id = {t}.change_id AND mchg.action = "
	memberChangeScoped = "(SELECT count(*) FROM {rel.mchg} JOIN {rel.mem} ON mem.connection_id = mchg.connection_id AND mem.object_guid = mchg.member_guid" +
		" WHERE mchg.change_id = {t}.change_id AND mchg.action = "
)

// DatasetObjectChanges is the change-history dataset behind the Recently Modified and Recently Deleted
// reports (reports-2-second-slice §4.1, D10; DM-18).
const DatasetObjectChanges report.DatasetID = "inventory.object_changes"

func init() {
	for k, v := range map[string]string{
		"created": "Created", "edited": "Edited", "moved": "Moved", "renamed": "Renamed", "deleted": "Removed (restore status unknown)",
		"credential": "Credential change", "permissions": "Permissions change", "unknown": "Change not classified",
		"observed": "Observed", "activediq": "Made through activeDIQ", "not_recorded": "Not recorded",
		"add": "Added", "remove": "Removed",
	} {
		enumLabels[k] = v
	}
}

// objectChangesDataset lists one row per observed change. The row exists only while the object it is
// about is in the runner's scope (RowAnchor "obj" on the object's current row, which a deleted object
// keeps with its last ancestry), so a name, DN or count never reveals an out-of-scope or deleted-out-of-scope
// object (RP11). The time is the time activeDIQ observed the change, never a DC's whenChanged (spec
// §4.1 rule 1, DM-18.I2): the only basis there is today is "observed", and the column says so.
func objectChangesDataset() report.Dataset {
	changeKinds := []string{"created", "edited", "moved", "renamed", "deleted", "credential", "permissions", "unknown"}
	cols := []report.Column{
		attr("change_id", "Change ID", report.TypeGUID, "change_id", opsGUID, false),
		attr("object_guid", "Object GUID", report.TypeGUID, "object_guid", opsGUID, false),
		attr("connection_id", "Connection", report.TypeGUID, "connection_id", opsGUID, false),
		derived("domain", "Domain (naming context)", report.TypeGUID, report.SQL("{rel.obj}.nc_guid"), opsGUID),
		state("object_kind", "Object type", report.SQL("{t}.object_kind"), memberKinds...),
		state("change_kind", "Change", report.SQL("{t}.change_kind"), changeKinds...),
		attr("name", "Name", report.TypeText, "name", opsText, true),
		attr("sam_account_name", "Logon name (pre-Windows 2000)", report.TypeText, "sam_account_name", opsText, true),
		// A stored DN can name an OU the runner may not see: it shows only to a domain-wide runner, or when
		// it is the object's current DN. Filters, sorts, groups and the frozen detail read this expression.
		derived("dn", "Distinguished name (last known)", report.TypeText,
			report.SQL("CASE WHEN {domain_wide.obj} OR {t}.dn = {rel.obj}.dn THEN {t}.dn END"), opsText),
		{ID: "attributes_changed", Label: "Attributes changed (names only)", Type: report.TypeTextList,
			Source: report.Attr{Col: "attributes_changed"}, Filter: []report.Op{report.OpContains, report.OpPresent, report.OpAbsent}, Sortable: false, Default: true},
		attr("automatic_only", "Automatic updates only", report.TypeBool, "automatic_only", opsBool, false),
		attr("observed_at", "Observed at", report.TypeTime, "observed_at", opsTime, true),
		state("basis", "Basis", report.SQL("'observed'"), "observed"),
		// Who made it: an operation only when activeDIQ wrote it (linked at record time), else not recorded (DM-18.I3).
		state("actor", "Made by", report.SQL("CASE WHEN {t}.operation_id IS NULL THEN 'not_recorded' ELSE 'activediq' END"), "not_recorded", "activediq"),
		attr("operation_id", "Operation", report.TypeGUID, "operation_id", opsGUID, false),
		attr("operation_principal", "Requested by", report.TypeText, "operation_principal", opsText, false),
		counted("members_added", "Members added (in scope)", report.SQL(memberChangeScoped+"'add')")),
		counted("members_removed", "Members removed (in scope)", report.SQL(memberChangeScoped+"'remove')")),
		counted("members_added_out_of_scope", "Members added outside the scope (count only)", report.SQL(memberChangeTotal+"'add') - "+memberChangeScoped+"'add')")),
		counted("members_removed_out_of_scope", "Members removed outside the scope (count only)", report.SQL(memberChangeTotal+"'remove') - "+memberChangeScoped+"'remove')")),
	}
	return report.Dataset{
		ID: DatasetObjectChanges,
		Base: report.Relation{Table: "directory_object_changes",
			Joins: []report.RowJoin{{Anchor: "obj", On: report.SQL("{rel.obj}.connection_id = {t}.connection_id AND {rel.obj}.object_guid = {t}.object_guid")}}},
		RowKey: report.SQL("{t}.change_id"),
		Anchors: []report.Anchor{{ID: "obj", Table: "directory_objects", Mode: report.RowAnchor, Project: idents("connection_id", "object_guid", "nc_guid", "dn"),
			Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"},
			{ID: "mem", Table: "directory_objects", Mode: report.FilterAnchor, Project: idents("connection_id", "object_guid"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}},
		Rels: []report.Rel{
			{ID: "mchg", Kind: report.RelEdge, Table: "directory_object_member_changes", Project: idents("connection_id", "change_id", "member_guid", "action")},
		},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"directory_object_changes", "directory_object_member_changes", "directory_objects"},
	}
}

// objectChangeMembersDataset is one row per member added or removed by a group change. The row exists only
// while the member's current row is in the runner's scope; the name is the one last observed (the member's
// own row), never stored on the change.
func objectChangeMembersDataset() report.Dataset {
	cols := []report.Column{
		attr("change_id", "Change ID", report.TypeGUID, "change_id", opsGUID, false),
		attr("member_guid", "Member GUID", report.TypeGUID, "member_guid", opsGUID, false),
		attr("connection_id", "Connection", report.TypeGUID, "connection_id", opsGUID, false),
		state("action", "Side", report.SQL("{t}.action"), "add", "remove"),
		derived("member_name", "Member", report.TypeText, report.SQL("COALESCE(NULLIF({rel.mbr}.sam_account_name, ''), NULLIF({rel.mbr}.display_name, ''), {rel.mbr}.rdn)"), opsText),
		state("member_kind", "Member type", report.SQL("{rel.mbr}.kind"), memberKinds...),
		attr("observed_at", "Observed at", report.TypeTime, "observed_at", opsTime, true),
	}
	cols[0].Default, cols[1].Default = false, false
	for i := range cols {
		if id := cols[i].ID; id == "member_name" || id == "action" || id == "member_kind" {
			cols[i].Default = true
		}
	}
	return report.Dataset{
		ID: DatasetObjectChangeMembers,
		Base: report.Relation{Table: "directory_object_member_changes",
			Joins: []report.RowJoin{
				{Anchor: "grp", On: report.SQL("{rel.grp}.connection_id = {t}.connection_id AND {rel.grp}.object_guid = {t}.group_guid")},
				{Anchor: "mbr", On: report.SQL("{rel.mbr}.connection_id = {t}.connection_id AND {rel.mbr}.object_guid = {t}.member_guid")}}},
		RowKey: report.SQL("{t}.change_id::text || ':' || {t}.member_guid::text || ':' || {t}.action"),
		Anchors: []report.Anchor{{ID: "grp", Table: "directory_objects", Mode: report.RowAnchor, Project: idents("object_guid"),
			Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"},
			{ID: "mbr", Table: "directory_objects", Mode: report.RowAnchor, Project: idents("connection_id", "object_guid", "nc_guid", "sam_account_name", "display_name", "rdn", "kind"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"directory_object_member_changes", "directory_objects"},
	}
}
