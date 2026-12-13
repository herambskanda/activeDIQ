package inventory

import (
	"github.com/skenzeriq/activediq/internal/platform/report"
)

// The group, OU and contact datasets (reports contract §3.3, row B6; spec reports-2a §6.6, FR-15).
// Effective membership is read from the stored closure (closure.go), never walked live. Counts join a
// FilterAnchor, so they count in-scope objects only; a name or GUID in a cell comes from a RowAnchor or
// a MaskAnchor identity column (RP11).
const (
	DatasetGroups       report.DatasetID = "inventory.groups"
	DatasetGroupMembers report.DatasetID = "inventory.group_members"
	DatasetOUs          report.DatasetID = "inventory.ous"
	DatasetContacts     report.DatasetID = "inventory.contacts"
)

const (
	outsideGroup  = "'(group outside your scope)'"
	externalLabel = "'External principal (unresolved)'"

	// groupType is the stored AD groupType as an integer; NULL when it was not read. The text test
	// keeps a non-integer JSON number from reaching the cast.
	groupType = "(CASE WHEN jsonb_typeof({t}.attributes -> 'groupType') = 'number' AND length({t}.attributes ->> 'groupType') <= 11" +
		" AND NOT ({t}.attributes ->> 'groupType') ~ '[^0-9-]' THEN ({t}.attributes ->> 'groupType')::bigint END)"
	// 0x80000000 is security-enabled; a signed int32 read sign-extends, so the bit holds either way.
	groupTypeSQL  = "CASE WHEN " + groupType + " IS NULL THEN 'unknown_input_missing' WHEN (" + groupType + " & 2147483648) <> 0 THEN 'security' ELSE 'distribution' END"
	groupScopeSQL = "CASE WHEN " + groupType + " IS NULL THEN 'unknown_input_missing' WHEN (" + groupType + " & 2) <> 0 THEN 'global'" +
		" WHEN (" + groupType + " & 4) <> 0 THEN 'domain_local' WHEN (" + groupType + " & 8) <> 0 THEN 'universal' ELSE 'unknown_input_missing' END"

	// The same two tests on the group of a group_members row (the joined group alias, not the base table).
	memberGroupType = "(CASE WHEN jsonb_typeof({rel.grp}.attributes -> 'groupType') = 'number' AND length({rel.grp}.attributes ->> 'groupType') <= 11" +
		" AND NOT ({rel.grp}.attributes ->> 'groupType') ~ '[^0-9-]' THEN ({rel.grp}.attributes ->> 'groupType')::bigint END)"
	memberGroupTypeSQL  = "CASE WHEN " + memberGroupType + " IS NULL THEN 'unknown_input_missing' WHEN (" + memberGroupType + " & 2147483648) <> 0 THEN 'security' ELSE 'distribution' END"
	memberGroupScopeSQL = "CASE WHEN " + memberGroupType + " IS NULL THEN 'unknown_input_missing' WHEN (" + memberGroupType + " & 2) <> 0 THEN 'global'" +
		" WHEN (" + memberGroupType + " & 4) <> 0 THEN 'domain_local' WHEN (" + memberGroupType + " & 8) <> 0 THEN 'universal' ELSE 'unknown_input_missing' END"

	// A member reached through a closure row counts when it is a live, in-scope object. A cycle row and an
	// over-budget marker are findings, not members.
	memberCount = "(SELECT count(*) FROM {rel.clo} JOIN {rel.mem} ON mem.connection_id = clo.connection_id AND mem.object_guid = clo.member_guid" +
		" WHERE clo.connection_id = {t}.connection_id AND clo.group_guid = {t}.object_guid AND clo.edge_kind NOT IN ('cycle', 'over_budget') AND mem.state = 'live'"
	directMembersSQL    = memberCount + " AND clo.depth = 1)"
	effectiveMembersSQL = memberCount + ")"
	primaryMembersSQL   = memberCount + " AND clo.edge_kind = 'primary_group')"
	hasMembersSQL       = "EXISTS (SELECT 1 FROM {rel.clo} JOIN {rel.mem} ON mem.connection_id = clo.connection_id AND mem.object_guid = clo.member_guid" +
		" WHERE clo.connection_id = {t}.connection_id AND clo.group_guid = {t}.object_guid AND clo.depth = 1 AND clo.edge_kind NOT IN ('cycle', 'over_budget') AND mem.state = 'live')"

	// A member edge that names something this run cannot show: the target has no inventory row at all (a
	// domain outside the inventory; whether a row exists is not scoped, it names no object), or the target is a
	// foreign security principal whose SID is an object of another connection that is outside the runner's
	// scope (DM-17.I4). The flag says that members are missing, never which.
	outsideInventorySQL = "EXISTS (SELECT 1 FROM {rel.memb} WHERE memb.connection_id = {t}.connection_id AND memb.source_guid = {t}.object_guid" +
		" AND (NOT EXISTS (SELECT 1 FROM {rel.known} WHERE known.connection_id = memb.connection_id AND known.object_guid = memb.target_guid)" +
		" OR EXISTS (SELECT 1 FROM {rel.known} JOIN {rel.fres} ON fres.sid_key = known.sid_key AND fres.connection_id <> known.connection_id" +
		" AND fres.kind <> 'fsp' AND fres.state = 'live'" +
		" WHERE known.connection_id = memb.connection_id AND known.object_guid = memb.target_guid AND known.kind = 'fsp' AND NOT {in_scope.fres})))"

	// The manager shows only when it is a live, in-scope object of the same connection: a DN is only
	// unique within a forest, so another connection's object with the same DN says nothing about this one.
	managedBySQL = "CASE WHEN jsonb_typeof({t}.attributes -> 'managedBy') IS DISTINCT FROM 'string' THEN NULL" +
		" WHEN EXISTS (SELECT 1 FROM {rel.mgr} WHERE mgr.connection_id = {t}.connection_id AND mgr.state = 'live'" +
		" AND lower(mgr.dn) = lower({t}.attributes ->> 'managedBy')) THEN {t}.attributes ->> 'managedBy'" +
		" ELSE '(manager outside your scope)' END"
	// Direct reports of a user: the live, in-scope objects of the same connection whose manager is this
	// user's DN (what directReports is the backlink of). A report outside the scope is not counted (RP11).
	// The keys are the generated md5 uuids of the lower-cased DNs (migration 0094), so the match is an equality on a
	// leakproof type and the index directory_objects_by_manager_key (0116) serves it under row-level security; a
	// lower() pair is not leakproof and was a sequential scan per user.
	directReportsSQL = "(SELECT count(*) FROM {rel.rep} WHERE rep.connection_id = {t}.connection_id AND rep.state = 'live'" +
		" AND rep.manager_key = {t}.dn_key)"
	// USR-13 (T-1113). The groups a user is a member of, counted as distinct live in-scope groups so an
	// out-of-scope group is neither counted nor named (RP11). The primary group is an edge of its own
	// (link_attr 'primary_group'), so it is counted once even when the user is also an explicit member.
	// groupsWithPrimarySQL counts the explicit groups and the primary group; the explicit count is that
	// minus the primary group when it is in scope. The effective count walks the closure (nested groups and
	// the primary group's own nesting included) and is unknown while the connection's closure is stale or cut.
	groupsWithPrimarySQL = "(SELECT count(DISTINCT memb.source_guid) FROM {rel.memb} JOIN {rel.mgrp} ON mgrp.connection_id = memb.connection_id" +
		" AND mgrp.object_guid = memb.source_guid WHERE memb.connection_id = {t}.connection_id AND memb.target_guid = {t}.object_guid" +
		" AND memb.link_attr IN ('member', 'primary_group') AND mgrp.state = 'live')"
	groupsExplicitSQL = "(" + groupsWithPrimarySQL + " - (SELECT count(*) FROM {rel.memb} JOIN {rel.mgrp} ON mgrp.connection_id = memb.connection_id" +
		" AND mgrp.object_guid = memb.source_guid WHERE memb.connection_id = {t}.connection_id AND memb.target_guid = {t}.object_guid" +
		" AND memb.link_attr = 'primary_group' AND mgrp.state = 'live'))"
	groupsEffectiveSQL = "CASE WHEN {t}.connection_id IN (SELECT dirty.connection_id FROM {rel.dirty} UNION ALL SELECT clo.connection_id FROM {rel.clo} WHERE clo.cut" +
		" UNION ALL SELECT clo.connection_id FROM {rel.clo} WHERE clo.edge_kind = 'over_budget') THEN NULL ELSE" +
		" (SELECT count(DISTINCT clo.group_guid) FROM {rel.clo} JOIN {rel.mgrp} ON mgrp.connection_id = clo.connection_id AND mgrp.object_guid = clo.group_guid" +
		" WHERE clo.connection_id = {t}.connection_id AND clo.member_guid = {t}.object_guid AND clo.edge_kind IN ('direct', 'primary_group', 'nested')" +
		" AND mgrp.state = 'live') END"

	// GRP-06 (T-1113). True when the user is in exactly one group in all and that group is the primary group:
	// the user's one link to a group is the primary_group edge, whether or not an explicit membership of the same
	// group repeats it. Callers read it with primary_group_id = 513 (the primary group is Domain Users, RID 513,
	// of the user's own domain). One bit about the user's own memberOf, in or out of scope, as in_other_groups:
	// a group outside the scope still takes the user out of the report.
	onlyPrimaryGroupSQL = "COALESCE((SELECT count(DISTINCT memb.source_guid) = 1 AND max(CASE WHEN memb.link_attr = 'primary_group' THEN 1 ELSE 0 END) = 1 FROM {rel.memb}" +
		" WHERE memb.connection_id = {t}.connection_id AND memb.target_guid = {t}.object_guid AND memb.link_attr IN ('member', 'primary_group')), false)"

	// CMP-04 (T-1113). Computers in the runner's scope with the same DNS host name (a DNS name is case-insensitive),
	// this computer included, so a duplicate has a count of two or more. A computer with no name counts none.
	// Matched on dns_key (the generated md5 uuid of the lower-cased name, migration 0116) and served by
	// directory_objects_by_dns_key. The twin is matched across connections: a name two domains both claim is still
	// a duplicate.
	dnsTwinsSQL = "CASE WHEN {t}.dns_key IS NULL THEN NULL ELSE" +
		" (SELECT count(*) FROM {rel.twin} WHERE twin.state = 'live' AND twin.kind IN ('computer', 'gmsa') AND twin.dns_key = {t}.dns_key) END"
	hasManagerSQL = "COALESCE(jsonb_typeof({t}.attributes -> 'managedBy') = 'string', false)" // a missing key is false, not NULL

	// T-1477. A user's manager: manager holds the manager's DN. The GUID is the manager's identity key and is
	// shown whatever the scope (a GUID names nothing readable); the display name only when the manager is in
	// the caller's scope. A DN with no inventory row on the same connection is its own text, never a guess.
	managerGUIDSQL = "CASE WHEN jsonb_typeof({t}.attributes -> 'manager') IS DISTINCT FROM 'string' THEN NULL ELSE" +
		" (SELECT mgr.object_guid FROM {rel.mgr} WHERE mgr.connection_id = {t}.connection_id AND mgr.state = 'live'" +
		" AND mgr.dn_key = {t}.manager_key LIMIT 1) END"
	managerNameSQL = "CASE WHEN jsonb_typeof({t}.attributes -> 'manager') IS DISTINCT FROM 'string' THEN NULL ELSE COALESCE((" +
		"SELECT CASE WHEN {in_scope.mgr} THEN COALESCE(NULLIF(mgr.display_name, ''), substring(mgr.rdn from position('=' in mgr.rdn) + 1))" +
		" ELSE '(manager outside your scope)' END FROM {rel.mgr} WHERE mgr.connection_id = {t}.connection_id AND mgr.state = 'live'" +
		" AND mgr.dn_key = {t}.manager_key LIMIT 1), '(manager not in inventory)') END"
	// managerInScopeSQL says whether managerNameSQL showed a real name (true) or a mask (false); NULL when the user
	// has no manager or the manager is not in the inventory. The object page decides "masked" from this flag and never
	// from the first character of the name, which any real name may share (M2a-F4 S2 review).
	managerInScopeSQL = "CASE WHEN jsonb_typeof({t}.attributes -> 'manager') IS DISTINCT FROM 'string' THEN NULL ELSE" +
		" (SELECT {in_scope.mgr} FROM {rel.mgr} WHERE mgr.connection_id = {t}.connection_id AND mgr.state = 'live'" +
		" AND mgr.dn_key = {t}.manager_key LIMIT 1) END"
	// parentInScopeSQL says whether the immediate container is in the runner's scope, the flag behind the last
	// segment of ou_path (ouName masks the same way); NULL when the object has no container row.
	parentInScopeSQL = "CASE WHEN NOT {t}.ancestry_complete THEN NULL ELSE (SELECT {in_scope.anc} FROM {rel.anc}" +
		" WHERE anc.connection_id = {t}.connection_id AND anc.object_guid = {t}.parent_guid AND anc.kind IN ('ou', 'container')) END"
	hasManagerUserSQL = "COALESCE(jsonb_typeof({t}.attributes -> 'manager') = 'string', false)"

	// T-1477. The OU path is the chain of organizational units and containers above the object, the domain
	// root first, walked up the parent links the sync keeps (DM-16.I10) and bounded at the 128-level ancestry
	// limit. A name outside the caller's scope is masked; an incomplete ancestry is unknown, never a short
	// path. A domain-root object has an empty path. The names are joined with '/' as they are: the exact chain
	// is the dn column.
	ouName    = "CASE WHEN {in_scope.anc} THEN substring(anc.rdn from position('=' in anc.rdn) + 1) ELSE '(outside your scope)' END"
	ouPathSQL = "CASE WHEN NOT {t}.ancestry_complete THEN NULL ELSE COALESCE((WITH RECURSIVE p(up, path, depth) AS (" +
		"SELECT anc.parent_guid, " + ouName + ", 1 FROM {rel.anc} WHERE anc.connection_id = {t}.connection_id AND anc.object_guid = {t}.parent_guid" +
		" AND anc.kind IN ('ou', 'container')" +
		" UNION ALL " +
		"SELECT anc.parent_guid, " + ouName + " || '/' || p.path, p.depth + 1 FROM p JOIN {rel.anc} ON anc.connection_id = {t}.connection_id" +
		" AND anc.object_guid = p.up AND anc.kind IN ('ou', 'container') WHERE p.depth < 128" +
		") SELECT p.path FROM p ORDER BY p.depth DESC LIMIT 1), '') END"

	// A group whose nesting is deeper than the closure follows: some effective members are not listed.
	nestingCutSQL = "EXISTS (SELECT 1 FROM {rel.clo} WHERE clo.connection_id = {t}.connection_id AND clo.group_guid = {t}.object_guid AND clo.cut)"

	// A group whose closure would exceed the row budget (closure.go) is not expanded: its member counts are
	// Unknown, never a wrong number. One bit about the in-scope group's own listing (named exception, §3.3).
	listingSQL = "CASE WHEN EXISTS (SELECT 1 FROM {rel.clo} WHERE clo.connection_id = {t}.connection_id AND clo.group_guid = {t}.object_guid" +
		" AND clo.edge_kind = 'over_budget') THEN 'unknown_input_missing' ELSE 'listed' END"

	// A foreign security principal shows the identity of the object with the same SID in another inventoried
	// forest (DM-17.I4) when that object is in scope; otherwise it stays the masked label. fsp.kind is
	// excluded so two FSPs never resolve to each other; the order makes a duplicate SID deterministic.
	resolveFrom = " FROM {rel.res} WHERE res.sid_key = {rel.mbr}.sid_key AND res.connection_id <> {rel.mbr}.connection_id" +
		" AND res.kind <> 'fsp' AND res.state = 'live' AND {in_scope.res}"
	memberResolvedSQL = "EXISTS (SELECT 1" + resolveFrom + ")"
	memberNameSQL     = "CASE WHEN {rel.mbr}.kind = 'fsp' THEN COALESCE((SELECT COALESCE(NULLIF(res.sam_account_name, ''), NULLIF(res.display_name, ''), res.rdn)" +
		resolveFrom + " ORDER BY res.connection_id, res.object_guid LIMIT 1), " + externalLabel + ")" +
		" ELSE COALESCE(NULLIF({rel.mbr}.sam_account_name, ''), NULLIF({rel.mbr}.display_name, ''), {rel.mbr}.rdn) END"
)

const (
	// The primary group is an edge the sync writes (DM-17.I2); its name shows only when the group is in scope.
	primaryGroupSQL = "(SELECT CASE WHEN {in_scope.pgrp} THEN pgrp.sam_account_name ELSE " + outsideGroup + " END FROM {rel.memb} JOIN {rel.pgrp}" +
		" ON pgrp.connection_id = memb.connection_id AND pgrp.object_guid = memb.source_guid" +
		" WHERE memb.connection_id = {t}.connection_id AND memb.target_guid = {t}.object_guid AND memb.link_attr = 'primary_group' LIMIT 1)"
	inOtherGroupsSQL = "EXISTS (SELECT 1 FROM {rel.memb} WHERE memb.connection_id = {t}.connection_id AND memb.target_guid = {t}.object_guid AND memb.link_attr = 'member')"
)

var memberKinds = []string{"user", "inetorgperson", "group", "computer", "contact", "ou", "container", "gmsa", "fsp", "other"}

func init() {
	for k, v := range map[string]string{
		"security": "Security", "distribution": "Distribution", "global": "Global", "domain_local": "Domain local", "universal": "Universal",
		"direct": "Direct member", "primary_group": "Primary group", "nested": "Nested member", "cycle": "Circular nesting", "over_budget": "Not listed (too large)", "listed": "Listed",
		"user": "User", "inetorgperson": "inetOrgPerson", "group": "Group", "computer": "Computer", "contact": "Contact", "ou": "Organizational unit",
		"container": "Container", "gmsa": "Group managed service account", "fsp": "Foreign security principal", "other": "Other",
	} {
		enumLabels[k] = v
	}
}

func objectColumns() []report.Column {
	return []report.Column{
		derived("name", "Name", report.TypeText, report.SQL(nameSQL), opsText),
		attr("object_guid", "Object GUID", report.TypeGUID, "object_guid", opsGUID, true),
		attr("connection_id", "Connection", report.TypeGUID, "connection_id", opsGUID, false),
		attr("domain", "Domain (naming context)", report.TypeGUID, "nc_guid", opsGUID, false),
		attr("dn", "Distinguished name", report.TypeText, "dn", opsText, false),
		attr("rdn", "Name", report.TypeText, "rdn", opsText, true),
		attr("display_name", "Display name", report.TypeText, "display_name", opsText, false),
		attr("when_created", "Created", report.TypeTime, "when_created", opsTime, false),
		attr("observed_at", "Observed at", report.TypeTime, "observed_at", opsTime, false),
	}
}

func counted(id report.ColumnID, label string, sql report.Fragment) report.Column {
	c := derived(id, label, report.TypeInt, sql, opsInt)
	c.Count = true
	return c
}

func groupsDataset() report.Dataset {
	cols := objectColumns()
	cols = append(cols,
		attr("sam_account_name", "Logon name (pre-Windows 2000)", report.TypeText, "sam_account_name", opsText, true),
		state("group_type", "Group type", report.SQL(groupTypeSQL), "security", "distribution", report.UnknownInputMissing),
		state("group_scope", "Group scope", report.SQL(groupScopeSQL), "global", "domain_local", "universal", report.UnknownInputMissing),
		state("membership_listing", "Membership listing", report.SQL(listingSQL), "listed", report.UnknownInputMissing),
		withUnknown(counted("direct_members", "Direct members", report.SQL(directMembersSQL)), "membership_listing"),
		withUnknown(counted("effective_members", "Effective members", report.SQL(effectiveMembersSQL)), "membership_listing"),
		withUnknown(counted("primary_group_members", "Members by primary group", report.SQL(primaryMembersSQL)), "membership_listing"),
		withUnknown(derived("has_members", "Has members (member or primary group)", report.TypeBool, report.SQL(hasMembersSQL), opsBool), "membership_listing"),
		derived("includes_members_outside_inventory", "Includes members outside the covered domains", report.TypeBool, report.SQL(outsideInventorySQL), opsBool),
		withUnknown(derived("nesting_cut", "Nesting deeper than 128 levels (members beyond not listed)", report.TypeBool, report.SQL(nestingCutSQL), opsBool), "membership_listing"),
		derived("managed_by", "Managed by", report.TypeText, report.SQL(managedBySQL), opsText),
		derived("has_manager", "Managed by is set", report.TypeBool, report.SQL(hasManagerSQL), opsBool),
	)
	return report.Dataset{
		ID:     DatasetGroups,
		Base:   report.Relation{Table: "directory_objects", Where: report.SQL("{t}.kind = 'group' AND {t}.state = 'live'")},
		RowKey: report.SQL("{t}.object_guid"),
		Anchors: []report.Anchor{rowAnchorT(),
			{ID: "mem", Table: "directory_objects", Mode: report.FilterAnchor, Project: idents("connection_id", "object_guid", "state"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"},
			{ID: "mgr", Table: "directory_objects", Mode: report.FilterAnchor, Project: idents("connection_id", "dn", "state"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"},
			{ID: "known", Table: "directory_objects", Mode: report.MaskAnchor, Project: idents("connection_id", "object_guid", "kind", "sid_key"), Identity: idents("rdn"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"},
			{ID: "fres", Table: "directory_objects", Mode: report.MaskAnchor, Project: idents("connection_id", "kind", "state", "sid_key"), Identity: idents("rdn"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}},
		Rels: []report.Rel{
			{ID: "clo", Kind: report.RelEdge, Table: "inventory_group_members", Project: idents("connection_id", "group_guid", "member_guid", "edge_kind", "depth", "cut")},
			{ID: "memb", Kind: report.RelEdge, Table: "links", Project: idents("connection_id", "source_guid", "target_guid"),
				Where: report.SQL("state = 'active' AND link_attr = 'member'")},
		},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"directory_objects", "inventory_group_members", "links"},
	}
}

func groupMembersDataset() report.Dataset {
	kind := state("member_kind", "Member type", report.SQL("{rel.mbr}.kind"), memberKinds...)
	via := derived("via_path", "Via", report.TypeText, report.SQL(viaPathSQL), nil)
	via.Sortable = false
	finding := derived("finding", "Finding", report.TypeText, report.SQL(findingSQL), opsText)
	finding.Sortable = false
	edge := state("edge_kind", "Membership", report.SQL("{t}.edge_kind"), "direct", "primary_group", "nested", "cycle", "over_budget")
	cols := []report.Column{
		attr("group_guid", "Group GUID", report.TypeGUID, "group_guid", opsGUID, false),
		attr("member_guid", "Member GUID", report.TypeGUID, "member_guid", opsGUID, false),
		attr("connection_id", "Connection", report.TypeGUID, "connection_id", opsGUID, false),
		derived("domain", "Group domain (naming context)", report.TypeGUID, report.SQL("{rel.grp}.nc_guid"), opsGUID),
		derived("group_name", "Group", report.TypeText, report.SQL("{rel.grp}.sam_account_name"), opsText),
		derived("group_dn", "Group distinguished name", report.TypeText, report.SQL("{rel.grp}.dn"), opsText),
		derived("member_name", "Member", report.TypeText, report.SQL(memberNameSQL), opsText),
		derived("member_dn", "Member distinguished name", report.TypeText, report.SQL("{rel.mbr}.dn"), opsText),
		derived("member_sid", "Member SID", report.TypeText, report.SQL("{rel.mbr}.sid_text"), opsText),
		derived("member_enabled", "Member enabled", report.TypeBool, report.SQL("{rel.mbr}.enabled"), opsBool),
		derived("member_unresolved", "External principal (unresolved)", report.TypeBool, report.SQL("{rel.mbr}.kind = 'fsp' AND NOT "+memberResolvedSQL), opsBool),
		derived("member_domain", "Member domain (naming context)", report.TypeGUID, report.SQL("{rel.mbr}.nc_guid"), opsGUID),
		state("group_type", "Group type", report.SQL(memberGroupTypeSQL), "security", "distribution", report.UnknownInputMissing),
		state("group_scope", "Group scope", report.SQL(memberGroupScopeSQL), "global", "domain_local", "universal", report.UnknownInputMissing),
		kind, edge,
		attr("depth", "Depth", report.TypeInt, "depth", opsInt, false),
		via, finding,
	}
	cols[0].Default, cols[1].Default = false, false
	for _, id := range []string{"group_name", "member_name", "member_kind", "edge_kind", "via_path"} {
		for i := range cols {
			if string(cols[i].ID) == id {
				cols[i].Default = true
			}
		}
	}
	rowAnchor := func(id report.AnchorID) report.Anchor {
		return report.Anchor{ID: id, Table: "directory_objects", Mode: report.RowAnchor, Project: idents("object_guid"),
			Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}
	}
	return report.Dataset{
		ID: DatasetGroupMembers,
		Base: report.Relation{Table: "inventory_group_members", Where: report.SQL("{rel.grp}.state = 'live' AND {rel.mbr}.state = 'live'"),
			Joins: []report.RowJoin{
				{Anchor: "grp", On: report.SQL("{rel.grp}.connection_id = {t}.connection_id AND {rel.grp}.object_guid = {t}.group_guid")},
				{Anchor: "mbr", On: report.SQL("{rel.mbr}.connection_id = {t}.connection_id AND {rel.mbr}.object_guid = {t}.member_guid")},
			}},
		RowKey: report.SQL("{t}.group_guid::text || '|' || {t}.member_guid::text"),
		Anchors: []report.Anchor{rowAnchor("grp"), rowAnchor("mbr"),
			{ID: "res", Table: "directory_objects", Mode: report.MaskAnchor, Project: idents("connection_id", "object_guid", "kind", "state", "sid_key"),
				Identity:   idents("sam_account_name", "display_name", "rdn"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"},
			{ID: "via", Table: "directory_objects", Mode: report.MaskAnchor, Project: idents("connection_id", "object_guid"), Identity: idents("sam_account_name"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}},
		Rels: []report.Rel{
			{ID: "clo", Kind: report.RelEdge, Table: "inventory_group_members", Project: idents("connection_id", "group_guid", "member_guid", "parent_guid")},
		},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"directory_objects", "inventory_group_members"},
	}
}

func ousDataset() report.Dataset {
	cols := objectColumns()
	cols = append(cols,
		counted("subtree_objects", "Objects in the subtree", report.SQL("{roll.subtree.objects}")),
		counted("subtree_users", "Users in the subtree", report.SQL("{roll.subtree.users}")),
		counted("subtree_computers", "Computers in the subtree", report.SQL("{roll.subtree.computers}")),
		counted("subtree_other", "Other objects in the subtree", report.SQL("{roll.subtree.other}")),
		counted("subtree_groups", "Groups in the subtree", report.SQL("{roll.subtree.groups}")),
		counted("subtree_contacts", "Contacts in the subtree", report.SQL("{roll.subtree.contacts}")),
		counted("subtree_ous", "Organizational units in the subtree", report.SQL("{roll.subtree.ous}")),
		counted("child_objects", "Objects directly in the unit", report.SQL("{roll.kids.objects}")),
	)
	return report.Dataset{
		ID:     DatasetOUs,
		Base:   report.Relation{Table: "directory_objects", Where: report.SQL("{t}.kind = 'ou' AND {t}.state = 'live'")},
		RowKey: report.SQL("{t}.object_guid"),
		Anchors: []report.Anchor{rowAnchorT(),
			{ID: "sub", Table: "directory_objects", Mode: report.FilterAnchor, Project: idents("connection_id", "object_guid", "parent_guid", "ancestry", "kind", "state"),
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}},
		// One grouped pass per statement credits every in-scope live object to each container above it (and to
		// its parent), so the counts do not scan the directory once per unit. The pass is the unit's subtree
		// by ancestry, the same set the old per-unit count read.
		Rollups: []report.Rollup{
			{ID: "subtree", Anchor: "sub", Axis: report.RollupAncestors, Kind: "kind", State: "state", Live: "live", Counts: []report.RollupCount{
				{ID: "objects"}, {ID: "users", Kinds: []string{"user", "inetorgperson"}}, {ID: "computers", Kinds: []string{"computer", "gmsa"}},
				{ID: "other", Kinds: []string{"user", "inetorgperson", "computer", "gmsa", "group", "ou"}, Except: true},
				{ID: "groups", Kinds: []string{"group"}}, {ID: "contacts", Kinds: []string{"contact"}}, {ID: "ous", Kinds: []string{"ou"}}}},
			{ID: "kids", Anchor: "sub", Axis: report.RollupParent, Kind: "kind", State: "state", Live: "live", Counts: []report.RollupCount{{ID: "objects"}}},
		},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"directory_objects"},
	}
}

func contactsDataset() report.Dataset {
	cols := objectColumns()
	cols = append(cols,
		jsonText("mail", "Email", "mail"),
		jsonText("company", "Company", "company"),
		jsonText("description", "Description", "description"),
	)
	return report.Dataset{
		ID:        DatasetContacts,
		Base:      report.Relation{Table: "directory_objects", Where: report.SQL("{t}.kind = 'contact' AND {t}.state = 'live'")},
		RowKey:    report.SQL("{t}.object_guid"),
		Anchors:   []report.Anchor{rowAnchorT()},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"directory_objects"},
	}
}

// The path between group and member is not stored (T-1176): the member row keeps its holder (parent_guid)
// and each holder's own row under the same group keeps its own, so the path is rebuilt by walking up one row
// per hop, prepending each name, until the row at depth 1 (no parent). It has depth - 1 hops. A hop outside
// the scope is named only as such. A fragment may not call unnest or string_agg, so the walk is recursive,
// and report.SQL takes a compile-time constant, so the name lookup is spelled out around each of its two
// positions rather than built by a function.
const (
	viaNamePre = "COALESCE((SELECT CASE WHEN {in_scope.via} THEN via.sam_account_name ELSE " + outsideGroup + " END FROM {rel.via}" +
		" WHERE via.connection_id = {t}.connection_id AND via.object_guid = "
	viaNamePost = "), " + outsideGroup + ")"

	// hop(g, i, below): g is the group at step i up from the holder, below the names of the groups between g and the
	// member (NULL for the holder). The next group is read by a scalar subselect, since a fragment's FROM holds one item.
	viaPathSQL = "(WITH RECURSIVE hop(g, i, below) AS (SELECT {t}.parent_guid, 0, CAST(NULL AS text) WHERE {t}.parent_guid IS NOT NULL" +
		" UNION ALL SELECT (SELECT clo.parent_guid FROM {rel.clo} WHERE clo.connection_id = {t}.connection_id" +
		" AND clo.group_guid = {t}.group_guid AND clo.member_guid = hop.g), hop.i + 1," +
		" " + viaNamePre + "hop.g" + viaNamePost + " || COALESCE(' → ' || hop.below, '')" +
		" FROM hop WHERE hop.i < {t}.depth - 2)" +
		" SELECT " + viaNamePre + "hop.g" + viaNamePost + " || COALESCE(' → ' || hop.below, '') FROM hop WHERE hop.i = {t}.depth - 2)"
	findingSQL = "CASE WHEN {t}.edge_kind = 'cycle' THEN 'Circular nesting: ' || {rel.grp}.sam_account_name || COALESCE(' → ' || (" + viaPathSQL + "), '') || ' → ' || {rel.grp}.sam_account_name" +
		" WHEN {t}.edge_kind = 'over_budget' THEN 'Membership too large to list: the members of ' || {rel.grp}.sam_account_name || ' are not expanded'" +
		" WHEN {t}.cut THEN 'Nesting deeper than 128 levels: members of ' || {rel.mbr}.sam_account_name || ' and below are not listed' END"
)
