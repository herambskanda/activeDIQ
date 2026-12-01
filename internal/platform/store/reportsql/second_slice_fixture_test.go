package reportsql_test

import (
	"fmt"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

// The second-slice fragment tests (T-1882, reports.md §3.3a) compile the fragments of the second slice
// against these tables, which carry the columns T-1109, T-1111 and T-1114 add. The datasets are test
// fixtures: the product datasets are those tickets'. What is pinned here is that the fragment layer
// (F-1 {arg}, F-2 allowlist, F-3 HourMask) compiles and answers correctly for the shapes §3.3a defines.

// dupAttr is one duplicate column of the closed list (§3.3a a): the JSON key the stored norm column is
// generated from, and the column ID suffix. Computers: dnshostname, spn.
type dupAttr struct{ key, id, kind string }

var dupAttrs = []dupAttr{
	{"mail", "mail", "user"}, {"employeeID", "employeeid", "user"}, {"department", "department", "user"},
	{"title", "title", "user"}, {"company", "company", "user"}, {"telephoneNumber", "telephonenumber", "user"},
	{"mobile", "mobile", "user"}, {"description", "description", "user"}, {"displayName", "displayname", "user"},
	{"dNSHostName", "dnshostname", "computer"},
}

func normDDL() (cols, idx string) {
	var c, i []string
	for _, a := range dupAttrs {
		c = append(c, fmt.Sprintf("%s_norm text GENERATED ALWAYS AS (NULLIF(lower(btrim(attributes ->> '%s')), '')) STORED", a.id, a.key))
		i = append(i, fmt.Sprintf("CREATE INDEX dir2_%s_norm ON dir2 (%s_norm) WHERE %s_norm IS NOT NULL;", a.id, a.id, a.id))
	}
	c = append(c, "spn_norm text[] GENERATED ALWAYS AS (string_to_array(NULLIF(lower(attributes ->> 'servicePrincipalName'), ''), ',')) STORED")
	i = append(i, "CREATE INDEX dir2_spn_norm ON dir2 USING gin (spn_norm);")
	return strings.Join(c, ",\n  "), strings.Join(i, "\n")
}

func secondSliceDDL() string {
	cols, idx := normDDL()
	return `
CREATE TABLE dir2 (
  connection_id uuid NOT NULL, object_guid uuid NOT NULL, nc_guid uuid, parent_guid uuid,
  ancestry uuid[] NOT NULL DEFAULT '{}', ancestry_complete boolean NOT NULL DEFAULT true,
  kind text NOT NULL, state text NOT NULL DEFAULT 'live', sam text NOT NULL DEFAULT '',
  attributes jsonb NOT NULL DEFAULT '{}',
  logon_hours bit(168), logon_hours_state text NOT NULL DEFAULT 'unrestricted'
    CHECK (logon_hours_state IN ('unrestricted','restricted','unknown_input_missing')),
  ` + cols + `,
  PRIMARY KEY (connection_id, object_guid));
` + idx + `
CREATE TABLE chg2 (
  connection_id uuid NOT NULL, object_guid uuid NOT NULL, nc_guid uuid, parent_guid uuid,
  ancestry uuid[] NOT NULL DEFAULT '{}', ancestry_complete boolean NOT NULL DEFAULT true,
  class text NOT NULL CHECK (class IN ('created','edited','moved','renamed','membership','credential','permissions','deleted')),
  attr_ids smallint[] NOT NULL DEFAULT '{}', attr_names text[] NOT NULL DEFAULT '{}',
  origin_at timestamptz, observed_at timestamptz NOT NULL, origin_known boolean NOT NULL DEFAULT true,
  members_added int NOT NULL DEFAULT 0, members_removed int NOT NULL DEFAULT 0);
CREATE INDEX chg2_obj ON chg2 (connection_id, object_guid);
CREATE TABLE noise2 (attr_id smallint NOT NULL, set_version smallint NOT NULL);
CREATE TABLE pol2 (
  policy_guid uuid NOT NULL PRIMARY KEY, connection_id uuid NOT NULL, nc_guid uuid NOT NULL, nc_head_guid uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('domain','pso','pso_unreadable')),
  reason text CHECK (reason IN ('permission_denied','container_absent','not_read')),
  min_length int, max_age int);
CREATE TABLE pso_targets2 (policy_guid uuid NOT NULL, target_guid uuid NOT NULL);
GRANT SELECT ON dir2, chg2, noise2, pol2, pso_targets2 TO activediq_app;`
}

var schema2 = func() reportsql.MapSchema {
	dir := map[string]reportsql.ColKind{
		"connection_id": reportsql.KindGUID, "object_guid": reportsql.KindGUID, "nc_guid": reportsql.KindGUID, "parent_guid": reportsql.KindGUID,
		"ancestry": reportsql.KindGUIDList, "ancestry_complete": reportsql.KindBool, "kind": reportsql.KindEnum, "state": reportsql.KindEnum,
		"sam": reportsql.KindText, "attributes": reportsql.KindJSON, "logon_hours": reportsql.KindOther, "logon_hours_state": reportsql.KindEnum,
		"spn_norm": reportsql.KindTextList,
	}
	for _, a := range dupAttrs {
		dir[a.id+"_norm"] = reportsql.KindText
	}
	return reportsql.MapSchema{
		"dir2": dir,
		"chg2": {
			"connection_id": reportsql.KindGUID, "object_guid": reportsql.KindGUID, "nc_guid": reportsql.KindGUID, "parent_guid": reportsql.KindGUID,
			"ancestry": reportsql.KindGUIDList, "ancestry_complete": reportsql.KindBool, "class": reportsql.KindEnum,
			"attr_ids": reportsql.KindOther, "attr_names": reportsql.KindTextList, "origin_at": reportsql.KindTime, "observed_at": reportsql.KindTime,
			"origin_known": reportsql.KindBool, "members_added": reportsql.KindInt, "members_removed": reportsql.KindInt,
		},
		"noise2": {"attr_id": reportsql.KindInt, "set_version": reportsql.KindInt},
		"pol2": {
			"policy_guid": reportsql.KindGUID, "connection_id": reportsql.KindGUID, "nc_guid": reportsql.KindGUID, "nc_head_guid": reportsql.KindGUID,
			"kind": reportsql.KindEnum, "reason": reportsql.KindEnum, "min_length": reportsql.KindInt, "max_age": reportsql.KindInt,
		},
		"pso_targets2": {"policy_guid": reportsql.KindGUID, "target_guid": reportsql.KindGUID},
	}
}()

func opts2() reportsql.Options { return reportsql.Options{Schema: schema2, SecretKey: secretKey} }

func dirAnchor(id report.AnchorID, mode report.AnchorMode, project ...report.Ident) report.Anchor {
	return report.Anchor{ID: id, Table: "dir2", Mode: mode, Project: project,
		Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}
}

func ge(col string, n int64) report.Expr {
	return report.Cmp{Column: report.ColumnID(col), Op: report.OpGe, Value: report.IntV(n)}
}

// dupDataset is USR-11/CMP-04's dataset: one derived count per attribute of the closed list, all over
// the `peers` FilterAnchor, so an out-of-scope twin does not exist for the fragment.
func dupDataset() report.Dataset {
	cols := []report.Column{
		{ID: "sam", Label: "SAM", Type: report.TypeText, Source: report.Attr{Col: "sam"}, Sortable: true, Default: true},
	}
	for _, a := range dupAttrs {
		cols = append(cols, report.Column{ID: report.ColumnID("dup_" + a.id), Label: a.key + " duplicates", Type: report.TypeInt, Count: true,
			Filter: []report.Op{report.OpGe, report.OpEq},
			Source: report.Derived{SQL: report.SQL(fmt.Sprintf(
				"CASE WHEN {t}.%[1]s_norm IS NULL THEN NULL ELSE (SELECT COUNT(*) FROM {rel.peers} WHERE {rel.peers}.%[1]s_norm = {t}.%[1]s_norm AND {rel.peers}.kind = {t}.kind) END", a.id))}})
	}
	cols = append(cols, report.Column{ID: "dup_spn", Label: "SPN duplicates", Type: report.TypeInt, Count: true, Filter: []report.Op{report.OpGe, report.OpEq},
		Source: report.Derived{SQL: report.SQL("CASE WHEN {t}.spn_norm IS NULL THEN NULL ELSE (SELECT COUNT(*) FROM {rel.peers} WHERE {rel.peers}.spn_norm && {t}.spn_norm AND {rel.peers}.object_guid <> {t}.object_guid) END")}})
	peers := []report.Ident{"object_guid", "kind", "spn_norm"}
	for _, a := range dupAttrs {
		peers = append(peers, report.Ident(a.id+"_norm"))
	}
	return report.Dataset{
		ID:        "second.dup",
		Base:      report.Relation{Table: "dir2", Where: report.SQL("{t}.kind IN ('user', 'computer') AND {t}.state = 'live'")},
		RowKey:    report.SQL("{t}.object_guid"),
		Anchors:   []report.Anchor{dirAnchor("t", report.RowAnchor, "object_guid"), dirAnchor("peers", report.FilterAnchor, peers...)},
		Columns:   cols,
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"dir2"},
	}
}

func dupDef() report.Definition {
	cols := []report.ColumnID{"sam"}
	presets := []report.Preset{{ID: "all"}}
	for _, a := range dupAttrs {
		c := report.ColumnID("dup_" + a.id)
		cols = append(cols, c)
		presets = append(presets, report.Preset{ID: "dup_" + a.id, Where: ge(string(c), 2)})
	}
	cols = append(cols, "dup_spn")
	presets = append(presets, report.Preset{ID: "dup_spn", Where: ge("dup_spn", 1)})
	return report.Definition{ID: "usr-90", Version: 1, Category: report.CategoryUsers, Title: "Duplicates", Dataset: "second.dup", Columns: cols, Presets: presets,
		Sort: []report.SortKey{{Column: "sam", Dir: report.Asc}}}
}

var logonStates = []report.EnumValue{{ID: "unrestricted", Label: "Unrestricted"}, {ID: "restricted", Label: "Restricted"}, {ID: report.UnknownInputMissing, Label: "Unknown"}}

// logonDataset is USR-07's: the two permitted_* columns read the bound mask {arg.hours}.
func logonDataset() report.Dataset {
	return report.Dataset{
		ID:      "second.logon",
		Base:    report.Relation{Table: "dir2", Where: report.SQL("{t}.kind = 'user' AND {t}.state = 'live'")},
		RowKey:  report.SQL("{t}.object_guid"),
		Anchors: []report.Anchor{dirAnchor("t", report.RowAnchor, "object_guid")},
		Args:    []report.Arg{{Name: "hours", Kind: report.ParamHourMask}},
		Columns: []report.Column{
			{ID: "sam", Label: "SAM", Type: report.TypeText, Source: report.Attr{Col: "sam"}, Sortable: true, Default: true},
			{ID: "logon_hours_state", Label: "Logon hours", Type: report.TypeEnum, Enum: logonStates, Source: report.Derived{SQL: report.SQL("{t}.logon_hours_state")},
				Filter: []report.Op{report.OpEq}},
			{ID: "permitted_all_in_window", Label: "All hours permitted", Type: report.TypeBool, UnknownWhen: "logon_hours_state", Filter: []report.Op{report.OpEq},
				Source: report.Derived{SQL: report.SQL("CASE WHEN {t}.logon_hours_state = 'unknown_input_missing' THEN NULL WHEN {t}.logon_hours IS NULL THEN true ELSE ({t}.logon_hours & {arg.hours}) = {arg.hours} END")}},
			{ID: "permitted_any_in_window", Label: "Any hour permitted", Type: report.TypeBool, UnknownWhen: "logon_hours_state", Filter: []report.Op{report.OpEq},
				Source: report.Derived{SQL: report.SQL("CASE WHEN {t}.logon_hours_state = 'unknown_input_missing' THEN NULL WHEN {t}.logon_hours IS NULL THEN true ELSE ({t}.logon_hours & {arg.hours}) <> CAST(0 AS bit(168)) END")}},
		},
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"dir2"},
	}
}

func logonDef() report.Definition {
	return report.Definition{ID: "usr-91", Version: 1, Category: report.CategoryUsers, Title: "Logon hours", Dataset: "second.logon",
		Columns: []report.ColumnID{"sam", "logon_hours_state", "permitted_all_in_window", "permitted_any_in_window"},
		Params:  []report.ParamSpec{{Name: "hours", Kind: report.ParamHourMask, Required: true}},
		Presets: []report.Preset{{ID: "all"}}, Sort: []report.SortKey{{Column: "sam", Dir: report.Asc}}}
}

// changesDataset is D10's: one row per object, change counts over the `chg` FilterAnchor, the noise set
// as RelInput noise_v1 (and, with v2, noise_v2 with its own _v2 columns). v1 columns never change.
func changesDataset(withV2 bool) report.Dataset {
	const v1 = "(SELECT COUNT(*) FROM {rel.chg} WHERE {rel.chg}.object_guid = {t}.object_guid AND %s AND COALESCE({rel.chg}.origin_at, {rel.chg}.observed_at) >= {now} - ({arg.days} * CAST('1 day' AS interval)))"
	const edit = "{rel.chg}.class IN ('created', 'edited', 'moved', 'renamed', 'membership') AND NOT ({rel.chg}.class = 'edited' AND {rel.chg}.attr_ids <@ ARRAY(SELECT attr_id FROM {rel.noise_%s}))"
	const noise = "{rel.chg}.class = 'edited' AND {rel.chg}.attr_ids <@ ARRAY(SELECT attr_id FROM {rel.noise_%s})"
	ds := report.Dataset{
		ID:     "second.changes",
		Base:   report.Relation{Table: "dir2", Where: report.SQL("{t}.kind = 'user' AND {t}.state IN ('live', 'deleted', 'purged')")},
		RowKey: report.SQL("{t}.object_guid"),
		Anchors: []report.Anchor{dirAnchor("t", report.RowAnchor, "object_guid"),
			{ID: "chg", Table: "chg2", Mode: report.FilterAnchor, Project: []report.Ident{"object_guid", "class", "attr_ids", "attr_names", "origin_at", "observed_at"},
				Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid", Ancestry: "ancestry", Complete: "ancestry_complete"}},
		Rels: []report.Rel{{ID: "noise_v1", Kind: report.RelInput, Table: "noise2", Project: []report.Ident{"attr_id"}, Where: report.SQL("set_version = 1")}},
		Args: []report.Arg{{Name: "days", Kind: report.ParamDays}},
		Columns: []report.Column{
			{ID: "sam", Label: "SAM", Type: report.TypeText, Source: report.Attr{Col: "sam"}, Sortable: true, Default: true},
			{ID: "state", Label: "State", Type: report.TypeEnum, Source: report.Attr{Col: "state"}, Filter: []report.Op{report.OpEq, report.OpIn},
				Enum: []report.EnumValue{{ID: "live", Label: "Live"}, {ID: "deleted", Label: "Deleted"}, {ID: "purged", Label: "Purged"}}},
			{ID: "edit_changes_in_period_v1", Label: "Edits", Type: report.TypeInt, Count: true, Filter: []report.Op{report.OpGe},
				Source: report.Derived{SQL: report.SQL(fmt.Sprintf(v1, fmt.Sprintf(edit, "v1")))}},
			{ID: "noise_changes_in_period_v1", Label: "Automatic updates", Type: report.TypeInt, Count: true, Filter: []report.Op{report.OpGe},
				Source: report.Derived{SQL: report.SQL(fmt.Sprintf(v1, fmt.Sprintf(noise, "v1")))}},
			{ID: "credential_changes_in_period", Label: "Credential changes", Type: report.TypeInt, Count: true, Filter: []report.Op{report.OpGe},
				Source: report.Derived{SQL: report.SQL(fmt.Sprintf(v1, "{rel.chg}.class = 'credential'"))}},
			{ID: "last_change_at_v1", Label: "Last change", Type: report.TypeTime,
				Source: report.Derived{SQL: report.SQL("(SELECT MAX(COALESCE({rel.chg}.origin_at, {rel.chg}.observed_at)) FROM {rel.chg} WHERE {rel.chg}.object_guid = {t}.object_guid AND " +
					fmt.Sprintf(edit, "v1") + " AND {rel.chg}.class <> 'deleted' AND COALESCE({rel.chg}.origin_at, {rel.chg}.observed_at) >= {now} - ({arg.days} * CAST('1 day' AS interval)))")}},
			{ID: "attrs_changed_v1", Label: "Attributes changed", Type: report.TypeTextList,
				Source: report.Derived{SQL: report.SQL("(SELECT {rel.chg}.attr_names FROM {rel.chg} WHERE {rel.chg}.object_guid = {t}.object_guid AND " + fmt.Sprintf(edit, "v1") +
					" ORDER BY COALESCE({rel.chg}.origin_at, {rel.chg}.observed_at) DESC LIMIT 1)")}},
			{ID: "deleted_observed_at", Label: "Deleted on or before", Type: report.TypeTime,
				Source: report.Derived{SQL: report.SQL("(SELECT MIN({rel.chg}.observed_at) FROM {rel.chg} WHERE {rel.chg}.object_guid = {t}.object_guid AND {rel.chg}.class = 'deleted')")}},
		},
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"dir2", "chg2", "noise2"},
	}
	if withV2 {
		ds.Rels = append(ds.Rels, report.Rel{ID: "noise_v2", Kind: report.RelInput, Table: "noise2", Project: []report.Ident{"attr_id"}, Where: report.SQL("set_version = 2")})
		ds.Columns = append(ds.Columns,
			report.Column{ID: "edit_changes_in_period_v2", Label: "Edits (v2)", Type: report.TypeInt, Count: true, Filter: []report.Op{report.OpGe},
				Source: report.Derived{SQL: report.SQL(fmt.Sprintf(v1, fmt.Sprintf(edit, "v2")))}},
			report.Column{ID: "noise_changes_in_period_v2", Label: "Automatic updates (v2)", Type: report.TypeInt, Count: true, Filter: []report.Op{report.OpGe},
				Source: report.Derived{SQL: report.SQL(fmt.Sprintf(v1, fmt.Sprintf(noise, "v2")))}})
	}
	return ds
}

func changesDef(withV2 bool) report.Definition {
	cols := []report.ColumnID{"sam", "state", "edit_changes_in_period_v1", "noise_changes_in_period_v1", "credential_changes_in_period", "last_change_at_v1", "attrs_changed_v1", "deleted_observed_at"}
	if withV2 {
		cols = append(cols, "edit_changes_in_period_v2", "noise_changes_in_period_v2")
	}
	return report.Definition{ID: "usr-92", Version: 1, Category: report.CategoryUsers, Title: "Changes", Dataset: "second.changes", Columns: cols,
		Params:  []report.ParamSpec{{Name: "days", Kind: report.ParamDays, Min: 1, Max: 3650, Default: ptr(report.DaysP(30))}},
		Presets: []report.Preset{{ID: "all"}}, Sort: []report.SortKey{{Column: "sam", Dir: report.Asc}}}
}

func ptr[T any](v T) *T { return &v }

// liveDataset is a dataset whose predicate lists only live objects (the 2a rule): deleted and purged
// objects must never appear in it, only in second.changes.
func liveDataset() report.Dataset {
	return report.Dataset{
		ID:        "second.live",
		Base:      report.Relation{Table: "dir2", Where: report.SQL("{t}.kind = 'user' AND {t}.state = 'live'")},
		RowKey:    report.SQL("{t}.object_guid"),
		Anchors:   []report.Anchor{dirAnchor("t", report.RowAnchor, "object_guid")},
		Columns:   []report.Column{{ID: "sam", Label: "SAM", Type: report.TypeText, Source: report.Attr{Col: "sam"}, Sortable: true, Default: true}},
		Freshness: report.FreshNCWatermark,
		Tables:    []string{"dir2"},
	}
}

func liveDef() report.Definition {
	return report.Definition{ID: "usr-93", Version: 1, Category: report.CategoryUsers, Title: "Live", Dataset: "second.live",
		Columns: []report.ColumnID{"sam"}, Presets: []report.Preset{{ID: "all"}}}
}

var vsEnum = []report.EnumValue{{ID: "stricter", Label: "Stricter"}, {ID: "same", Label: "Same"}, {ID: "weaker", Label: "Weaker"}, {ID: report.UnknownInputMissing, Label: "Unknown"}}

// policyDataset is D12's: one row per policy; the domain head `dom` is a joined RowAnchor, so a runner
// who cannot read the domain head has no policy rows.
func policyDataset() report.Dataset {
	const dom = "(SELECT MAX(%[1]s) FROM {rel.domrow} WHERE {rel.domrow}.nc_guid = {t}.nc_guid)"
	delta := func(col string, lowerIsStricter bool) report.Fragment {
		d := fmt.Sprintf(dom, "{rel.domrow}."+col)
		strict, weak := ">", "<"
		if lowerIsStricter {
			strict, weak = "<", ">"
		}
		return report.SQL(fmt.Sprintf("CASE WHEN {t}.%[1]s IS NULL OR %[2]s IS NULL THEN 'unknown_input_missing' WHEN {t}.%[1]s %[3]s %[2]s THEN 'stricter' WHEN {t}.%[1]s %[4]s %[2]s THEN 'weaker' ELSE 'same' END", col, d, strict, weak))
	}
	return report.Dataset{
		ID: "second.policy",
		Base: report.Relation{Table: "pol2", Joins: []report.RowJoin{{Anchor: "dom",
			On: report.SQL("{rel.dom}.object_guid = {t}.nc_head_guid AND {rel.dom}.connection_id = {t}.connection_id")}}},
		RowKey:  report.SQL("{t}.policy_guid"),
		Anchors: []report.Anchor{dirAnchor("dom", report.RowAnchor, "object_guid", "connection_id"), dirAnchor("tgt", report.FilterAnchor, "object_guid")},
		Rels: []report.Rel{
			{ID: "domrow", Kind: report.RelInput, Table: "pol2", Project: []report.Ident{"nc_guid", "min_length", "max_age"}, Where: report.SQL("kind = 'domain'")},
			{ID: "pso_applies", Kind: report.RelEdge, Table: "pso_targets2", Project: []report.Ident{"policy_guid", "target_guid"}},
		},
		Columns: []report.Column{
			{ID: "policy_guid", Label: "Policy", Type: report.TypeGUID, Source: report.Attr{Col: "policy_guid"}, Sortable: true, Default: true},
			{ID: "kind", Label: "Kind", Type: report.TypeEnum, Source: report.Attr{Col: "kind"}, Filter: []report.Op{report.OpEq},
				Enum: []report.EnumValue{{ID: "domain", Label: "Domain"}, {ID: "pso", Label: "PSO"}, {ID: "pso_unreadable", Label: "PSOs not readable"}}},
			{ID: "reason", Label: "Reason", Type: report.TypeEnum, Source: report.Attr{Col: "reason"},
				Enum: []report.EnumValue{{ID: "permission_denied", Label: "Permission denied"}, {ID: "container_absent", Label: "Container absent"}, {ID: "not_read", Label: "Not read"}}},
			{ID: "applies_to_count", Label: "Applies to (in your scope)", Type: report.TypeInt, Count: true,
				Source: report.Derived{SQL: report.SQL("(SELECT COUNT(*) FROM {rel.pso_applies} JOIN {rel.tgt} ON {rel.tgt}.object_guid = {rel.pso_applies}.target_guid WHERE {rel.pso_applies}.policy_guid = {t}.policy_guid)")}},
			{ID: "min_length_vs_domain", Label: "Minimum length vs domain", Type: report.TypeEnum, Enum: vsEnum, Source: report.Derived{SQL: delta("min_length", false)}},
			{ID: "max_age_vs_domain", Label: "Maximum age vs domain", Type: report.TypeEnum, Enum: vsEnum, Source: report.Derived{SQL: delta("max_age", true)}},
		},
		Freshness: report.FreshPolicyRead,
		Tables:    []string{"pol2", "dir2", "pso_targets2"},
	}
}

func policyDef() report.Definition {
	return report.Definition{ID: "pwd-90", Version: 1, Category: report.CategoryPasswords, Title: "Policies", Dataset: "second.policy",
		Columns: []report.ColumnID{"policy_guid", "kind", "reason", "applies_to_count", "min_length_vs_domain", "max_age_vs_domain"},
		Presets: []report.Preset{{ID: "all"}}, Sort: []report.SortKey{{Column: "policy_guid", Dir: report.Asc}}}
}
