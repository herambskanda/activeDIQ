package reportsql

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// CompileObjectHistory is the fourth statement family over the one scope renderer (M2a-F4 decision 1): the
// observed changes of one directory object, newest first, keyset paged. It draws the caller's ReadScope with
// the same planScope and scopePredicate as Compile, CompileSearch and CompileTree over the directory_objects
// anchor, so a change is only ever read through the object's current row (decision 3): an object outside the
// scope has no header row, hence no change row, and a count, a DN or an attribute name of it never leaves.
//
// The statement is a fixed template. A value is a bound parameter; an identifier was checked against the
// schema and quoted once (the changes and member-change tables and their columns are constants of this file,
// the object and member anchors come from NewObjectHistorySource). No code outside this package writes scope
// SQL for the history (fitness TestObjectHistory_NoHandWrittenScope).

// ObjectHistorySource names the two anchors of the template: obj (the object whose history is read) and mem
// (the members a group change added or removed, for the in-scope counts).
type ObjectHistorySource struct {
	objects, members *anchor
}

// MaxObjectHistoryLimit is the largest page.
const MaxObjectHistoryLimit = 100

// The columns of the template. They are checked in NewObjectHistorySource, so a rename in a migration fails
// at registration and never at run time.
var (
	historyChangeCols = map[string]ColKind{"tenant_id": KindGUID, "connection_id": KindGUID, "change_id": KindGUID, "object_guid": KindGUID,
		"change_kind": KindText, "attributes_changed": KindTextList, "dn": KindText, "observed_at": KindTime,
		"operation_id": KindGUID, "operation_principal": KindText}
	historyMemberCols = map[string]ColKind{"tenant_id": KindGUID, "connection_id": KindGUID, "change_id": KindGUID, "member_guid": KindGUID, "action": KindText}
	historyObjectCols = map[string]ColKind{"tenant_id": KindGUID, "kind": KindEnum, "state": KindEnum, "display_name": KindText,
		"sam_account_name": KindText, "rdn": KindText, "dn": KindText, "observed_at": KindTime}
)

// historyChangeKinds is the closed set of change kinds a filter may name (migration 0118).
var historyChangeKinds = []string{"created", "edited", "moved", "renamed", "deleted", "credential", "permissions", "unknown"}

// ValidObjectChangeKind reports whether k is a change kind a history filter may name.
func ValidObjectChangeKind(k string) bool { return slices.Contains(historyChangeKinds, k) }

// NewObjectHistorySource checks every identifier against the schema and quotes it once. Both anchors are over
// directory_objects.
func NewObjectHistorySource(sch Schema, objects, members report.Anchor) (ObjectHistorySource, error) {
	var s ObjectHistorySource
	for _, tc := range []struct {
		table string
		cols  map[string]ColKind
	}{{"directory_object_changes", historyChangeCols}, {"directory_object_member_changes", historyMemberCols}, {"directory_objects", historyObjectCols}} {
		for c, want := range tc.cols {
			k, ok := sch.Column(tc.table, c)
			if !ok || (k != want && !(want == KindText && k == KindEnum) && !(want == KindEnum && k == KindText)) {
				return s, fmt.Errorf("reportsql: object history: %s.%s missing or not %s", tc.table, c, want)
			}
		}
	}
	var err error
	if s.objects, err = buildAnchor(sch, objects); err != nil {
		return s, fmt.Errorf("reportsql: object history objects: %w", err)
	}
	if s.members, err = buildAnchor(sch, members); err != nil {
		return s, fmt.Errorf("reportsql: object history members: %w", err)
	}
	if objects.Table != "directory_objects" || members.Table != "directory_objects" {
		return ObjectHistorySource{}, fmt.Errorf("reportsql: object history anchors must be over directory_objects")
	}
	return s, nil
}

// ObjectHistoryAfter is the keyset position: the (observed_at, change_id) of the last row of the previous page.
// The caller signs it into the opaque cursor; this package treats it as plain values and binds both.
type ObjectHistoryAfter struct {
	ObservedAt time.Time
	Change     string // canonical GUID
}

// ObjectHistoryQuery is the typed input of one history statement.
type ObjectHistoryQuery struct {
	// Object is the object's GUID; Connection, when set, picks the object of that connection.
	Object, Connection string
	// ObjectKinds are the stored kinds the URL kind maps to (a kind mismatch finds no header).
	ObjectKinds []string
	// ChangeKinds is the type facet; empty means every kind.
	ChangeKinds []string
	// Text is the filter box, matched against attribute names and the shown DN (none for a narrower caller). Built with store.LikePattern.
	Text  *store.LikePattern
	After *ObjectHistoryAfter
	// Limit is the page size, 1..MaxObjectHistoryLimit; one more row is read to set More.
	Limit int
	Scope authz.ReadScope
}

// ObjectHistoryStatement is a compiled history statement. Its text and bound values are readable through the
// embedded Query (Statement, ScopeReasons) for tests; it is run by ExecObjectHistory.
type ObjectHistoryStatement struct {
	Query
	limit int
}

// CompileObjectHistory renders the statement.
func CompileObjectHistory(src ObjectHistorySource, q ObjectHistoryQuery) (ObjectHistoryStatement, error) {
	if src.objects == nil || src.members == nil || !validGUID(q.Object) || (q.Connection != "" && !validGUID(q.Connection)) ||
		len(q.ObjectKinds) == 0 || q.Limit < 1 || q.Limit > MaxObjectHistoryLimit || (q.After != nil && !validGUID(q.After.Change)) {
		return ObjectHistoryStatement{}, ErrInvalidQuery
	}
	for _, k := range q.ChangeKinds {
		if !slices.Contains(historyChangeKinds, k) {
			return ObjectHistoryStatement{}, ErrInvalidQuery
		}
	}
	b := &builder{idx: map[argKey]int{}}
	for _, r := range q.Scope.Reasons() {
		b.reason(string(r))
	}
	plan, err := b.planScope(q.Scope)
	if err != nil {
		return ObjectHistoryStatement{}, err
	}
	b.plan = plan
	o, m := src.objects, src.members
	const (
		T       = `"t"` // the aliases are quoted, as in Compile, so the scope text is byte-identical
		M       = `"mem"`
		changes = "public.directory_object_changes"
		mchg    = "public.directory_object_member_changes"
		objects = "public.directory_objects"
	)
	// hdr is the object under the scope: the one row every change is read through. A GUID live in two
	// connections gives two rows; the live, newest one is chosen and live_n tells the caller it was a choice.
	// dn_visible says the caller holds the object's whole naming context in every scope layer: only then may a
	// moved or renamed row show its stored DN or be matched by it (decision 10). The header's own DN is current.
	full := b.plan
	b.plan = full.domainWide()
	dnVisible := b.scopeSQL(o, T)
	b.plan = full
	rdnName := "substring(" + T + ".rdn from position('=' in " + T + ".rdn) + 1)"
	hdr := "SELECT " + T + "." + o.conn + " AS connection_id, " + T + "." + o.obj + " AS object_guid, " + T + ".kind AS kind, " + T + ".state AS state, " +
		"CASE WHEN " + T + ".kind IN ('user', 'inetorgperson') THEN COALESCE(NULLIF(" + T + ".display_name, ''), " + rdnName + ") ELSE " + rdnName + " END AS name, " +
		T + ".dn AS dn, " + dnVisible + " AS dn_visible, " + T + ".observed_at AS observed_at, " +
		"count(*) FILTER (WHERE " + T + ".state = 'live') OVER () AS live_n, " +
		"row_number() OVER (ORDER BY (" + T + ".state = 'live') DESC, " + T + ".observed_at DESC, " + T + "." + o.conn + ") AS rn " +
		"FROM " + objects + " " + T + " WHERE " + T + ".tenant_id = " + tenantExpr + " AND " + T + "." + o.obj + " = " + b.bind("uuid", q.Object)
	if q.Connection != "" {
		hdr += " AND " + T + "." + o.conn + " = " + b.bind("uuid", q.Connection)
	}
	hdr += " AND " + T + "." + o.nc + " IS NOT NULL AND " + T + ".state IN ('live', 'deleted') AND " + T + ".kind = ANY(" + b.bindList("text[]", q.ObjectKinds) + ")" +
		" AND (" + b.scopePredicate(o, T) + ")"

	// The change rows of that one object. The page is cut (LIMIT) before the member counts are computed.
	where := "c.tenant_id = " + tenantExpr + " AND c.connection_id = h.connection_id AND c.object_guid = h.object_guid"
	if len(q.ChangeKinds) > 0 {
		where += " AND c.change_kind = ANY(" + b.bindList("text[]", q.ChangeKinds) + ")"
	}
	shownDN := "CASE WHEN h.dn_visible AND c.change_kind IN ('moved', 'renamed') THEN c.dn END"
	if q.Text != nil {
		// Bound once per operand: SE2 accepts a LIKE only where the binder call carries the LikePattern itself.
		where += " AND (EXISTS (SELECT 1 FROM unnest(c.attributes_changed) AS an(n) WHERE an.n ILIKE " + b.bind("text", *q.Text) + ` ESCAPE '\')` +
			" OR (" + shownDN + ") ILIKE " + b.bind("text", *q.Text) + ` ESCAPE '\')`
	}
	if af := q.After; af != nil {
		where += " AND (c.observed_at, c.change_id) < (" + b.bind("timestamptz", af.ObservedAt.UTC()) + ", " + b.bind("uuid", af.Change) + ")"
	}
	sql := "WITH cand AS MATERIALIZED (" + hdr + "), hdr AS (SELECT * FROM cand WHERE rn = 1), " +
		"lim AS (SELECT c.change_id, c.change_kind, c.attributes_changed, c.observed_at, c.operation_principal, " + shownDN + " AS dn, c.connection_id " +
		"FROM hdr h CROSS JOIN LATERAL (SELECT * FROM " + changes + " c WHERE " + where +
		" ORDER BY c.observed_at DESC, c.change_id DESC LIMIT " + b.bind("int", q.Limit+1) + ") c), " +
		"page AS (SELECT l.*, mc.added, mc.removed, mc.added_scoped, mc.removed_scoped FROM lim l LEFT JOIN LATERAL (" +
		"SELECT count(*) FILTER (WHERE m.action = 'add') AS added, count(*) FILTER (WHERE m.action = 'remove') AS removed, " +
		"count(*) FILTER (WHERE m.action = 'add' AND " + b.scopeSQL(m, M) + ") AS added_scoped, " +
		"count(*) FILTER (WHERE m.action = 'remove' AND " + b.scopeSQL(m, M) + ") AS removed_scoped " +
		"FROM " + mchg + " m LEFT JOIN " + objects + " " + M + " ON " + M + ".tenant_id = " + tenantExpr + " AND " + M + "." + m.conn + " = m.connection_id AND " + M + "." + m.obj + " = m.member_guid " +
		"WHERE m.tenant_id = " + tenantExpr + " AND m.change_id = l.change_id) mc ON TRUE) " +
		"SELECT h.connection_id::text, h.object_guid::text, h.kind, h.state, h.name, h.dn, h.observed_at, h.live_n, " +
		"p.change_id::text, p.change_kind, p.attributes_changed, p.observed_at, p.operation_principal, p.dn, p.added, p.removed, p.added_scoped, p.removed_scoped " +
		"FROM hdr h LEFT JOIN page p ON TRUE ORDER BY p.observed_at DESC NULLS LAST, p.change_id DESC"
	return ObjectHistoryStatement{Query: Query{sql: CompiledSQL(sql), args: b.args, reasons: b.reasons}, limit: q.Limit}, nil
}

// ObjectHistoryHeader is the object the history is about, as its current row says.
type ObjectHistoryHeader struct {
	Connection, Object, Kind, State, Name, DN string
	ObservedAt                                time.Time
}

// ObjectHistoryItem is one observed change. MembersAdded and MembersRemoved count the members the caller may
// see; the OutOfScope counts say how many more there were. No member is named.
type ObjectHistoryItem struct {
	Change, Kind                       string
	Attributes                         []string
	ObservedAt                         time.Time
	Principal                          string // the stored operation principal; "" for a change made outside activeDIQ
	DN                                 string // moved and renamed rows of a caller holding the whole domain only
	MembersAdded                       int64
	MembersRemoved                     int64
	AddedOutOfScope, RemovedOutOfScope int64
}

// ObjectHistory is the answer of one statement.
type ObjectHistory struct {
	// Found is set when the object is live or deleted and in the caller's scope.
	Found     bool
	Header    ObjectHistoryHeader
	Ambiguous bool
	Items     []ObjectHistoryItem
	// More says older changes exist; Resume is the position to start the next page after.
	More         bool
	Resume       *ObjectHistoryAfter
	ScopeReasons []string
}

// ExecObjectHistory runs a compiled history statement in tx.
func ExecObjectHistory(ctx context.Context, tx store.Tx, st ObjectHistoryStatement) (ObjectHistory, error) {
	var res ObjectHistory
	if st.sql == "" || st.limit < 1 {
		return res, ErrInvalidQuery
	}
	rs, err := tx.Query(ctx, string(st.sql), append([]any{pgx.QueryExecModeExec}, st.args...)...)
	if err != nil {
		return res, wrapErr(ctx, err)
	}
	defer rs.Close()
	res.ScopeReasons = st.ScopeReasons()
	var items []ObjectHistoryItem
	for rs.Next() {
		var h ObjectHistoryHeader
		var liveN int64
		var ch, kind, principal, dn *string
		var attrs []string
		var at *time.Time
		var added, removed, addedS, removedS *int64
		if err := rs.Scan(&h.Connection, &h.Object, &h.Kind, &h.State, &h.Name, &h.DN, &h.ObservedAt, &liveN,
			&ch, &kind, &attrs, &at, &principal, &dn, &added, &removed, &addedS, &removedS); err != nil {
			return res, wrapErr(ctx, err)
		}
		res.Found, res.Header, res.Ambiguous = true, h, liveN > 1
		if ch == nil {
			continue
		}
		it := ObjectHistoryItem{Change: *ch, Kind: *kind, Attributes: attrs, ObservedAt: *at, Principal: deref(principal), DN: deref(dn)}
		if added != nil {
			it.MembersAdded, it.MembersRemoved = *addedS, *removedS
			it.AddedOutOfScope, it.RemovedOutOfScope = *added-*addedS, *removed-*removedS
		}
		items = append(items, it)
	}
	if err := rs.Err(); err != nil {
		return res, wrapErr(ctx, err)
	}
	if len(items) > st.limit {
		items = items[:st.limit]
		last := items[st.limit-1]
		res.More, res.Resume = true, &ObjectHistoryAfter{ObservedAt: last.ObservedAt, Change: last.Change}
	}
	res.Items = items
	return res, nil
}
