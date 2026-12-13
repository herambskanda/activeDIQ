package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The AD Explorer reads (ADM-004, spec ad-explorer-read-api.md): the OU tree over reportsql.CompileTree,
// the only caller of it. Every result is trimmed to the caller's scope by the one renderer; hidden is
// absent. No result carries a DN, an ancestry or the GUID of an ancestor the scope does not admit.

// ErrExplorerNotFound is the one answer for a node the caller may not see or that does not exist.
var ErrExplorerNotFound = errors.New("inventory: explorer node not found")

// ExplorerExamine is W_e: the child rows one children request reads before the scope cut (spec §4).
const ExplorerExamine = reportsql.MaxTreeExamine

// maxExplorerCandidates bounds the connections one GUID is looked up in.
const maxExplorerCandidates = 16

// ExplorerEntry is one live AD object of the tree or the table.
type ExplorerEntry struct {
	Connection, Object string
	// Parent is the row's own parent; "" for a root and for a parent the scope does not admit.
	Parent              string
	Kind, ObjectClass   string
	Name                string
	IsContainer         bool
	HasChildren         bool // meaningful for a container only
	Tier0               bool
	SAMAccountName, UPN string
	Enabled             *bool
	WhenChanged         time.Time
}

// ExplorerPosition is where a children page continues. SortName is lower(rdn) of that row, which may be a
// row the scope hides: a caller must not let the client read it.
type ExplorerPosition struct {
	Leaf     bool
	SortName string
	Object   string
}

// ExplorerRootList is the answer of Roots.
type ExplorerRootList struct {
	Items []ExplorerEntry
	More  bool
	// Connections are the ones the scope reaches, narrowed to the one asked for and sorted. They only label
	// the freshness of the answer (ADR-0011 SE1: the caller of the port does not read the scope's list).
	Connections []ConnectionID
}

// ExplorerPathItem is one admitted live ancestor of a node.
type ExplorerPathItem struct{ Object, Name string }

// ExplorerNodeView is one node and the admitted path to it, root first.
type ExplorerNodeView struct {
	Node ExplorerEntry
	Path []ExplorerPathItem
	// Ambiguous: the GUID was live and admitted in more than one connection and the newest was chosen.
	Ambiguous bool
}

// ExplorerPage is one keyset page of children.
type ExplorerPage struct {
	Items []ExplorerEntry
	More  bool
	Next  *ExplorerPosition
}

// ExplorerPageRequest names one page of the children of Object in Connection (both canonical GUIDs, the
// connection the one Node answered).
type ExplorerPageRequest struct {
	Connection, Object string
	ContainersOnly     bool
	Limit              int
	After              *ExplorerPosition
}

// Explorer is the inventory's port to the tree.
type Explorer interface {
	// Roots answers the admitted containers with no admitted parent; connection "" is every connection.
	Roots(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, connection string) (ExplorerRootList, error)
	// Node answers one node; connection "" picks the newest admitted live row. ErrExplorerNotFound is every miss.
	Node(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, connection, object string) (ExplorerNodeView, error)
	// Children pages the admitted live children. A parent the scope does not admit has none, so a caller
	// that must tell "empty" from "not found" asks Node first.
	Children(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, req ExplorerPageRequest) (ExplorerPage, error)
	// SortName is lower(rdn) of a row, for a position too long to carry; ErrExplorerNotFound when gone.
	SortName(ctx context.Context, tx store.Tx, tid tenant.ID, connection, object string) (string, error)
}

// ExplorerReader implements Explorer over Postgres.
type ExplorerReader struct{ src reportsql.TreeSource }

var _ Explorer = (*ExplorerReader)(nil)

// NewExplorerReader compiles the tree source against the live schema.
func NewExplorerReader(sch reportsql.Schema) (*ExplorerReader, error) {
	src, err := reportsql.NewTreeSource(sch, report.Anchor{ID: "t", Table: "directory_objects", Mode: report.RowAnchor,
		Project: []report.Ident{"object_guid"}, Connection: "connection_id", NC: "nc_guid", Object: "object_guid", Parent: "parent_guid",
		Ancestry: "ancestry", Complete: "ancestry_complete"}, "kind", "object_class", "state", "rdn", "display_name")
	if err != nil {
		return nil, fmt.Errorf("inventory: explorer: %w", err)
	}
	return &ExplorerReader{src: src}, nil
}

func (r *ExplorerReader) run(ctx context.Context, tx store.Tx, q reportsql.TreeQuery) (reportsql.TreeResult, error) {
	cq, err := reportsql.CompileTree(r.src, q)
	if err != nil {
		return reportsql.TreeResult{}, fmt.Errorf("inventory: explorer: %w", err)
	}
	res, err := reportsql.ExecTree(ctx, tx, cq)
	if err != nil {
		return reportsql.TreeResult{}, fmt.Errorf("inventory: explorer: %w", err)
	}
	return res, nil
}

func (r *ExplorerReader) ready(ctx context.Context, tx store.Tx, tid tenant.ID) error {
	if r == nil {
		return ErrNotConfigured
	}
	return checkTenant(ctx, tx, tid)
}

// Roots implements Explorer.
func (r *ExplorerReader) Roots(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, connection string) (ExplorerRootList, error) {
	if err := r.ready(ctx, tx, tid); err != nil {
		return ExplorerRootList{}, err
	}
	res, err := r.run(ctx, tx, reportsql.TreeQuery{Op: reportsql.TreeRoots, Connection: connection, Scope: scope})
	if err != nil {
		return ExplorerRootList{}, err
	}
	items, err := r.entries(ctx, tx, tid, res.Rows)
	if err != nil {
		return ExplorerRootList{}, err
	}
	for i := range items {
		items[i].Parent = "" // a root never names a parent
	}
	return ExplorerRootList{Items: items, More: res.More, Connections: reachedConnections(scope, connection)}, nil
}

func reachedConnections(scope authz.ReadScope, connection string) []ConnectionID {
	var out []ConnectionID
	for _, id := range scope.Connections() {
		if c := ConnectionID(report.GUIDString(id)); connection == "" || string(c) == connection {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// Node implements Explorer. It runs the same number of statements for a hidden GUID and for one that does
// not exist, up to the number of connections a GUID is live in.
func (r *ExplorerReader) Node(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, connection, object string) (ExplorerNodeView, error) {
	var out ExplorerNodeView
	if err := r.ready(ctx, tx, tid); err != nil {
		return out, err
	}
	conns := []string{connection}
	if connection == "" {
		var err error
		if conns, err = r.candidates(ctx, tx, tid, object); err != nil {
			return out, err
		}
	}
	found := 0
	var node reportsql.TreeResult
	for _, c := range conns {
		res, err := r.run(ctx, tx, reportsql.TreeQuery{Op: reportsql.TreeNode, Connection: c, Object: object, Scope: scope})
		if err != nil {
			return out, err
		}
		if !res.Found {
			continue
		}
		if found++; found == 1 {
			node = res
		} else {
			break
		}
	}
	if found == 0 {
		return out, ErrExplorerNotFound
	}
	items, err := r.entries(ctx, tx, tid, node.Rows[:1])
	if err != nil {
		return out, err
	}
	out.Node, out.Ambiguous = items[0], found > 1
	for _, p := range node.Path {
		out.Path = append(out.Path, ExplorerPathItem{Object: p.Object, Name: explorerName(p.Rdn, p.DisplayName)})
	}
	return out, nil
}

// noConnection matches no row. A GUID with no live row is still looked up once, in it, so that a missing
// object costs what a hidden one costs.
const noConnection = "00000000-0000-0000-0000-000000000000"

func (r *ExplorerReader) candidates(ctx context.Context, tx store.Tx, tid tenant.ID, object string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT connection_id::text FROM public.directory_objects
		WHERE tenant_id = $1::uuid AND object_guid = $2::uuid AND state = 'live' AND nc_guid IS NOT NULL
		ORDER BY observed_at DESC, connection_id LIMIT $3`, tid.String(), object, maxExplorerCandidates)
	if err != nil {
		return nil, fmt.Errorf("inventory: explorer connections: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("inventory: explorer connections: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("inventory: explorer connections: %w", err)
	}
	if len(out) == 0 {
		out = []string{noConnection}
	}
	return out, nil
}

// Children implements Explorer.
func (r *ExplorerReader) Children(ctx context.Context, tx store.Tx, tid tenant.ID, scope authz.ReadScope, req ExplorerPageRequest) (ExplorerPage, error) {
	var out ExplorerPage
	if err := r.ready(ctx, tx, tid); err != nil {
		return out, err
	}
	q := reportsql.TreeQuery{Op: reportsql.TreeChildren, Connection: req.Connection, Object: req.Object, ContainersOnly: req.ContainersOnly,
		Limit: req.Limit, Examine: ExplorerExamine, Scope: scope}
	if a := req.After; a != nil {
		q.After = &reportsql.TreeAfter{Leaf: a.Leaf, Name: a.SortName, Object: a.Object}
	}
	res, err := r.run(ctx, tx, q)
	if err != nil {
		return out, err
	}
	if out.Items, err = r.entries(ctx, tx, tid, res.Rows); err != nil {
		return ExplorerPage{}, err
	}
	out.More = res.More
	if res.More && res.Resume != nil {
		out.Next = &ExplorerPosition{Leaf: res.Resume.Leaf, SortName: res.Resume.Name, Object: res.Resume.Object}
	}
	return out, nil
}

// SortName implements Explorer. It is for a position this reader produced and the caller authenticated; it
// checks no scope and its answer must not reach the client.
func (r *ExplorerReader) SortName(ctx context.Context, tx store.Tx, tid tenant.ID, connection, object string) (string, error) {
	if err := r.ready(ctx, tx, tid); err != nil {
		return "", err
	}
	var name string
	err := tx.QueryRow(ctx, `SELECT lower(rdn) COLLATE "C" FROM public.directory_objects
		WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND object_guid = $3::uuid`, tid.String(), connection, object).Scan(&name)
	if store.IsNoRows(err) {
		return "", ErrExplorerNotFound
	}
	if err != nil {
		return "", fmt.Errorf("inventory: explorer position: %w", err)
	}
	return name, nil
}

// entries adds the table columns to the rows the tree statement admitted, in one batched read of those rows
// only. A row that stopped being live in between keeps its tree columns and reads as tier0.
//
// Tier0 fails closed. The stored classifier keeps rows for tier0 objects only, and no row is never "not
// tier0" (migration 0110), so the one stored fact that says an object is not tier0 is a correlation whose own
// side was read as not tier0. Any active designation in the connection also keeps every object of it tier0,
// because membership of a designated group is not expanded here.
func (r *ExplorerReader) entries(ctx context.Context, tx store.Tx, tid tenant.ID, rows []reportsql.TreeNodeRow) ([]ExplorerEntry, error) {
	out := make([]ExplorerEntry, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	type key struct{ c, o string }
	at := make(map[key]int, len(rows))
	conns, objs := make([]string, len(rows)), make([]string, len(rows))
	for i, n := range rows {
		out[i] = ExplorerEntry{Connection: n.Connection, Object: n.Object, Parent: n.Parent, Kind: n.Kind, Name: explorerName(n.Rdn, n.DisplayName),
			IsContainer: !n.Leaf, HasChildren: n.HasChildren, Tier0: true}
		conns[i], objs[i] = n.Connection, n.Object
		at[key{n.Connection, n.Object}] = i
	}
	rs, err := tx.Query(ctx, `SELECT o.connection_id::text, o.object_guid::text, o.object_class, o.sam_account_name, o.upn, o.enabled, o.when_changed,
			(EXISTS (SELECT 1 FROM public.tier0_designations d
				WHERE d.tenant_id = o.tenant_id AND d.connection_id = o.connection_id AND d.removed_at IS NULL)
			 OR EXISTS (SELECT 1 FROM public.tier0_verdicts v
				WHERE v.tenant_id = o.tenant_id AND v.connection_id = o.connection_id AND v.object_guid = o.object_guid)
			 OR EXISTS (SELECT 1 FROM public.correlations c
				WHERE c.tenant_id = o.tenant_id AND c.state <> 'removed' AND c.ad_connection_id = o.connection_id AND c.ad_object_guid = o.object_guid AND c.ad_tier0)
			 OR NOT EXISTS (SELECT 1 FROM public.correlations c
				WHERE c.tenant_id = o.tenant_id AND c.state <> 'removed' AND c.ad_connection_id = o.connection_id AND c.ad_object_guid = o.object_guid
				AND c.facts_as_of IS NOT NULL AND c.ad_tier0 = false)) AS tier0
		FROM public.directory_objects o
		JOIN unnest($2::uuid[], $3::uuid[]) AS k (connection_id, object_guid)
		  ON o.connection_id = k.connection_id AND o.object_guid = k.object_guid
		WHERE o.tenant_id = $1::uuid AND o.state = 'live'`, tid.String(), conns, objs)
	if err != nil {
		return nil, fmt.Errorf("inventory: explorer columns: %w", err)
	}
	defer rs.Close()
	for rs.Next() {
		var c, o, class, sam, upn string
		var enabled *bool
		var changed *time.Time
		var tier0 bool
		if err := rs.Scan(&c, &o, &class, &sam, &upn, &enabled, &changed, &tier0); err != nil {
			return nil, fmt.Errorf("inventory: explorer columns: %w", err)
		}
		i, ok := at[key{c, o}]
		if !ok {
			continue
		}
		e := &out[i]
		e.ObjectClass, e.SAMAccountName, e.UPN, e.Enabled, e.Tier0 = class, sam, upn, enabled, tier0
		if changed != nil {
			e.WhenChanged = changed.UTC()
		}
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("inventory: explorer columns: %w", err)
	}
	return out, nil
}

// explorerName is the value of the stored RDN ("CN=Pat Example" is "Pat Example"), else the display name,
// else the value of the stored text's first RDN, else "". It is never a path, so the stored text itself is
// never answered.
func explorerName(rdn, display string) string {
	d, err := dn.Parse(rdn, dn.Strict)
	parsed := err == nil && d.Len() > 0
	if parsed && d.Len() == 1 {
		if v := d.RDNs()[0].Value(); v != "" {
			return v
		}
	}
	if display != "" || !parsed {
		return display
	}
	return d.RDNs()[0].Value()
}
