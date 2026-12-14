package inventory

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"sort"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

// Both closure tables derive from the DM-17 links; neither is append-only (the closure is recomputed).
var _ = tablekind.Declare(tablekind.Table{Name: "public.inventory_group_members", Entity: "DM-17", Kind: tablekind.Directory})
var _ = tablekind.Declare(tablekind.Table{Name: "public.inventory_group_closure_dirty", Entity: "DM-17", Kind: tablekind.Directory})

// The effective-membership closure (reports spec §6.6, FR-15) is materialised in
// inventory_group_members (migration 0068) by RefreshClosure, which Populate calls at the end of every
// batch. It is derived only from the stored DM-17 links and the live group rows, never from a live
// LDAP walk. See the migration for what a row means.
//
// A re-read marks only groups whose links or rows changed, so it no longer rebuilds stored closure rows. A change
// to how the closure is computed (insertClosureSQL, the budgets, isPrivilegedGroupSID) must ship a migration that
// marks every live group dirty, and that one full refresh must fit the statement timeout.

const (
	// maxClosureDepth is the deepest member row the closure holds. Nesting beyond it is not followed:
	// the groups at the cap are flagged cut and the group_members dataset shows the finding. A refresh
	// never fails on depth: whoever can build a deep chain of groups must not be able to freeze the
	// inventory of the whole domain.
	maxClosureDepth = 128
	// closureChunk bounds the roots one INSERT carries, so a parameter stays small on a big domain.
	closureChunk = 200
	// closureChunkRows bounds the member rows one INSERT is estimated to produce, so no single statement
	// nears the store's statement timeout (30 s) at the declared budget. A root above it goes alone.
	closureChunkRows = 25_000

	// The closure row budget (breadth, as maxClosureDepth is the budget of depth). Without it, whoever can
	// write the member attribute of K groups (a group delegate, a managedBy owner, anyone who can create a
	// group) adds one big group to each and the closure grows to K x N rows; every later change to the big
	// group then rewrites all of them inside the sync transaction, under the connection's lock (security
	// review of T-0961: 50 one-value writes made 306,050 rows and 13-15 s per batch).
	//
	// A group's cost is estimated before anything is written: an upper bound of the rows it would hold, its
	// own member and primary-group links plus the bound of each group it holds, computed once per group over
	// the strongly connected components (estimates). A diamond (a group reachable by several paths) is
	// counted once per path, so it can only turn a group Unknown, never give it a wrong count. A group
	// whose estimate exceeds defaultRootRows, or what is left of defaultConnRows after the groups
	// admitted before it, is not expanded: it gets one over_budget marker row, its counts
	// read Unknown and group_members says so. The refresh succeeds.
	//
	// Which groups are expanded is a function of the current links alone (security review of T-0961: an
	// outcome that depended on history let someone fill the budget first and then blank Domain Admins'
	// membership at the moment they joined it). Every refresh decides over all live groups: well-known
	// privileged groups first, then smallest estimate first, then lowest GUID, so a container never displaces
	// the group it contains. A group already expanded is evicted to a marker when the new decision no longer
	// admits it; a group that was left out is expanded when it now fits. Groups the decision leaves as they
	// were keep their rows, so a refresh deletes and inserts at most the connection budget of rows. The
	// decision's work is O(groups + nesting edges): the reads (live groups, nesting edges, per-group link
	// counts) grow with the groups, not with the members, and no reach set is built to estimate (security
	// review 3 of T-0961: that cost K x W, 18 s and 9 GB per refresh at 16,000 attacker writes). Only a
	// group that is admitted and rewritten is walked, and its walk is bounded by its estimate.
	//
	// defaultRootRows holds a 200,000-user Domain Users (the largest group a customer domain has);
	// defaultConnRows holds it and BUILTIN\Users, which contains it, with room for the rest.
	defaultRootRows = 250_000
	defaultConnRows = 500_000
)

// closureBudget is the row budget in force; tests lower it through SetClosureBudget (export_test.go).
var closureBudget = budget{root: defaultRootRows, conn: defaultConnRows}

type budget struct{ root, conn int }

// RefreshClosure recomputes the closure rows of every group marked dirty and of every live group that
// contains one (directly or through nesting), then clears the marks. It runs in the caller's tenant
// transaction under the connection's writer lock. With nothing dirty it reads one row and returns.
func (Writer) RefreshClosure(ctx context.Context, tx store.Tx, connection ConnectionID) (int, error) {
	if _, ok := canon(string(connection)); !ok || string(connection) != lower(string(connection)) {
		return 0, ErrInvalid
	}
	if err := requireTenant(ctx, tx); err != nil {
		return 0, err
	}
	if err := lockConnection(ctx, tx, connection); err != nil {
		return 0, err
	}
	dirty, err := scanGUIDs(tx.Query(ctx, `SELECT group_guid::text FROM public.inventory_group_closure_dirty
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid`, string(connection)))
	if err != nil {
		return 0, writeErr("closure: dirty groups", err)
	}
	if len(dirty) == 0 {
		return 0, nil
	}
	// The decision about which groups are expanded is made over every live group of the connection, from the
	// current links alone, so it never depends on what an earlier refresh held (see defaultRootRows).
	universe, err := liveGroups(ctx, tx, connection)
	if err != nil {
		return 0, err
	}
	edges, err := nestingEdges(ctx, tx, connection)
	if err != nil {
		return 0, err
	}
	counts, err := memberCounts(ctx, tx, connection)
	if err != nil {
		return 0, err
	}
	// The dirty groups and every live group above them: their rows are stale.
	parents, err := scanGUIDs(tx.Query(ctx, `SELECT DISTINCT l.source_guid::text FROM public.links l
		JOIN public.directory_objects s ON s.tenant_id = l.tenant_id AND s.connection_id = l.connection_id AND s.object_guid = l.source_guid
		WHERE l.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND l.connection_id = $1::uuid
		AND l.target_guid = ANY($2::uuid[]) AND l.link_attr = 'member' AND l.state = 'active' AND s.kind = 'group' AND s.state = 'live'`,
		string(connection), dirty))
	if err != nil {
		return 0, writeErr("closure: affected groups", err)
	}
	affected := affectedGroups(dirty, parents, edges)
	marked, err := scanGUIDs(tx.Query(ctx, `SELECT group_guid::text FROM public.inventory_group_members
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND edge_kind = 'over_budget'`, string(connection)))
	if err != nil {
		return 0, writeErr("closure: markers", err)
	}
	admitted, over := splitByBudget(universe.guids, universe.privileged, edges, counts, closureBudget)
	// Rewrite only what changed: the affected groups, a group that was left out and now fits (it has just a
	// marker), and a group that was expanded and no longer fits (evicted: smaller or privileged groups
	// pre-empt it). Every other group's rows were decided on the same graph and stay.
	touched := map[string]bool{}
	for _, g := range affected {
		touched[g] = true
	}
	wasOver := map[string]bool{}
	for _, g := range marked {
		wasOver[g] = true
	}
	var roots []string
	for _, g := range admitted {
		if touched[g] || wasOver[g] {
			roots = append(roots, g)
			touched[g] = true
		}
	}
	var mark []string
	for _, g := range over {
		if touched[g] || !wasOver[g] {
			mark = append(mark, g)
			touched[g] = true
		}
	}
	rewrite := make([]string, 0, len(touched))
	for g := range touched {
		rewrite = append(rewrite, g)
	}
	sort.Strings(rewrite)
	// The rows these groups hold now. The new rows are upserted over them and only what the rewrite does not
	// produce is deleted afterwards: a row that stays is updated in place, which skips the foreign-key checks an
	// insert pays (T-1175: those were most of the 20-38 s a one-member change under a 127-deep chain took).
	stale := map[[2]string]struct{}{}
	existing, err := tx.Query(ctx, `SELECT group_guid::text, member_guid::text FROM public.inventory_group_members
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND group_guid = ANY($2::uuid[])`,
		string(connection), rewrite)
	if err != nil {
		return 0, writeErr("closure: current rows", err)
	}
	for existing.Next() {
		var k [2]string
		if err := existing.Scan(&k[0], &k[1]); err != nil {
			existing.Close()
			return 0, writeErr("closure: current rows", err)
		}
		stale[k] = struct{}{}
	}
	if err := existing.Err(); err != nil {
		return 0, writeErr("closure: current rows", err)
	}
	keep := func(rows guidRows) (int, error) {
		defer rows.Close()
		n := 0
		for rows.Next() {
			var k [2]string
			if err := rows.Scan(&k[0], &k[1]); err != nil {
				return n, err
			}
			delete(stale, k)
			n++
		}
		return n, rows.Err()
	}
	var chunk []reachRow
	var cuts []reachRow
	rows := 0
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		b, err := json.Marshal(chunk)
		if err != nil {
			return fmt.Errorf("inventory: closure: %w", err)
		}
		rs, err := tx.Query(ctx, insertClosureSQL, string(connection), string(b))
		if err != nil {
			return writeErr("closure insert", err)
		}
		n, err := keep(rs)
		if err != nil {
			return writeErr("closure insert", err)
		}
		rows += n
		if len(cuts) > 0 {
			cb, err := json.Marshal(cuts)
			if err != nil {
				return fmt.Errorf("inventory: closure: %w", err)
			}
			if _, err := tx.Exec(ctx, markCutSQL, string(connection), string(cb)); err != nil {
				return writeErr("closure cut", err)
			}
		}
		chunk, cuts = chunk[:0], cuts[:0]
		return nil
	}
	pending := 0
	for i, r := range roots {
		reach, cut := reachFrom(r, edges)
		chunk = append(chunk, reach...)
		cuts = append(cuts, cut...)
		for _, g := range reach {
			pending += counts[g.Grp]
		}
		if (i+1)%closureChunk == 0 || len(chunk) >= 20000 || pending >= closureChunkRows {
			pending = 0
			if err := flush(); err != nil {
				return 0, err
			}
		}
	}
	if err := flush(); err != nil {
		return 0, err
	}
	if len(mark) > 0 {
		rs, err := tx.Query(ctx, markOverBudgetSQL, string(connection), mark)
		if err != nil {
			return 0, writeErr("closure over budget", err)
		}
		n, err := keep(rs)
		if err != nil {
			return 0, writeErr("closure over budget", err)
		}
		rows += n
	}
	var gone [2][]string
	for k := range stale {
		gone[0], gone[1] = append(gone[0], k[0]), append(gone[1], k[1])
	}
	for lo := 0; lo < len(gone[0]); lo += 20000 {
		hi := min(lo+20000, len(gone[0]))
		if _, err := tx.Exec(ctx, `DELETE FROM public.inventory_group_members m
			USING unnest($2::uuid[], $3::uuid[]) AS d(g, mem)
			WHERE m.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND m.connection_id = $1::uuid
			AND m.group_guid = d.g AND m.member_guid = d.mem`, string(connection), gone[0][lo:hi], gone[1][lo:hi]); err != nil {
			return 0, writeErr("closure: clear", err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.inventory_group_closure_dirty
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND group_guid = ANY($2::uuid[])`,
		string(connection), dirty); err != nil {
		return 0, writeErr("closure: clear marks", err)
	}
	return rows, nil
}

// affectedGroups returns the dirty groups and every live group above them. The upward walk runs in Go over
// the nesting edges already read, not as a recursive SQL join: that join's plan on a connection nobody has
// ANALYZEd visited every link per level and every object per link (T-1175: 150 s for 127 levels over a
// 2,000-member group), so the plan, not the data, decided whether the batch failed. parents are the direct
// live parents of the dirty groups (a dirty group that is no longer a live group has no edge into it).
// Linear in groups + edges.
func affectedGroups(dirty, parents []string, edges map[string][]string) []string {
	up := map[string][]string{}
	for p, cs := range edges {
		for _, c := range cs {
			up[c] = append(up[c], p)
		}
	}
	seen := make(map[string]bool, len(dirty)+len(parents))
	var out, queue []string
	visit := func(g string) {
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
			queue = append(queue, g)
		}
	}
	for _, g := range dirty {
		visit(g)
	}
	for _, g := range parents {
		visit(g)
	}
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		for _, p := range up[g] {
			visit(p)
		}
	}
	sort.Strings(out)
	return out
}

// insertClosureSQL turns the groups each root reaches (root itself at depth 0) into member rows: every
// active member or primary-group link of a reached group is a member of the root. A member reachable
// several ways keeps its shortest path (then the lowest group GUID, then a member value over a
// primary-group edge). A link back to the root is the cycle finding.
const insertClosureSQL = `WITH fresh AS (
	SELECT DISTINCT ON (r.root, l.target_guid)
		r.root AS group_guid, l.target_guid AS member_guid,
		CASE WHEN l.target_guid = r.root THEN 'cycle'
		     WHEN r.depth > 0 THEN 'nested'
		     WHEN l.link_attr = 'primary_group' THEN 'primary_group'
		     ELSE 'direct' END AS edge_kind,
		r.depth + 1 AS depth,
		CASE WHEN r.depth > 0 THEN r.grp END AS parent_guid
	FROM jsonb_to_recordset($2::jsonb) AS r(root uuid, grp uuid, depth int)
	JOIN public.links l ON l.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND l.connection_id = $1::uuid
		AND l.source_guid = r.grp AND l.link_attr IN ('member', 'primary_group') AND l.state = 'active'
	ORDER BY r.root, l.target_guid, r.depth, r.grp, (l.link_attr = 'primary_group')
), written AS (
	INSERT INTO public.inventory_group_members AS m (tenant_id, connection_id, group_guid, member_guid, edge_kind, depth, parent_guid)
	SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, group_guid, member_guid, edge_kind, depth, parent_guid FROM fresh
	ON CONFLICT (tenant_id, connection_id, group_guid, member_guid) DO UPDATE
		SET edge_kind = EXCLUDED.edge_kind, depth = EXCLUDED.depth, parent_guid = EXCLUDED.parent_guid, cut = false
		WHERE (m.edge_kind, m.depth, m.parent_guid, m.cut) IS DISTINCT FROM (EXCLUDED.edge_kind, EXCLUDED.depth, EXCLUDED.parent_guid, false)
)
SELECT group_guid::text, member_guid::text FROM fresh`

// markOverBudgetSQL gives each group left unexpanded its one marker row (group = member).
const markOverBudgetSQL = `INSERT INTO public.inventory_group_members (tenant_id, connection_id, group_guid, member_guid, edge_kind, depth, parent_guid)
	SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, g, g, 'over_budget', 1, NULL
	FROM unnest($2::uuid[]) AS g
	ON CONFLICT (tenant_id, connection_id, group_guid, member_guid) DO UPDATE
		SET edge_kind = EXCLUDED.edge_kind, depth = EXCLUDED.depth, parent_guid = EXCLUDED.parent_guid, cut = false
	RETURNING group_guid::text, member_guid::text`

type liveSet struct {
	guids      []string
	privileged map[string]bool
}

// liveGroups lists the live groups of the connection and which of them are the well-known privileged ones:
// the domain-relative RIDs 512 (Domain Admins), 516 (Domain Controllers), 518, 519, 521 (Read-only Domain Controllers),
// 526 (Key Admins), 527 (Enterprise Key Admins; the last two write msDS-KeyCredentialLink) and BUILTIN 544 (Administrators) and 548-551
// (the operator groups). An attacker cannot create a group with such a SID.
func liveGroups(ctx context.Context, tx store.Tx, connection ConnectionID) (liveSet, error) {
	rows, err := tx.Query(ctx, `SELECT object_guid::text, sid_text
		FROM public.directory_objects
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND kind = 'group' AND state = 'live'`, string(connection))
	if err != nil {
		return liveSet{}, writeErr("closure: live groups", err)
	}
	defer rows.Close()
	out := liveSet{privileged: map[string]bool{}}
	for rows.Next() {
		var g string
		var sid *string
		if err := rows.Scan(&g, &sid); err != nil {
			return liveSet{}, writeErr("closure: live groups", err)
		}
		out.guids = append(out.guids, g)
		if sid != nil && isPrivilegedGroupSID(*sid) {
			out.privileged[g] = true
		}
	}
	if err := rows.Err(); err != nil {
		return liveSet{}, writeErr("closure: live groups", err)
	}
	return out, nil
}

// builtinPrivilegedSIDs are the BUILTIN groups Administrators (544) and the operator groups (548-551).
var builtinPrivilegedSIDs = map[string]bool{
	"S-1-5-32-544": true, "S-1-5-32-548": true, "S-1-5-32-549": true, "S-1-5-32-550": true, "S-1-5-32-551": true,
}

// privilegedRIDs are the domain-relative RIDs of the privileged groups (see liveGroups).
var privilegedRIDs = map[string]bool{"512": true, "516": true, "518": true, "519": true, "521": true, "526": true, "527": true}

// isPrivilegedGroupSID reports whether sid is S-1-5-21-<a>-<b>-<c>-<rid> with a privileged rid (exactly
// three all-digit sub-authorities, so S-1-5-21-1-2-3-5120 and S-1-5-21-1-2-3-51 do not qualify), or a
// privileged BUILTIN SID. Exact comparisons only; the test is in Go so no SQL pattern operator is needed.
func isPrivilegedGroupSID(sid string) bool {
	if builtinPrivilegedSIDs[sid] {
		return true
	}
	parts := strings.Split(sid, "-")
	if len(parts) != 8 || parts[0] != "S" || parts[1] != "1" || parts[2] != "5" || parts[3] != "21" {
		return false
	}
	for _, sub := range parts[4:7] {
		if sub == "" {
			return false
		}
		for i := 0; i < len(sub); i++ {
			if sub[i] < '0' || sub[i] > '9' {
				return false
			}
		}
	}
	return privilegedRIDs[parts[7]]
}

// memberCounts returns, per live group, its active member and primary-group links: the upper bound of the
// rows the group itself adds to a closure. One read of the groups' own links; never the members.
func memberCounts(ctx context.Context, tx store.Tx, connection ConnectionID) (map[string]int, error) {
	// Live groups are materialised first and the links semi-joined against them (same reason as nestingEdges, T-1704).
	rows, err := tx.Query(ctx, `WITH g AS MATERIALIZED (SELECT o.object_guid FROM public.directory_objects o
			WHERE o.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND o.connection_id = $1::uuid
			AND o.kind = 'group' AND o.state = 'live')
		SELECT l.source_guid::text, count(*) FROM public.links l
		WHERE l.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND l.connection_id = $1::uuid
		AND l.link_attr IN ('member', 'primary_group') AND l.state = 'active'
		AND l.source_guid IN (SELECT object_guid FROM g)
		GROUP BY l.source_guid`, string(connection))
	if err != nil {
		return nil, writeErr("closure: budget counts", err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var g string
		var n int
		if err := rows.Scan(&g, &n); err != nil {
			return nil, writeErr("closure: budget counts", err)
		}
		counts[g] = n
	}
	if err := rows.Err(); err != nil {
		return nil, writeErr("closure: budget counts", err)
	}
	return counts, nil
}

// splitByBudget decides which groups are expanded, from the graph alone. Each group's estimate is an upper
// bound of the rows it would hold (estimates). Groups are taken privileged first, then smallest estimate,
// then lowest GUID; one is admitted when its estimate is within the per-group limit and what is left of the
// connection budget. The result does not depend on the order of groups or on any earlier decision, and
// its work is O(groups + nesting edges): no group's reach set is built here.
func splitByBudget(groups []string, privileged map[string]bool, edges map[string][]string, counts map[string]int, b budget) (admitted, over []string) {
	type cand struct {
		root string
		est  int
		priv bool
	}
	est := estimates(groups, edges, counts, max(b.root, b.conn)+1)
	cands := make([]cand, 0, len(groups))
	for _, r := range groups {
		cands = append(cands, cand{r, est[r], privileged[r]})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].priv != cands[j].priv {
			return cands[i].priv
		}
		if cands[i].est != cands[j].est {
			return cands[i].est < cands[j].est
		}
		return cands[i].root < cands[j].root
	})
	remaining := b.conn
	for _, c := range cands {
		if c.est > b.root || c.est > remaining {
			over = append(over, c.root)
			continue
		}
		remaining -= c.est
		admitted = append(admitted, c.root)
	}
	return admitted, over
}

// estimates returns, per group, an upper bound of the member rows its closure would hold: the member and
// primary-group links of its own plus the bound of each group it holds directly, computed once per group
// over the strongly connected components of the nesting graph (a cycle is one component, counted once).
// Every group reached is counted at least once, so the bound is never below the exact sum of counts over
// the reach set; a group reachable by several paths (a diamond) is counted once per path, so the bound can
// be above it. That can only leave a group out (Unknown), never show a wrong number. Values saturate at
// limit, so a long chain of big groups cannot overflow. Iterative (Tarjan), because the nesting is
// attacker-deep, and linear in groups + edges, because it is attacker-wide: the work of the decision must
// not grow with chosen fan-out (security review of T-0961: 16,000 writes made a 18 s, 9 GB decision when
// each group's reach set was built).
func estimates(groups []string, edges map[string][]string, counts map[string]int, limit int) map[string]int {
	idx := make(map[string]int, len(groups))
	for i, g := range groups {
		idx[g] = i
	}
	n := len(groups)
	adj := make([][]int, n)
	for i, g := range groups {
		for _, c := range edges[g] {
			if j, ok := idx[c]; ok {
				adj[i] = append(adj[i], j)
			}
		}
	}
	sat := func(a, b int) int {
		if a >= limit || b >= limit || a+b >= limit {
			return limit
		}
		return a + b
	}
	// Tarjan, iterative. Components come out children first, which is the order the bound needs.
	const unvisited = -1
	index := make([]int, n)
	low := make([]int, n)
	comp := make([]int, n)
	onStack := make([]bool, n)
	for i := range index {
		index[i], comp[i] = unvisited, unvisited
	}
	var stack []int
	type frame struct{ v, next int }
	var call []frame
	var members [][]int // members[c] are the groups of component c
	next := 0
	for root := 0; root < n; root++ {
		if index[root] != unvisited {
			continue
		}
		call = append(call, frame{root, 0})
		index[root], low[root] = next, next
		next++
		stack = append(stack, root)
		onStack[root] = true
		for len(call) > 0 {
			f := &call[len(call)-1]
			v := f.v
			if f.next < len(adj[v]) {
				w := adj[v][f.next]
				f.next++
				if index[w] == unvisited {
					index[w], low[w] = next, next
					next++
					stack = append(stack, w)
					onStack[w] = true
					call = append(call, frame{w, 0})
				} else if onStack[w] {
					low[v] = min(low[v], index[w])
				}
				continue
			}
			if low[v] == index[v] {
				c := len(members)
				var ms []int
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					comp[w] = c
					ms = append(ms, w)
					if w == v {
						break
					}
				}
				members = append(members, ms)
			}
			call = call[:len(call)-1]
			if len(call) > 0 {
				p := call[len(call)-1].v
				low[p] = min(low[p], low[v])
			}
		}
	}
	bound := make([]int, len(members))
	lastSeen := make([]int, len(members)) // component c was already added to the one being summed
	for i := range lastSeen {
		lastSeen[i] = -1
	}
	for c, ms := range members {
		total := 0
		for _, v := range ms {
			total = sat(total, counts[groups[v]])
		}
		for _, v := range ms {
			for _, w := range adj[v] {
				if d := comp[w]; d != c && lastSeen[d] != c {
					lastSeen[d] = c
					total = sat(total, bound[d])
				}
			}
		}
		bound[c] = total
	}
	out := make(map[string]int, n)
	for i, g := range groups {
		out[g] = bound[comp[i]]
	}
	return out
}

// markCutSQL flags the member rows of groups the walk did not descend into (see maxClosureDepth), when
// such a group has members at all: an empty group at the cap hides nothing.
const markCutSQL = `UPDATE public.inventory_group_members m SET cut = true
	FROM jsonb_to_recordset($2::jsonb) AS c(root uuid, grp uuid)
	WHERE m.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND m.connection_id = $1::uuid
	AND m.group_guid = c.root AND m.member_guid = c.grp AND m.edge_kind = 'nested' AND m.depth = 128
	AND EXISTS (SELECT 1 FROM public.links l WHERE l.tenant_id = m.tenant_id AND l.connection_id = m.connection_id
		AND l.source_guid = c.grp AND l.link_attr IN ('member', 'primary_group') AND l.state = 'active')`

type reachRow struct {
	Root  string `json:"root"`
	Grp   string `json:"grp"`
	Depth int    `json:"depth"`
}

// nestingEdges returns, for every live group of the connection, its live group members:
// parent -> children, children sorted so that a walk is deterministic.
func nestingEdges(ctx context.Context, tx store.Tx, connection ConnectionID) (map[string][]string, error) {
	out := map[string][]string{}
	// The live groups are materialised first so the planner joins the links against that small set with a
	// hash semi-join. Joining directory_objects row by row per link let PG18, on freshly loaded tables
	// without statistics, choose a nested loop over every member link (T-1704).
	rows, err := tx.Query(ctx, `WITH g AS MATERIALIZED (SELECT o.object_guid FROM public.directory_objects o
			WHERE o.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND o.connection_id = $1::uuid
			AND o.kind = 'group' AND o.state = 'live')
		SELECT l.source_guid::text, l.target_guid::text FROM public.links l
		WHERE l.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND l.connection_id = $1::uuid
		AND l.link_attr = 'member' AND l.state = 'active'
		AND l.source_guid IN (SELECT object_guid FROM g) AND l.target_guid IN (SELECT object_guid FROM g)`, string(connection))
	if err != nil {
		return nil, writeErr("closure: nesting edges", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s, t string
		if err := rows.Scan(&s, &t); err != nil {
			return nil, writeErr("closure: nesting edges", err)
		}
		out[s] = append(out[s], t)
	}
	if err := rows.Err(); err != nil {
		return nil, writeErr("closure: nesting edges", err)
	}
	for _, c := range out {
		sort.Strings(c)
	}
	return out, nil
}

// reachFrom walks the nesting edges breadth first from root and returns every group it reaches,
// root first at depth 0. The path to a group is not stored per row: a member row keeps its holder (parent_guid) and the
// holder's own row keeps its own, so the path is rebuilt at read time (T-1176).
// A group at the depth cap is not descended into; it is returned in the second result (Root, Grp) so its
// member row is flagged. A group is visited once, so cycles end. Level by level and in GUID order, the parent of a group is the
// lowest-GUID group of the previous level that holds it, which makes the chain deterministic.
func reachFrom(root string, edges map[string][]string) (reached, cut []reachRow) {
	seen := map[string]bool{root: true}
	out := []reachRow{{Root: root, Grp: root, Depth: 0}}
	cutSeen := map[string]bool{}
	frontier := []string{root}
	for depth := 1; len(frontier) > 0; depth++ {
		var next []string
		for _, g := range frontier {
			for _, c := range edges[g] {
				if seen[c] {
					continue
				}
				if depth >= maxClosureDepth {
					if !cutSeen[c] {
						cutSeen[c] = true
						cut = append(cut, reachRow{Root: root, Grp: c, Depth: depth})
					}
					continue
				}
				seen[c] = true
				next = append(next, c)
				out = append(out, reachRow{Root: root, Grp: c, Depth: depth})
			}
		}
		sort.Strings(next)
		frontier = next
	}
	return out, cut
}

// guidRows is the part of pgx.Rows scanGUIDs reads. The SQL stays a constant at the call site
// (sqlconst), so the helper takes the rows, not the statement: scanGUIDs(tx.Query(ctx, `...`, args...)).
type guidRows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close()
}

func scanGUIDs(rows guidRows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
