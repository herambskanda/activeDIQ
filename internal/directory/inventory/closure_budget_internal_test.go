package inventory

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"
	"time"
)

func Test_splitByBudget(t *testing.T) {
	// big (600) is contained by a1..a4; a_i holds one link of its own (to big), so est(a_i) = 1 + 600 rows +
	// 600 for the one Via element each of big's rows carries below a_i = 1,201 units
	edges := map[string][]string{"a1": {"big"}, "a2": {"big"}, "a3": {"big"}, "a4": {"big"}}
	counts := map[string]int{"big": 600, "a1": 1, "a2": 1, "a3": 1, "a4": 1}
	groups := []string{"a3", "a1", "big", "a4", "a2"}
	// a group's cost is rowUnit x rows + Via elements: big 4,800, a_i 8 x 601 + 600 = 5,408 each
	u := rowUnit
	b := budget{root: 6000, conn: 16000}
	adm, over := splitByBudget(groups, nil, edges, counts, b)
	slices.Sort(adm)
	slices.Sort(over)
	if !slices.Equal(adm, []string{"a1", "a2", "big"}) || !slices.Equal(over, []string{"a3", "a4"}) {
		t.Fatalf("admitted %v, over %v; want big, a1, a2 admitted and a3, a4 over (costs 4,800, 5,408, 5,408 fit 15,616 of 16,000)", adm, over)
	}
	for i := 0; i < 5; i++ {
		slices.Reverse(groups)
		groups = append(groups[1:], groups[0])
		adm2, over2 := splitByBudget(groups, nil, edges, counts, b)
		slices.Sort(adm2)
		slices.Sort(over2)
		if !slices.Equal(adm, adm2) || !slices.Equal(over, over2) {
			t.Fatalf("order %v changed the decision: %v / %v", groups, adm2, over2)
		}
	}
	// no room at all
	adm, over = splitByBudget(groups, nil, edges, counts, budget{root: 1000 * u, conn: 0})
	if len(adm) != 0 || len(over) != 5 {
		t.Errorf("with no budget: admitted %v, over %v", adm, over)
	}
	// the per-group limit
	adm, _ = splitByBudget(groups, nil, edges, counts, budget{root: 600 * u, conn: 100000 * u})
	if !slices.Equal(adm, []string{"big"}) {
		t.Errorf("with a per-group limit of 600 admitted %v, want only big", adm)
	}
	// a group that reaches itself is counted once
	loop := map[string][]string{"x": {"y"}, "y": {"x"}}
	adm, over = splitByBudget([]string{"x", "y"}, nil, loop, map[string]int{"x": 1, "y": 1}, budget{root: 4 * u, conn: 20 * u})
	if len(adm) != 2 || len(over) != 0 {
		t.Errorf("cycle: admitted %v, over %v", adm, over)
	}
}

// Displacement (security review of T-0961): small groups that fill the connection budget must not push out a
// privileged group, and a smaller group pre-empts a larger one however the larger got there.
func Test_splitByBudget_privileged_and_small_first(t *testing.T) {
	counts := map[string]int{"da": 3, "f1": 1, "f2": 1, "f3": 1, "big": 50}
	groups := []string{"f1", "f2", "f3", "big", "da"}
	// connection budget 4: without priority da (3) comes after the three fillers and is left out
	adm, over := splitByBudget(groups, nil, nil, counts, budget{root: 100 * rowUnit, conn: 4 * rowUnit})
	if slices.Contains(adm, "da") {
		t.Fatalf("test setup: expected da to lose to the fillers without priority, admitted %v", adm)
	}
	// privileged: da is decided first whatever else exists
	adm, over = splitByBudget(groups, map[string]bool{"da": true}, nil, counts, budget{root: 100 * rowUnit, conn: 4 * rowUnit})
	slices.Sort(adm)
	if !slices.Contains(adm, "da") || len(adm) != 2 || !slices.Contains(over, "big") {
		t.Errorf("privileged da: admitted %v, over %v; want da and one filler", adm, over)
	}
	// the decision is a function of the graph: the same groups in any order, same result
	adm2, _ := splitByBudget([]string{"da", "big", "f3", "f2", "f1"}, map[string]bool{"da": true}, nil, counts, budget{root: 100 * rowUnit, conn: 4 * rowUnit})
	slices.Sort(adm2)
	if !slices.Equal(adm, adm2) {
		t.Errorf("order changed the decision: %v vs %v", adm, adm2)
	}
}

// hubFan is the attack of security review 3 of T-0961: a hub group that holds w groups, and k groups that
// each hold the hub. Building each group's reach set made the decision cost k x w.
func hubFan(k, w int) (groups []string, edges map[string][]string, counts map[string]int) {
	edges, counts = map[string][]string{}, map[string]int{}
	for i := 0; i < w; i++ {
		leaf := fmt.Sprintf("leaf%05d", i)
		groups = append(groups, leaf)
		edges["hub"] = append(edges["hub"], leaf)
	}
	groups = append(groups, "hub")
	counts["hub"] = w
	for i := 0; i < k; i++ {
		g := fmt.Sprintf("top%05d", i)
		groups = append(groups, g)
		edges[g] = []string{"hub"}
		counts[g] = 1
	}
	return groups, edges, counts
}

// The decision's work must not grow with attacker-chosen fan-out. At the declared budget and 4,000 + 4,000
// groups (16,000 writes) it built 16 million reach rows: 18.6 s and 9.3 GB per refresh. Now it is linear,
// asserted on measured time and bytes allocated, not just logged.
func Test_splitByBudget_work_is_linear_in_the_graph(t *testing.T) {
	const k, w = 4000, 4000
	groups, edges, counts := hubFan(k, w)
	b := budget{root: defaultRootRows, conn: defaultConnRows}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	adm, over := splitByBudget(groups, nil, edges, counts, b)
	took := time.Since(start)
	runtime.ReadMemStats(&m1)
	alloc := m1.TotalAlloc - m0.TotalAlloc
	t.Logf("%d groups, %d edges: %v, %d MB allocated; admitted %d, over %d", len(groups), 2*k+w, took, alloc>>20, len(adm), len(over))
	if took > time.Second {
		t.Errorf("decision took %v at k = w = %d, want under 1 s (it was 18.6 s)", took, k)
	}
	if alloc > 64<<20 {
		t.Errorf("decision allocated %d MB at k = w = %d, want under 64 MB (it was 9.3 GB)", alloc>>20, k)
	}
	// Each top group is hub + itself = 4,001 rows, 8,001 units (the hub's rows sit one Via element deeper): 123 fit the 500,000-row connection budget after the
	// 4,000 leaves (0 rows each) and the hub (4,000). Nothing is left to chance: the rest read Unknown.
	if len(adm)+len(over) != len(groups) {
		t.Fatalf("admitted %d + over %d != %d groups", len(adm), len(over), len(groups))
	}
	if !slices.Contains(adm, "hub") || !slices.Contains(adm, "leaf00000") {
		t.Errorf("hub and leaves cost almost nothing and must be admitted")
	}
	tops := 0
	for _, g := range adm {
		if len(g) == 8 && g[:3] == "top" {
			tops++
		}
	}
	if want := (defaultConnRows - rowUnit*w) / (rowUnit*(w+1) + w); tops != want {
		t.Errorf("%d top groups admitted, want %d (the connection budget bounds what is written)", tops, want)
	}
}

// Diamonds are counted once per path: the bound is never below the exact reach count (so the row budget
// holds), and it is equal on a tree.
func Test_estimates_are_an_upper_bound_of_the_reach_set(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	for round := 0; round < 200; round++ {
		n := 2 + rng.IntN(25)
		var groups []string
		edges, counts := map[string][]string{}, map[string]int{}
		for i := 0; i < n; i++ {
			groups = append(groups, fmt.Sprintf("g%02d", i))
		}
		tree := round%4 == 0
		for _, g := range groups {
			counts[g] = rng.IntN(5)
			for _, c := range groups {
				if tree && c <= g { // a forest: edges only to a later group that has no other parent
					continue
				}
				if !tree && rng.IntN(n) > 1 {
					continue
				}
				if tree && !(rng.IntN(3) == 0) {
					continue
				}
				edges[g] = append(edges[g], c)
			}
			counts[g] += len(edges[g])
		}
		if tree { // keep each child under its first parent only
			parent := map[string]string{}
			for _, g := range groups {
				var keep []string
				for _, c := range edges[g] {
					if _, ok := parent[c]; !ok {
						parent[c] = g
						keep = append(keep, c)
					}
				}
				counts[g] -= len(edges[g]) - len(keep)
				edges[g] = keep
			}
		}
		got := estimates(groups, edges, counts, 1<<40)
		for _, g := range groups {
			reach, _ := reachFrom(g, edges)
			exact := 0 // cost units: a row is rowUnit + its Via length
			for _, r := range reach {
				exact += counts[r.Grp] * (rowUnit + r.Depth)
			}
			if got[g] < exact {
				t.Fatalf("round %d: %s bound %d below the exact %d", round, g, got[g], exact)
			}
			if tree && got[g] != exact {
				t.Fatalf("round %d (forest): %s bound %d, exact %d, want equal", round, g, got[g], exact)
			}
		}
	}
	// saturation: nothing overflows and nothing falls below the limit once it is reached
	groups := []string{"a", "b", "c"}
	got := estimates(groups, map[string][]string{"a": {"b"}, "b": {"c"}}, map[string]int{"a": 1 << 60, "b": 1 << 60, "c": 1 << 60}, 100)
	if got["a"] != 100 || got["b"] != 100 || got["c"] != 100 {
		t.Errorf("saturated bounds %v, want 100 each", got)
	}
}

// A diamond turns a group Unknown rather than giving it a wrong count: the exact reach of top is
// 2+1+1+100 = 104 rows, the bound counts the shared group once per path.
func Test_splitByBudget_diamond_turns_a_group_unknown(t *testing.T) {
	edges := map[string][]string{"top": {"l", "r"}, "l": {"shared"}, "r": {"shared"}}
	counts := map[string]int{"top": 2, "l": 1, "r": 1, "shared": 100}
	groups := []string{"top", "l", "r", "shared"}
	got := estimates(groups, edges, counts, 1<<40)
	if want := 2034; got["top"] != want { // 8 x 2 own + 2 x (W_l 908 + R_l 101), W_l = 8 + W_shared 800 + R_shared 100
		t.Errorf("bound of top = %d, want %d (shared counted once per path)", got["top"], want)
	}
	adm, over := splitByBudget(groups, nil, edges, counts, budget{root: 250 * rowUnit, conn: 1000 * rowUnit})
	slices.Sort(adm)
	if !slices.Equal(adm, []string{"l", "r", "shared"}) || !slices.Equal(over, []string{"top"}) {
		t.Errorf("admitted %v, over %v; want top left out (Unknown) and the rest listed", adm, over)
	}
	// and with room, the same group is listed with its exact rows (the bound only gates admission)
	adm, over = splitByBudget(groups, nil, edges, counts, budget{root: 700 * rowUnit, conn: 2000 * rowUnit})
	if len(over) != 0 || len(adm) != 4 {
		t.Errorf("with room: admitted %v, over %v", adm, over)
	}
}

// A deep chain is not recursion: 100,000 nested groups neither overflow the stack nor cost more than linear.
func Test_estimates_deep_chain(t *testing.T) {
	const n = 100_000
	groups := make([]string, n)
	edges, counts := map[string][]string{}, map[string]int{}
	for i := range groups {
		groups[i] = fmt.Sprintf("c%06d", i)
		counts[groups[i]] = 1
		if i+1 < n {
			edges[groups[i]] = []string{fmt.Sprintf("c%06d", i+1)}
		}
	}
	start := time.Now()
	got := estimates(groups, edges, counts, 1<<40)
	want := rowUnit*n + n*(n-1)/2 // the row at depth i costs rowUnit + i
	if got[groups[0]] != want || got[groups[n-1]] != rowUnit {
		t.Errorf("chain bounds %d and %d, want %d and %d", got[groups[0]], got[groups[n-1]], want, rowUnit)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("chain of %d took %v", n, took)
	}
}

// T-1176: the budget counts cost units (1 + Via length per row), so a deep chain over a big group cannot
// store more Via elements than the budget. 127 groups nested over one 2,000-member group hold ~254k rows,
// like a flat fan of 127 groups over it, but 16.6M Via elements (312 MB vs 59 MB measured).
func Test_budget_counts_via_elements_not_just_rows(t *testing.T) {
	const depth, members = 127, 2000
	deepEdges, flatEdges := map[string][]string{}, map[string][]string{}
	counts := map[string]int{"big": members}
	groups := []string{"big"}
	prev := "big"
	for i := 0; i < depth; i++ {
		g := fmt.Sprintf("g%03d", depth-i) // g127 holds big, g126 holds g127, ...
		groups = append(groups, g)
		counts[g] = 1
		deepEdges[g] = []string{prev}
		flatEdges[g] = []string{"big"}
		prev = g
	}
	b := budget{root: defaultRootRows, conn: defaultConnRows}
	stored := func(edges map[string][]string) (rows, viaElems int, over int) {
		adm, ov := splitByBudget(groups, nil, edges, counts, b)
		for _, root := range adm {
			reach, _ := reachFrom(root, edges)
			for _, r := range reach {
				rows += counts[r.Grp]
				viaElems += counts[r.Grp] * r.Depth // the stored path is the Via groups plus the group itself
			}
		}
		return rows, viaElems, len(ov)
	}
	fr, fv, fo := stored(flatEdges)
	dr, dv, do := stored(deepEdges)
	t.Logf("flat: %d rows, %d via elements, %d unknown; deep: %d rows, %d via elements, %d unknown", fr, fv, fo, dr, dv, do)
	const rowBytes, viaBytes = 210, 16 // secreview4 of T-0961: 59 MB / 260k flat rows; a uuid string element
	bytes := func(rows, via int) int { return rows*rowBytes + via*viaBytes }
	if rowUnit*fr+fv > b.conn {
		t.Errorf("flat case stores %d units, over the %d connection budget", rowUnit*fr+fv, b.conn)
	}
	if do == 0 {
		t.Errorf("the deep chain stores %d via elements; some groups must read Unknown", dv)
	}
	if units := rowUnit*dr + dv; units > b.conn {
		t.Errorf("deep case stores %d units, over the %d connection budget", units, b.conn)
	}
	if bytes(dr, dv) > 2*bytes(fr, fv) { // stored bytes, not rows: 5.3x on main
		t.Errorf("deep case %d bytes is over twice the flat case %d", bytes(dr, dv), bytes(fr, fv))
	}
}

// T-1176 security review F1: at the DEFAULT budget the declared pair still fits. A 200,000-user Domain
// Users nested in BUILTIN\Users (3 links of its own) leaves both expanded, as it did when the budget
// counted rows; BUILTIN\Users' members sit one Via element deeper, which the row weight must absorb.
func Test_default_budget_holds_domain_users_and_builtin_users(t *testing.T) {
	groups := []string{"builtin_users", "domain_users"}
	edges := map[string][]string{"builtin_users": {"domain_users"}}
	counts := map[string]int{"builtin_users": 3, "domain_users": 200_000}
	adm, over := splitByBudget(groups, nil, edges, counts, budget{root: defaultRootRows, conn: defaultConnRows})
	slices.Sort(adm)
	if !slices.Equal(adm, []string{"builtin_users", "domain_users"}) || len(over) != 0 {
		t.Fatalf("admitted %v, over %v; want both groups admitted at the default budget", adm, over)
	}
}

func Test_affectedGroups_walks_up_and_through_cycles(t *testing.T) {
	edges := map[string][]string{"b": {"a"}, "c": {"b"}, "a": {"c"}, "x": {"y"}}
	got := affectedGroups([]string{"a"}, []string{"gone-parent"}, edges)
	want := []string{"a", "b", "c", "gone-parent"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The review of T-0961 priced the attack at about 16,000 writes: k = w = 8,000 member values (the hub holds
// 8,000 groups, 8,000 groups hold the hub). The ceiling of TM-D32 is the same as at 4,000: 1 s and 64 MB for
// the decision step alone, before a row is written.
func Test_splitByBudget_work_at_16000_writes(t *testing.T) {
	const k, w = 8000, 8000
	groups, edges, counts := hubFan(k, w)
	b := budget{root: defaultRootRows, conn: defaultConnRows}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	adm, over := splitByBudget(groups, nil, edges, counts, b)
	took := time.Since(start)
	runtime.ReadMemStats(&m1)
	alloc := m1.TotalAlloc - m0.TotalAlloc
	t.Logf("%d writes, %d groups: %v, %d MB allocated; admitted %d, over %d", k+w, len(groups), took, alloc>>20, len(adm), len(over))
	if took > time.Second {
		t.Errorf("decision took %v at %d writes, want under 1 s", took, k+w)
	}
	if alloc > 64<<20 {
		t.Errorf("decision allocated %d MB at %d writes, want under 64 MB", alloc>>20, k+w)
	}
	if len(adm)+len(over) != len(groups) {
		t.Fatalf("admitted %d + over %d != %d groups", len(adm), len(over), len(groups))
	}
}

// Shape 3 of TM-F-AMPLIFY: a 128-deep chain and a ring of 4,000 groups (a cycle) are decided inside the
// same ceilings, and every group gets a verdict.
func Test_splitByBudget_work_on_deep_chain_and_cycle(t *testing.T) {
	var groups []string
	edges, counts := map[string][]string{}, map[string]int{}
	add := func(prefix string, n int, ring bool) {
		for i := 0; i < n; i++ {
			g := fmt.Sprintf("%s%05d", prefix, i)
			groups = append(groups, g)
			counts[g] = 1
			switch {
			case i+1 < n:
				edges[g] = []string{fmt.Sprintf("%s%05d", prefix, i+1)}
			case ring:
				edges[g] = []string{fmt.Sprintf("%s%05d", prefix, 0)}
			}
		}
	}
	add("chain", 128, false)
	add("ring", 4000, true)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	adm, over := splitByBudget(groups, nil, edges, counts, budget{root: defaultRootRows, conn: defaultConnRows})
	took := time.Since(start)
	runtime.ReadMemStats(&m1)
	if took > time.Second || m1.TotalAlloc-m0.TotalAlloc > 64<<20 {
		t.Errorf("chain + ring took %v and %d MB, want under 1 s and 64 MB", took, (m1.TotalAlloc-m0.TotalAlloc)>>20)
	}
	if len(adm)+len(over) != len(groups) {
		t.Errorf("admitted %d + over %d != %d groups", len(adm), len(over), len(groups))
	}
}
