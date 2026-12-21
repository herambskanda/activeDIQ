package latency_test

// T-2627 slice S1: where the time of one universal search goes at 50,000 objects, under RLS, as the app role.
// It measures; it asserts nothing about the budget (TestSearchLatency50k does that), only that the status read
// does not scan directory_objects.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func TestSearchPlanProfile50k(t *testing.T) {
	v := os.Getenv("ACTIVEDIQ_SEARCH_LARGE_OBJECTS")
	if v == "" {
		t.Skip("needs ACTIVEDIQ_SEARCH_LARGE_OBJECTS=50000 (S1 profile: make search-profile is not defined; run by hand under the Docker lock)")
	}
	if n, _ := strconv.Atoi(v); n != 50000 {
		t.Fatalf("ACTIVEDIQ_SEARCH_LARGE_OBJECTS=%q: the profile is defined at exactly 50000 objects", v)
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		limitContainer(t, s)
		profile(t, s, 50000, inventory.DefaultSearchCeiling)
	})
}

func median(xs []float64) float64 {
	s := slices.Clone(xs)
	slices.Sort(s)
	return s[len(s)/2]
}

func profile(t *testing.T, s *storetest.Server, n, ceil int) {
	var out *os.File
	if dir := os.Getenv("ACTIVEDIQ_SEARCH_LARGE_OUT"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(dir, "search-profile-pg"+s.Version+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		out = f
		defer f.Close()
	}
	say := func(f string, a ...any) {
		line := fmt.Sprintf(f, a...)
		t.Log(line)
		if out != nil {
			fmt.Fprintln(out, line)
		}
	}
	seed := NewSeed(n)
	w := newWorld(t, s, seed)
	say("search profile · PostgreSQL %s · %d objects · ceiling W=%d · GOMAXPROCS=%d · host CPUs=%d · host load %s", s.Version, n, ceil, runtime.GOMAXPROCS(0), runtime.NumCPU(), loadAvg())
	say("seed written through inventory.Populator in %s", w.write(1000).Round(time.Millisecond))
	w.analyze() // the benchmark's own preparation: ANALYZE of the key and object tables, no VACUUM
	w.loadKeys()
	ctx := context.Background()
	if err := w.db.WithTenant(ctx, w.tid, func(ctx context.Context, tx store.Tx) error {
		rs, err := tx.Query(ctx, `SELECT relname, relpages, relallvisible, reltuples::bigint FROM pg_class WHERE relname = ANY($1) ORDER BY relname`,
			[]string{"inventory_search_keys", "inventory_search_trigrams", "inventory_search_trigrams_pkey", "directory_objects"})
		if err != nil {
			return err
		}
		defer rs.Close()
		say("\nrelation          pages  all-visible pages  reltuples (visibility map state after the benchmark's preparation)")
		for rs.Next() {
			var name string
			var pages, vis, tuples int64
			if err := rs.Scan(&name, &pages, &vis, &tuples); err != nil {
				return err
			}
			say("  %-34s %8d %10d %12d", name, pages, vis, tuples)
		}
		return rs.Err()
	}); err != nil {
		t.Fatal(err)
	}

	srv := w.newServer(ceil)
	classes := w.workload(25, ceil)
	sc := w.scopes()
	const k = 15
	statusPlans := 0
	defer func() {
		if statusPlans == 0 {
			t.Error("no status plan was read: the scan check above proved nothing")
		}
	}()
	for _, caller := range []string{"admin", "scoped"} {
		for _, c := range classes {
			if !slices.Contains([]string{"exact", "prefix", "fuzzy1", "nomatch"}, c.name) {
				continue
			}
			// Warm this class and caller, so the first query is not a cold cache.
			for i := 0; i < 5; i++ {
				srv.post(caller, c.texts[(k+i)%len(c.texts)], 0)
			}
			var hand, stmt, plan, jit, exec, post, inSearch, inMeta, inTx []float64
			timeouts := 0
			var first planFacts
			for i := 0; i < k; i++ {
				text := c.texts[i]
				code, body, d := srv.post(caller, text, 0)
				if code != 200 && !timedOut(code, body) {
					t.Fatalf("%s %s %q: status %d", caller, c.name, text, code)
				}
				// The handler's own steps, timed one by one in one tenant transaction (same order as search.Service):
				// the search statement, the metadata read, and what is left of the transaction (begin, tenant, commit).
				ts, tm, tt := w.components(srv, sc[caller], text)
				inSearch, inMeta, inTx = append(inSearch, ts), append(inMeta, tm), append(inTx, tt)
				f := w.explain(sc[caller], text, ceil)
				if i == 0 {
					first = f
				}
				// A timed-out 503 is not a latency sample: it is counted and left out of the handler median.
				if code != 200 {
					timeouts++
				} else {
					hand = append(hand, float64(d.Microseconds())/1000)
				}
				stmt = append(stmt, f.planMS+f.execTimeMS)
				plan = append(plan, f.planMS)
				exec = append(exec, f.execTimeMS)
				jit = append(jit, f.jitMS)
				post = append(post, f.postRows)
			}
			say("\n== %s / %s · %d queries · medians in ms", caller, c.name, k)
			if len(hand) == 0 {
				t.Fatalf("%s %s: every query timed out", caller, c.name)
			}
			say("timed-out 503 responses excluded from the handler median: %d of %d", timeouts, k)
			say("handler end to end %.1f · statement (planning + execution, EXPLAIN-instrumented) %.1f · handler minus statement %.1f", median(hand), median(stmt), median(hand)-median(stmt))
			say("handler steps in one transaction (JIT off) · Index.Search %.1f · SearchMetadata %.1f · transaction overhead %.1f", median(inSearch), median(inMeta), median(inTx))
			say("planning %.1f · execution %.1f · JIT %.1f · posting rows read %.0f", median(plan), median(exec), median(jit), median(post))
			say("first query %q: JIT functions %.0f · posting scan %q · heap fetches %.0f · seq scans %v · settings %v", c.texts[0], first.jitFuncs, first.postScan, first.postHeapFetches, first.seqScans, first.settings)
			say("  %-34s %-16s %-14s %9s %9s %8s %8s %8s", "node", "relation", "cte", "ms", "rows", "loops", "hit", "read")
			for _, nd := range first.nodes {
				if nd.ms < 0.5 && nd.relation == "" {
					continue
				}
				label := strings.TrimSpace(nd.typ + " " + nd.index)
				say("  %-34s %-16s %-14s %9.2f %9.0f %8.0f %8.0f %8.0f", label, strings.TrimPrefix(nd.relation, "inventory_search_"), nd.cte, nd.ms, nd.rows, nd.loops, nd.hit, nd.read)
			}
			for _, line := range w.explainStatus(srv, sc[caller], c.texts[0]) {
				say("  status> %s", line)
				// The status read names its rows, so it must reach them by index (T-2627 S2).
				if strings.Contains(line, "Seq Scan on directory_objects t ") {
					t.Errorf("%s / %s: the status read scans directory_objects: %s", caller, c.name, line)
				}
				if strings.Contains(line, "Execution Time") {
					statusPlans++
				}
			}
		}
	}
}

// components runs what the handler's transaction runs, step by step, and returns milliseconds for Index.Search,
// SearchMetadata, and the rest of the transaction (begin, tenant setting, commit). Freshness and the HTTP layer are
// outside it: what is left of the handler time is theirs.
func (w *world) components(srv *server, scope authz.ReadScope, text string) (search, meta, rest float64) {
	ctx := context.Background()
	t0 := time.Now()
	var ds, dm time.Duration
	if err := w.db.WithTenant(ctx, w.tid, func(ctx context.Context, tx store.Tx) error {
		a := time.Now()
		res, err := srv.ix.Search(ctx, tx, w.tid, reportsql.SearchScopes{"directory.read": scope}, inventory.SearchRequest{Text: text, GroupLimit: 5})
		ds = time.Since(a)
		if err != nil {
			return err
		}
		b := time.Now()
		_, err = srv.ix.SearchMetadata(ctx, tx, w.tid, scope, time.Now(), res.Hits)
		dm = time.Since(b)
		return err
	}); err != nil {
		w.t.Fatalf("components %q: %v", text, err)
	}
	total := time.Since(t0)
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	return ms(ds), ms(dm), ms(total - ds - dm)
}

// explainStatus is the EXPLAIN (ANALYZE, BUFFERS) text of the derived-state statement SearchMetadata runs for
// the user hits of text, as the app role with the tenant set and JIT off, as the handler runs it. Empty when
// the answer holds no user.
func (w *world) explainStatus(srv *server, scope authz.ReadScope, text string) []string {
	w.t.Helper()
	ctx := context.Background()
	var lines []string
	if err := w.db.WithTenant(ctx, w.tid, func(ctx context.Context, tx store.Tx) error {
		if err := store.DisableJIT(ctx, tx); err != nil {
			return err
		}
		res, err := srv.ix.Search(ctx, tx, w.tid, reportsql.SearchScopes{"directory.read": scope}, inventory.SearchRequest{Text: text, GroupLimit: 5})
		if err != nil {
			return err
		}
		sql, args, ok, err := srv.ix.SearchStatusStatement(scope, time.Now(), res.Hits)
		if err != nil || !ok {
			return err
		}
		lines = append(lines, "statement: "+strings.Join(strings.Fields(sql), " "))
		rs, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+sql, args...)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var l string
			if err := rs.Scan(&l); err != nil {
				return err
			}
			lines = append(lines, l)
		}
		return rs.Err()
	}); err != nil {
		w.t.Fatalf("explain status %q: %v", text, err)
	}
	return lines
}
