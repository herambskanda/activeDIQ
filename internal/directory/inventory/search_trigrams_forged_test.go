package inventory_test

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1386, threat TM-TB1-T8e: the runtime role holds INSERT and DELETE on inventory_search_trigrams (ADR-0011
// rule 5a: the SECURITY INVOKER triggers need them), so inside its own tenant it can write postings that name
// any key_id, including a key of another tenant. Isolation then rests on the m_fuzzy recheck: a correlated
// lookup of the key by (tenant_id, key_id) with an explicit k.tenant_id qual, under FORCE row security.

// forgedName is tenant B's name key: a comma-free but hostile text (punctuation, a hyphen, non-ASCII, a
// leading and trailing space that normalisation must remove), unlike anything in tenant A.
const forgedName = " Zebediah Quillfeather-Ångström "

func (e *env) seedTenantBNamed(t *testing.T, name string) (guid string) {
	t.Helper()
	o := sSrchUser(5, "zquill", name)
	o.Parent, o.Ancestry, o.NC = inventory.GUID(hGUID(9, 1)), []inventory.GUID{inventory.GUID(hGUID(9, 1))}, inventory.GUID(hGUID(9, 1))
	if err := e.tx(t, e.b, func(ctx context.Context, tx store.Tx) error {
		_, err := pop.Populate(ctx, tx, e.adB, hBase, []inventory.Observation{
			{Object: inventory.GUID(hGUID(9, 1)), NC: inventory.GUID(hGUID(9, 1)), Kind: inventory.KindOther, Class: "domainDNS", State: inventory.ObjLive}, o})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return string(o.Object)
}

// candidates is the candidate stage of m_fuzzy as the runtime role of tenant A runs it: the key_ids holding at
// least the threshold share of the query's trigrams in A's postings (same text as reportsql/search.go).
func (e *env) candidates(t *testing.T, fuzzy string) []string {
	t.Helper()
	var out []string
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		rs, err := tx.Query(ctx, `SELECT p.key_id::text FROM public.inventory_search_trigrams p WHERE p.tenant_id = $1::uuid
			AND p.trgm = ANY (public.show_trgm($2)) GROUP BY p.key_id
			HAVING count(*)::real / NULLIF(cardinality(public.show_trgm($2)), 0)::real >= $3::float8`, e.a.String(), fuzzy, store.TrigramThresholdValue(0.3))
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var s string
			if err := rs.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rs.Err()
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// fuzzyStageRows runs the m_fuzzy stage of the compiled search statement on its own, as the runtime role of
// tenant A, and returns the number of rows it yields.
func (e *env) fuzzyStageRows(t *testing.T, text string) (n int) {
	t.Helper()
	p, err := searchkey.Classify(text)
	if err != nil {
		t.Fatal(err)
	}
	cq, err := reportsql.CompileSearch(e.seSource(t), reportsql.SearchQuery{Exact: p.Exact, Prefix: p.Prefix, Fuzzy: p.Fuzzy, GroupLimit: 5, Ceiling: 100, Threshold: 0.3},
		reportsql.SearchScopes{"directory.read": e.scopeNC(e.adA)})
	if err != nil {
		t.Fatal(err)
	}
	sql, args := cq.Statement()
	end := strings.Index(sql, " ceil AS (")
	if end < 0 || !strings.Contains(sql[:end], "m_fuzzy AS MATERIALIZED (") {
		t.Fatalf("the statement has no m_fuzzy stage before ceil:\n%s", sql)
	}
	stage := strings.TrimSuffix(strings.TrimSpace(sql[:end]), ",") + " SELECT count(*) FROM m_fuzzy"
	// The stage binds the first parameters only (the later stages' are generated after it).
	used := 0
	for _, m := range regexp.MustCompile(`\$(\d+)`).FindAllStringSubmatch(stage, -1) {
		if k, _ := strconv.Atoi(m[1]); k > used {
			used = k
		}
	}
	args = args[:used]
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		restore, err := store.SetTrigramThreshold(ctx, tx, 0.3)
		if err != nil {
			return err
		}
		defer restore()
		return tx.QueryRow(ctx, stage, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func Test_search_forged_postings_never_surface_another_tenants_key(t *testing.T) {
	// "rls off" removes the policy from the key table (the NO FORCE window of a migration, taken further), so that
	// only the explicit k.tenant_id qual of the recheck stands between A's forged posting and B's key.
	for _, mode := range []string{"force rls", "key table without rls"} {
		t.Run(mode, func(t *testing.T) {
			storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
				e := setup(t, s)
				e.hStructure(t, e.adA)
				// Positive control: a fuzzy hit of A's own.
				if _, err := e.populate(t, e.adA, hBase, sSrchUser(1, "praman", "Priya Raman")); err != nil {
					t.Fatal(err)
				}
				bGUID := e.seedTenantBNamed(t, forgedName)
				bKeyID := e.ownerRun(t, e.b, `SELECT key_id::text FROM public.inventory_search_keys WHERE object_guid = $1::uuid AND key_kind = 1 ORDER BY length(key) DESC, key LIMIT 1`, bGUID)
				if len(bKeyID) != 1 {
					t.Fatalf("tenant B's name key: %v", bKeyID)
				}
				bKey := e.ownerRun(t, e.b, `SELECT key FROM public.inventory_search_keys WHERE key_id = $1::bigint`, bKeyID[0])[0]

				if mode != "force rls" {
					for _, stmt := range []string{`ALTER TABLE public.inventory_search_keys NO FORCE ROW LEVEL SECURITY`, `ALTER TABLE public.inventory_search_keys DISABLE ROW LEVEL SECURITY`} {
						if err := e.d.ExecOwner(context.Background(), stmt); err != nil {
							t.Fatal(err)
						}
					}
				}

				// The runtime role in A forges (A, t, K.key_id) for every t in show_trgm(K).
				if err := e.exec(e.a, `INSERT INTO public.inventory_search_trigrams (tenant_id, trgm, key_id)
					SELECT $1::uuid, g, $2::bigint FROM unnest(public.show_trgm($3)) g`, e.a.String(), bKeyID[0], bKey); err != nil {
					t.Fatalf("the runtime role must be able to forge within its tenant (rule 5a): %v", err)
				}

				sr := e.searcher(t)
				// The first form is the exact text; then a typo (third letter dropped) and a prefix.
				r := []rune(bKey)
				forms := map[string]string{
					"exact":  bKey,
					"typo":   string(append(append([]rune{}, r[:2]...), r[3:]...)),
					"prefix": string(r[:len(r)-6]),
				}
				for name, text := range forms {
					p, err := searchkey.Classify(text)
					if err != nil || p.Fuzzy == "" {
						t.Fatalf("%s %q: classify: %+v %v", name, text, p, err)
					}
					// The forged key_id is a candidate, so the recheck is what refuses it.
					if c := e.candidates(t, p.Fuzzy); !contains(c, bKeyID[0]) {
						t.Fatalf("%s %q: the forged key_id %s is not among A's fuzzy candidates %v: the recheck is not exercised", name, text, bKeyID[0], c)
					}
					// The recheck stage alone yields nothing: the later stages (the hits join has its own tenant qual
					// and the policy) would hide a leak of the recheck, so the stage is run by itself.
					if n := e.fuzzyStageRows(t, text); n != 0 {
						t.Errorf("%s %q: the m_fuzzy recheck returned %d rows from the forged postings: B's key is read by key_id alone", name, text, n)
					}
					res, err := e.search(t, sr, e.scopeNC(e.adA), inventory.SearchRequest{Text: text, GroupLimit: 50})
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if len(res.Hits) != 0 {
						t.Errorf("%s %q: A got hits %v from a forged posting (tenant B's key leaked)", name, text, searchGUIDs(res))
					}
					if contains(searchGUIDs(res), bGUID) {
						t.Errorf("%s %q: B's object surfaced in A", name, text)
					}
				}
				// Positive control: A's own fuzzy hit is still found with the forged postings in place.
				res, err := e.search(t, sr, e.scopeNC(e.adA), inventory.SearchRequest{Text: "Pryia Ramn", GroupLimit: 50})
				if err != nil {
					t.Fatal(err)
				}
				if got := searchGUIDs(res); len(got) != 1 || got[0] != hGUID(1, 1) {
					t.Errorf("positive control: want A's own %s, got %v", hGUID(1, 1), got)
				}
			})
		})
	}
}

// AC2: what the runtime role may not do to the postings. A posting for tenant B, an UPDATE and a TRUNCATE are
// refused, with the SQLSTATE asserted.
func Test_search_postings_refuse_cross_tenant_writes_and_update_truncate(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		if _, err := e.populate(t, e.adA, hBase, sSrchUser(1, "praman", "Priya Raman")); err != nil {
			t.Fatal(err)
		}
		before := e.ownerRun(t, e.a, `SELECT count(*)::text FROM public.inventory_search_trigrams`)[0]
		for _, c := range []struct{ name, sql, state string }{
			{"insert for tenant B", `INSERT INTO public.inventory_search_trigrams (tenant_id, trgm, key_id) VALUES ('` + e.b.String() + `', 'abc', 1)`, "42501"}, // RLS WITH CHECK
			{"update", `UPDATE public.inventory_search_trigrams SET key_id = key_id + 1`, "42501"},                                                               // no UPDATE privilege
			{"truncate", `TRUNCATE public.inventory_search_trigrams`, "42501"},                                                                                   // no TRUNCATE privilege
		} {
			err := e.exec(e.a, c.sql)
			if err == nil {
				t.Errorf("%s: accepted", c.name)
				continue
			}
			if got := store.SQLState(err); got != c.state {
				t.Errorf("%s: SQLSTATE %q, want %q: %v", c.name, got, c.state, err)
			}
		}
		if after := e.ownerRun(t, e.a, `SELECT count(*)::text FROM public.inventory_search_trigrams`)[0]; after != before {
			t.Errorf("postings changed from %s to %s", before, after)
		}
	})
}
