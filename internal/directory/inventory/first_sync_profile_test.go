package inventory_test

// T-2627 slice S3 (M2a-F2): where the time of a first sync goes inside the store, at a stated object count.
//
// It never runs in normal CI: without ADIQ_FIRST_SYNC_PROFILE_OBJECTS it skips before any container starts. It
// feeds Populate the way the sync engine does (batches of IngestBatchSize = 500 observations, one tenant
// transaction each, a connection with no completed pass yet) and times every statement Populate issues,
// grouped by the candidate it belongs to (see classify). The per-user connector read (candidate 5,
// sync/engine_pwchange.go) is not a store statement and is not measured here; that needs the Samba lab.
//
// Pass 1 runs with PostgreSQL's default JIT, pass 2 repeats the same load with store.DisableJIT in every
// transaction, so the JIT share is the difference. Pass 3 (children-first) sends objects before their
// parents, which is the order that makes repairCompleteness walk children.
//
// Knobs: ADIQ_FIRST_SYNC_PROFILE_OBJECTS (required), ADIQ_FIRST_SYNC_PROFILE_OUT (absolute path of the
// markdown file to write; default: log only). Pick one PostgreSQL version with ACTIVEDIQ_TEST_PG_VERSIONS.

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const profBatch = inventory.IngestBatchSize

// profCandidates are the statement groups, in report order.
var profCandidates = []string{
	"1 upsert (per object)",
	"2 repairCompleteness",
	"2b rewriteDescendants",
	"3 member/primary-group edges",
	"3b group dirty marks",
	"4 closure refresh (per batch)",
	"search keys",
	"other",
}

// classify names the candidate a statement belongs to, from its text.
func classify(sql string) string {
	switch {
	case strings.Contains(sql, "WITH RECURSIVE sub AS"):
		return profCandidates[1]
	case strings.Contains(sql, "INSERT INTO public.directory_objects"):
		return profCandidates[0]
	case strings.Contains(sql, "UPDATE public.directory_objects d SET") || strings.Contains(sql, "SELECT 1 FROM public.directory_objects d"):
		return profCandidates[2]
	case strings.Contains(sql, "INSERT INTO public.links") || strings.Contains(sql, "UPDATE public.links"):
		return profCandidates[3]
	case strings.HasPrefix(strings.TrimSpace(sql), "INSERT INTO public.inventory_group_closure_dirty"):
		return profCandidates[4]
	case strings.Contains(sql, "inventory_group_members") || strings.Contains(sql, "inventory_group_closure_dirty") ||
		strings.Contains(sql, "sid_text") || strings.Contains(sql, "WITH g AS MATERIALIZED") || strings.Contains(sql, "public.links l"):
		return profCandidates[5]
	case strings.Contains(sql, "inventory_search"):
		return profCandidates[6]
	}
	return profCandidates[7]
}

type profStat struct {
	n int
	d time.Duration
}

// profTx times every statement and adds it to by.
type profTx struct {
	store.Tx
	by map[string]*profStat
}

func (p profTx) add(sql string, d time.Duration) {
	k := classify(sql)
	s := p.by[k]
	if s == nil {
		s = &profStat{}
		p.by[k] = s
	}
	s.n++
	s.d += d
}

func (p profTx) Exec(ctx context.Context, sql string, args ...any) (store.CommandTag, error) {
	t0 := time.Now()
	tag, err := p.Tx.Exec(ctx, sql, args...)
	p.add(sql, time.Since(t0))
	return tag, err
}

func (p profTx) Query(ctx context.Context, sql string, args ...any) (store.Rows, error) {
	t0 := time.Now()
	r, err := p.Tx.Query(ctx, sql, args...)
	if err != nil {
		p.add(sql, time.Since(t0))
		return nil, err
	}
	return profRows{Rows: r, p: p, sql: sql, t0: t0}, nil
}

func (p profTx) QueryRow(ctx context.Context, sql string, args ...any) store.Row {
	return profRow{Row: p.Tx.QueryRow(ctx, sql, args...), p: p, sql: sql}
}

type profRows struct {
	store.Rows
	p   profTx
	sql string
	t0  time.Time
}

func (r profRows) Close() { r.Rows.Close(); r.p.add(r.sql, time.Since(r.t0)) }

type profRow struct {
	store.Row
	p   profTx
	sql string
}

func (r profRow) Scan(dest ...any) error {
	t0 := time.Now()
	err := r.Row.Scan(dest...)
	r.p.add(r.sql, time.Since(t0)) // QueryRow sends nothing until Scan, so the round trip is inside it
	return err
}

// profSeed builds n observations shaped like a customer domain: ~1% OUs (two levels), ~5% groups of 25 direct
// members each (every tenth nests an earlier group), the rest users, every user's primary group Domain Users.
// It returns the head, the OUs, the groups and the users separately so a caller picks the order.
func profSeed(n int) (head inventory.Observation, ous, groups, users []inventory.Observation) {
	const dom = "DC=example,DC=test"
	hd := hGUID(0xd0, 0)
	head = inventory.Observation{Object: inventory.GUID(hd), NC: inventory.GUID(hd), Kind: inventory.KindOther, Class: "domainDNS", State: inventory.ObjLive, DN: dom}
	nOU := max(n/100, 6)
	nGrp := max(n/20, 3)
	nUser := max(n-nOU-nGrp, 1)
	top := max(nOU/4, 2)
	type ou struct {
		guid, dn string
		chain    []inventory.GUID
	}
	var all []ou
	for i := 0; i < nOU; i++ {
		g := hGUID(0xd1, i+1)
		var o inventory.Observation
		if i < top {
			dn := fmt.Sprintf("OU=top%d,%s", i, dom)
			o = inventory.Observation{Object: inventory.GUID(g), NC: inventory.GUID(hd), Kind: inventory.KindOU, Class: "organizationalUnit", State: inventory.ObjLive,
				DN: dn, RDN: fmt.Sprintf("OU=top%d", i), Parent: inventory.GUID(hd), Ancestry: []inventory.GUID{inventory.GUID(hd)}}
			all = append(all, ou{g, dn, o.Ancestry})
		} else {
			p := all[i%top]
			dn := fmt.Sprintf("OU=sub%d,%s", i, p.dn)
			anc := append([]inventory.GUID{inventory.GUID(p.guid)}, p.chain...)
			o = inventory.Observation{Object: inventory.GUID(g), NC: inventory.GUID(hd), Kind: inventory.KindOU, Class: "organizationalUnit", State: inventory.ObjLive,
				DN: dn, RDN: fmt.Sprintf("OU=sub%d", i), Parent: inventory.GUID(p.guid), Ancestry: anc}
			all = append(all, ou{g, dn, anc})
		}
		ous = append(ous, o)
	}
	place := func(i int) ou { return all[i%len(all)] }
	du := hGUID(0xd2, 0) // Domain Users: the primary group of every user
	for i := 0; i < nGrp; i++ {
		g := hGUID(0xd2, i)
		p := place(i)
		o := inventory.Observation{Object: inventory.GUID(g), NC: inventory.GUID(hd), Kind: inventory.KindGroup, Class: "group", State: inventory.ObjLive,
			DN: fmt.Sprintf("CN=grp%d,%s", i, p.dn), RDN: fmt.Sprintf("CN=grp%d", i), SID: hSID(uint32(5000 + i)), SAMAccountName: fmt.Sprintf("grp%d", i),
			Parent: inventory.GUID(p.guid), Ancestry: append([]inventory.GUID{inventory.GUID(p.guid)}, p.chain...), MembersComplete: i > 0}
		if i > 0 {
			for m := 0; m < 25; m++ {
				o.Members = append(o.Members, inventory.GUID(hGUID(0xd3, (i*97+m*131)%nUser)))
			}
			if i%10 == 0 {
				o.Members = append(o.Members, inventory.GUID(hGUID(0xd2, i/10)))
			}
		}
		groups = append(groups, o)
	}
	for i := 0; i < nUser; i++ {
		p := place(i)
		sam := fmt.Sprintf("u%06d", i)
		users = append(users, inventory.Observation{Object: inventory.GUID(hGUID(0xd3, i)), NC: inventory.GUID(hd), Kind: inventory.KindUser, Class: "user", State: inventory.ObjLive,
			DN: fmt.Sprintf("CN=%s,%s", sam, p.dn), RDN: "CN=" + sam, SID: hSID(uint32(10000 + i)), SAMAccountName: sam, UserAccountControl: i64(uacNormal),
			InputsRead: 15, PwdLastSet: hBase, Parent: inventory.GUID(p.guid), Ancestry: append([]inventory.GUID{inventory.GUID(p.guid)}, p.chain...),
			PrimaryGroup: inventory.GUID(du), WhenCreated: hBase.Add(-24 * time.Hour)})
	}
	return head, ous, groups, users
}

type profRun struct {
	name       string
	objects    int
	total      time.Duration
	batches    []time.Duration
	by         map[string]*profStat
	inTx, wall time.Duration
}

func profPass(t *testing.T, s *storetest.Server, name string, n int, childrenFirst, jitOff bool) profRun {
	t.Helper()
	e := setup(t, s)
	head, ous, groups, users := profSeed(n)
	var seq []inventory.Observation
	if childrenFirst {
		rev := make([]inventory.Observation, len(ous)) // deepest OUs first, so every parent arrives after its children
		for i := range ous {
			rev[len(ous)-1-i] = ous[i]
		}
		seq = append(append(append(seq, users...), groups...), rev...)
	} else {
		seq = append(append(append(seq, ous...), groups...), users...)
	}
	r := profRun{name: name, objects: len(seq) + 1, by: map[string]*profStat{}}
	run := func(batch []inventory.Observation) time.Duration {
		t0 := time.Now()
		err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
			if jitOff {
				if err := store.DisableJIT(ctx, tx); err != nil {
					return err
				}
			}
			t1 := time.Now()
			_, err := pop.Populate(ctx, profTx{Tx: tx, by: r.by}, e.adA, hBase.Add(time.Hour), batch)
			r.inTx += time.Since(t1)
			return err
		})
		if err != nil {
			t.Fatalf("%s: populate: %v", name, err)
		}
		return time.Since(t0)
	}
	start := time.Now()
	run([]inventory.Observation{head})
	for lo := 0; lo < len(seq); lo += profBatch {
		r.batches = append(r.batches, run(seq[lo:min(lo+profBatch, len(seq))]))
	}
	r.total = time.Since(start)
	return r
}

func (r profRun) markdown() string {
	var b strings.Builder
	secs := r.total.Seconds()
	fmt.Fprintf(&b, "### %s\n\nobjects %d, seconds %.1f, rate %.1f objects/s, %d batches of %d.\n\n", r.name, r.objects, secs, float64(r.objects)/secs, len(r.batches), profBatch)
	fmt.Fprintf(&b, "| candidate | statements | seconds | share of Populate |\n| --- | ---: | ---: | ---: |\n")
	var sum time.Duration
	for _, k := range profCandidates {
		if s := r.by[k]; s != nil {
			sum += s.d
			fmt.Fprintf(&b, "| %s | %d | %.2f | %.0f%% |\n", k, s.n, s.d.Seconds(), 100*s.d.Seconds()/r.inTx.Seconds())
		}
	}
	gap := r.inTx - sum
	fmt.Fprintf(&b, "| Go work between statements (validate, key build) | | %.2f | %.0f%% |\n\n", gap.Seconds(), 100*gap.Seconds()/r.inTx.Seconds())
	fmt.Fprintf(&b, "Populate inside the transaction %.1f s of %.1f s total (the rest is begin/commit, set tenant, JIT setting).\n\n", r.inTx.Seconds(), secs)
	k := len(r.batches)
	if k > 0 {
		sorted := append([]time.Duration(nil), r.batches...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		fmt.Fprintf(&b, "Batch time (500 objects): first %.2f s, middle %.2f s, last %.2f s, median %.2f s, max %.2f s. A last batch much slower than the first means cost grows with table size.\n\n",
			r.batches[0].Seconds(), r.batches[k/2].Seconds(), r.batches[k-1].Seconds(), sorted[k/2].Seconds(), sorted[k-1].Seconds())
	}
	return b.String()
}

func TestProfileFirstSync(t *testing.T) {
	v := os.Getenv("ADIQ_FIRST_SYNC_PROFILE_OBJECTS")
	if v == "" {
		t.Skip("needs ADIQ_FIRST_SYNC_PROFILE_OBJECTS=5000 (T-2627 S3; run by hand under the Docker lock, see factory/demos/evidence/T-2627/first-sync-profile.md)")
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 100 {
		t.Fatalf("ADIQ_FIRST_SYNC_PROFILE_OBJECTS=%q: want a whole number of at least 100", v)
	}
	out := os.Getenv("ADIQ_FIRST_SYNC_PROFILE_OUT")
	if out != "" && !strings.HasPrefix(out, "/") {
		t.Fatalf("ADIQ_FIRST_SYNC_PROFILE_OUT must be an absolute path (the test runs in its package directory)")
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		var md strings.Builder
		fmt.Fprintf(&md, "## PostgreSQL %s, %d objects requested\n\n", s.Version, n)
		for _, p := range []struct {
			name          string
			childrenFirst bool
			jitOff        bool
		}{
			{"parents first, JIT default", false, false},
			{"parents first, JIT off in the transaction", false, true},
			{"children first, JIT default", true, false},
		} {
			r := profPass(t, s, p.name, n, p.childrenFirst, p.jitOff)
			t.Logf("%s: %d objects in %.1f s (%.1f/s)", p.name, r.objects, r.total.Seconds(), float64(r.objects)/r.total.Seconds())
			md.WriteString(r.markdown())
		}
		t.Log("\n" + md.String())
		if out != "" {
			f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString(md.String()); err != nil {
				t.Fatal(err)
			}
		}
	})
}
