//go:build lab

package server

// T-1243: sync.full (Engine.FullCycle) end to end through the REAL connector over a real directory, compared
// with ground truth read by a separate LDAPS session: the object set, every object's parent and ancestry, the
// member edges of every group (ranged: GG-Big has 3,000 members, GG-Oracle-6000 has 6,000) and the primary-group
// edges, plus the account state of the disabled / expired / locked accounts and the DN of every hostile name.
// Samba target: TestLabFullCycleGroundTruthSamba (make lab-test-fullcycle). Windows target:
// fullcycle_winlab_test.go (tags lab,windowslab). Samba-vs-Windows split: ad-lab.md "FullCycle on the lab".
// A missing lab is a test FAILURE, never a skip. The expectations come from the directory, not from the engine.

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// fcTarget is one directory the oracle runs against.
type fcTarget struct {
	name string
	rig  func(*testing.T, *storetest.Server) *reportsRig
	sess func(*testing.T) *ad.Session // the ground-truth session, apart from the server's own
	// minBigGroup is the member count the lab's largest group must have for the ranged-retrieval case to count.
	minBigGroup int
}

type fcObj struct {
	dn       dn.DN
	key      string
	guid     string
	class    []string
	uac      int64
	hasUAC   bool
	expires  int64
	lockout  int64
	primary  int64
	rid      int64
	hasSID   bool
	members  []string
	isGroup  bool
	placeble bool
	orphan   bool // delivered, but a parent the subtree listing never returned: stored with ancestry_complete false
}

func dnKey(d dn.DN) string { return strings.ToLower(d.String()) }

func fcInt(e *ad.Entry, name string) int64 {
	v := e.Strings(name)
	if len(v) != 1 {
		return 0
	}
	n, _ := strconv.ParseInt(v[0], 10, 64)
	return n
}

// fcRead lists every object of the NC with its identity, and the full (ranged) member list of every group.
func fcRead(t *testing.T, sess *ad.Session) (base dn.DN, objs map[string]*fcObj) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	rd, err := sess.RootDSE(ctx)
	if err != nil {
		t.Fatalf("rootDSE: code %s", ad.CodeOf(err))
	}
	ref, err := dn.ParseObjectRef(rd.DefaultNamingContext)
	if err != nil {
		t.Fatal(err)
	}
	base, err = dn.Parse(rd.DefaultNamingContext, dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	objs = map[string]*fcObj{}
	err = sess.Search(ctx, ad.SearchRequest{Base: ref, Scope: ad.ScopeSubtree, Filter: presentClass(t),
		Attributes: []string{"objectGUID", "instanceType", "objectClass", "objectSid", "userAccountControl", "accountExpires", "lockoutTime", "primaryGroupID"}},
		func(e *ad.Entry) error {
			d, err := dn.Parse(e.DN, dn.Strict)
			if err != nil {
				return fmt.Errorf("DN %q: %w", e.DN, err)
			}
			o := &fcObj{dn: d, key: dnKey(d), class: e.Strings("objectClass")}
			if g, err := e.GUID(); err == nil && len(e.Raw("instanceType")) == 1 {
				o.guid = g.String()
			}
			if v, ok, _ := e.Int32("userAccountControl"); ok {
				o.uac, o.hasUAC = int64(v), true
			}
			o.expires, o.lockout, o.primary = fcInt(e, "accountExpires"), fcInt(e, "lockoutTime"), fcInt(e, "primaryGroupID")
			if s, err := e.SIDs("objectSid"); err == nil && len(s) == 1 {
				if r, ok := s[0].RID(); ok {
					o.rid, o.hasSID = int64(r), true
				}
			}
			for _, c := range o.class {
				o.isGroup = o.isGroup || strings.EqualFold(c, "group")
			}
			objs[o.key] = o
			return nil
		})
	if err != nil {
		t.Fatalf("enumerate: code %s", ad.CodeOf(err))
	}
	for _, o := range objs {
		if !o.isGroup || o.guid == "" {
			continue
		}
		e, err := sess.Read(ctx, dn.DNRef(o.dn), []string{"member"}, ad.ReadOptions{})
		if err != nil {
			t.Fatalf("read members of %s: code %s", o.dn, ad.CodeOf(err))
		}
		o.members = e.Strings("member")
	}
	return base, objs
}

// fcPlaceable marks what the connector delivers: an identity and a classification, under parents it can read.
// An entry whose parent the bound account cannot read is withheld, never given a guessed ancestry. An entry whose
// parent is readable by a direct read but absent from the subtree listing or listed without its identity (Samba's
// subtree search lists the MicrosoftDNS zone without objectGUID, its record nodes under it) is delivered with an incomplete ancestry: ancestry_complete false, out of
// every delegated scope (engine_types.go AncestryUnresolved).
func fcPlaceable(t *testing.T, sess *ad.Session, base dn.DN, objs map[string]*fcObj) {
	t.Helper()
	readable := map[string]bool{}
	direct := func(d dn.DN) bool {
		k := dnKey(d)
		if v, ok := readable[k]; ok {
			return v
		}
		e, err := sess.Read(context.Background(), dn.DNRef(d), []string{"objectGUID", "instanceType"}, ad.ReadOptions{})
		_, gerr := guidOf(e, err)
		readable[k] = err == nil && gerr == nil && len(e.Raw("instanceType")) == 1
		return readable[k]
	}
	// Delivered: an identity, and a parent the connector can read (it checks that parent only, not the chain above it).
	for _, o := range objs {
		o.placeble = o.guid != ""
		if p := o.dn.Parent(); o.placeble && p.Len() >= base.Len() {
			if q := objs[dnKey(p)]; q == nil || q.guid == "" {
				o.placeble = direct(p)
			}
		}
	}
	// Complete: every ancestor up to the head is itself delivered.
	for _, o := range objs {
		for p := o.dn.Parent(); o.placeble && p.Len() >= base.Len(); p = p.Parent() {
			if q := objs[dnKey(p)]; q == nil || !q.placeble {
				o.orphan = true
			}
		}
	}
}

func guidOf(e *ad.Entry, err error) (string, error) {
	if err != nil {
		return "", err
	}
	g, err := e.GUID()
	if err != nil {
		return "", err
	}
	return g.String(), nil
}

type dbObj struct {
	parent, state, dn string
	ancestry          []string
	enabled           *bool
	hasExpires        bool
	hasLockout        bool
	complete          bool
}

func fcDB(t *testing.T, r *reportsRig, cid inventory.ConnectionID) map[string]*dbObj {
	t.Helper()
	got := map[string]*dbObj{}
	err := r.db.WithTenant(r.ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT object_guid::text, COALESCE(parent_guid::text, ''), state, dn, array_to_string(ancestry, ','), enabled,
			account_expires IS NOT NULL, lockout_time IS NOT NULL, ancestry_complete FROM public.directory_objects WHERE connection_id = $1::uuid`, string(cid))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g, anc string
			o := &dbObj{}
			if err := rows.Scan(&g, &o.parent, &o.state, &o.dn, &anc, &o.enabled, &o.hasExpires, &o.hasLockout, &o.complete); err != nil {
				return err
			}
			if anc != "" {
				o.ancestry = strings.Split(anc, ",")
			}
			got[g] = o
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func fcLinks(t *testing.T, r *reportsRig, cid inventory.ConnectionID, attr string) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	err := r.db.WithTenant(r.ctx, r.tid, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT source_guid::text, target_guid::text FROM public.links
			WHERE connection_id = $1::uuid AND link_attr = $2 AND state = 'active'`, string(cid), attr)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s, g string
			if err := rows.Scan(&s, &g); err != nil {
				return err
			}
			if out[s] == nil {
				out[s] = map[string]bool{}
			}
			out[s][g] = true
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func diff(a, b map[string]bool) []string {
	var d []string
	for k := range a {
		if !b[k] {
			d = append(d, k)
		}
	}
	sort.Strings(d)
	if len(d) > 5 {
		d = d[:5]
	}
	return d
}

func runFullCycleOracle(t *testing.T, tg fcTarget) {
	t.Helper()
	gt := tg.sess(t)
	base, objs := fcRead(t, gt)
	fcPlaceable(t, gt, base, objs)
	byGUID := map[string]*fcObj{}
	var placeable int
	for _, o := range objs {
		if o.placeble {
			byGUID[o.guid] = o
			placeable++
		}
	}
	t.Logf("[%s] ground truth: %d entries, %d deliverable", tg.name, len(objs), placeable)

	// The seed must have teeth: a ranged group, hostile DNs, and the account states.
	var big, hostile, disabled, expired, locked, nonASCII int
	for _, o := range objs {
		if len(o.members) > big {
			big = len(o.members)
		}
		if strings.Contains(o.dn.String(), `\,`) || strings.Contains(o.dn.String(), `\+`) || strings.Contains(o.dn.String(), `\#`) {
			hostile++
		}
		for _, c := range o.dn.String() {
			if c > 127 {
				nonASCII++
				break
			}
		}
		disabled += b2i(o.hasUAC && o.uac&2 != 0)
		expired += b2i(o.expires != 0 && o.expires != 0x7FFFFFFFFFFFFFFF)
		locked += b2i(o.lockout > 0)
	}
	t.Logf("[%s] seed teeth: biggest group %d members, %d special-char DNs, %d non-ASCII DNs, %d disabled, %d expiry set, %d locked", tg.name, big, hostile, nonASCII, disabled, expired, locked)
	if big < tg.minBigGroup {
		t.Fatalf("the lab's largest group has %d members, want >= %d: the ranged-retrieval case is not seeded (make lab-rebuild)", big, tg.minBigGroup)
	}
	if hostile == 0 || nonASCII == 0 || disabled == 0 {
		t.Fatalf("the lab seed lacks hostile DNs / disabled accounts (%d/%d/%d)", hostile, nonASCII, disabled)
	}

	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := tg.rig(t, s)
		cid := r.activateAndSync()
		got := fcDB(t, r, cid)
		var live int
		for _, o := range got {
			if o.state == "live" {
				live++
			}
		}
		t.Logf("[%s] inventory: %d objects (%d live)", tg.name, len(got), live)

		// 1. object set.
		for g, o := range byGUID {
			if got[g] == nil {
				t.Errorf("object missing from inventory: %s (%s)", o.dn, g)
			}
		}
		for g, o := range got {
			if byGUID[g] == nil {
				t.Errorf("inventory holds an object the directory does not deliver: %s (%s)", o.dn, g)
			}
		}
		if len(got) != placeable {
			t.Errorf("object count: inventory %d, directory %d", len(got), placeable)
		}

		// 2. ancestry: the parent and the whole chain, nearest first, equal the DN's own path.
		var wantEdges, badAnc, badDN, badState, orphans int
		for g, o := range byGUID {
			row := got[g]
			if row == nil {
				continue
			}
			if o.orphan {
				orphans++
				wantEdges += len(row.ancestry) // whatever it keeps is not asserted, only that it is flagged incomplete
				if row.complete {
					t.Errorf("%s has a parent the listing did not return but ancestry_complete is true", o.dn)
				}
				continue
			}
			if !row.complete {
				t.Errorf("%s: ancestry_complete is false although every parent was delivered", o.dn)
			}
			var chain []string
			for p := o.dn.Parent(); p.Len() >= base.Len(); p = p.Parent() {
				chain = append(chain, objs[dnKey(p)].guid)
			}
			wantEdges += len(chain)
			wantParent := ""
			if len(chain) > 0 {
				wantParent = chain[0]
			}
			if row.parent != wantParent || strings.Join(row.ancestry, ",") != strings.Join(chain, ",") {
				if badAnc++; badAnc <= 5 {
					t.Errorf("ancestry of %s: parent %q ancestry %v, want parent %q ancestry %v", o.dn, row.parent, row.ancestry, wantParent, chain)
				}
			}
			// 3. the stored DN is the directory's, special characters and Unicode intact.
			if d, err := dn.Parse(row.dn, dn.Strict); err != nil || !dn.Equal(d, o.dn) {
				if badDN++; badDN <= 5 {
					t.Errorf("DN of %s stored as %q", o.dn, row.dn)
				}
			}
			// 4. account state of users and computers.
			if o.hasUAC {
				if row.enabled == nil || *row.enabled != (o.uac&2 == 0) {
					badState++
					t.Errorf("enabled of %s: inventory %v, userAccountControl %d", o.dn, row.enabled, o.uac)
				}
				if wantExp := o.expires != 0 && o.expires != 0x7FFFFFFFFFFFFFFF; row.hasExpires != wantExp {
					badState++
					t.Errorf("account expiry of %s: inventory set=%v, directory accountExpires=%d", o.dn, row.hasExpires, o.expires)
				}
				if row.hasLockout != (o.lockout > 0) {
					badState++
					t.Errorf("lockout of %s: inventory set=%v, directory lockoutTime=%d", o.dn, row.hasLockout, o.lockout)
				}
			}
		}
		anc := r.countAncestorEdges(t, cid)
		t.Logf("[%s] ancestry edges: inventory %d, directory %d (%d objects with an unlisted parent, ancestry_complete false); bad ancestry %d, bad DN %d, bad account state %d", tg.name, anc, wantEdges, orphans, badAnc, badDN, badState)
		if anc != wantEdges {
			t.Errorf("ancestor edge count: inventory %d, directory %d", anc, wantEdges)
		}

		// 5. member edges, group by group, from the ranged directory read; primary-group edges from primaryGroupID.
		members := fcLinks(t, r, cid, "member")
		wantMembers, gotMembers, checked := 0, 0, 0
		for g, o := range byGUID {
			if !o.isGroup {
				continue
			}
			want, dangling := map[string]bool{}, 0
			for _, m := range o.members {
				d, err := dn.Parse(m, dn.Strict)
				if err != nil {
					t.Errorf("member DN %q of %s: %v", m, o.dn, err)
					continue
				}
				if mo := objs[dnKey(d)]; mo != nil && mo.placeble {
					want[mo.guid] = true
				} else {
					dangling++ // a member the connector does not deliver (an FSP on Samba): the edge exists, the row does not
				}
			}
			have := members[g]
			// Every delivered member is an edge; every other edge names an object that is not delivered, one per such member value.
			extra := 0
			for m := range have {
				if !want[m] {
					if byGUID[m] != nil {
						t.Errorf("members of %s: inventory has a member the directory does not list: %s", o.dn, byGUID[m].dn)
					}
					extra++
				}
			}
			wantMembers += len(want) + dangling
			gotMembers += len(have)
			checked++
			if m := diff(want, have); len(m) > 0 || extra != dangling {
				t.Errorf("members of %s: inventory %d edges, directory %d delivered + %d undelivered; missing %v", o.dn, len(have), len(want), dangling, m)
			}
		}
		t.Logf("[%s] member edges over %d groups: inventory %d, directory %d (largest group %d)", tg.name, checked, gotMembers, wantMembers, big)

		ridGroup := map[int64]string{}
		for _, o := range byGUID {
			if o.isGroup && o.hasSID {
				ridGroup[o.rid] = o.guid
			}
		}
		primary := fcLinks(t, r, cid, "primary_group")
		var wantP, gotP int
		for g, o := range byGUID {
			if o.primary == 0 || !o.hasUAC {
				continue
			}
			pg := ridGroup[o.primary]
			if pg == "" {
				continue
			}
			wantP++
			if primary[pg][g] { // the edge is group -> user (DM-17.I2)
				gotP++
			} else {
				t.Errorf("primary group of %s (RID %d) is not an edge to %s", o.dn, o.primary, byGUID[pg].dn)
			}
		}
		t.Logf("[%s] primary-group edges: inventory %d of directory %d", tg.name, gotP, wantP)
	})
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *reportsRig) countAncestorEdges(t *testing.T, cid inventory.ConnectionID) int {
	t.Helper()
	return countRows(t, r.db, r.tid, r.ctx, `SELECT count(*) FROM public.inventory_ancestors WHERE connection_id = $1::uuid`, string(cid))
}

// presentClass is (objectClass=*), built with the safe filter builder.
func presentClass(t *testing.T) ldapfilter.Filter {
	t.Helper()
	an, err := ldapfilter.ParseAttrName("objectClass", ad.DefaultSchema())
	if err != nil {
		t.Fatal(err)
	}
	return ldapfilter.Present(an)
}

// Samba lab (make lab-up; make lab-test-fullcycle). GG-Big has 3,000 members, GG-Oracle-6000 has 6,000.
func TestLabFullCycleGroundTruthSamba(t *testing.T) {
	runFullCycleOracle(t, fcTarget{name: "samba", minBigGroup: 3000,
		rig: func(t *testing.T, s *storetest.Server) *reportsRig { return newReportsRig(t, s) },
		sess: func(t *testing.T) *ad.Session {
			le := testlab.Load(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			sess, err := ad.Open(ctx, ad.Config{Servers: []string{"localhost:" + le.Port}, RootCAs: le.Pool, PageSize: 500,
				Credential: ad.Credential{BindName: sambaLabBind, Password: secret.FromBytes([]byte(le.Values["LAB_SVC_PASSWORD"]))}})
			if err != nil {
				t.Fatalf("open ground-truth session: code %s", ad.CodeOf(err))
			}
			t.Cleanup(func() { _ = sess.Close() })
			return sess
		}})
}
