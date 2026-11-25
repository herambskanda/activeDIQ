//go:build lab

package server

// T-1113 (spec reports-2a AC-23 pattern): the batch-7 grouping reports USR-12, USR-13, GRP-06 and CMP-04 are
// proven against a direct LDAP query of the Samba lab, not against the seeded store. The test creates one
// case per preset in its own OU (deleted when the test ends), syncs with the real sync.full job, runs every
// preset through the real reports router and compares the GUIDs of the rows with what the memberOf,
// primaryGroupID, manager and dNSHostName attributes say when read straight from the DC. The expected sets are
// computed over the whole domain, so the lab's own users take part in the comparison.
//
// Not compared, named in the ticket note: CMP-04's service principal name choice (not shipped: the sync keeps
// no SPN values yet). Whether Samba accepts two computers with one dNSHostName is checked by the test itself:
// if the DC refuses the duplicate the test fails loudly rather than comparing an empty set.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// gtObject is one directory object as the DC reports it.
type gtObject struct {
	guid, dn, sam string
	memberOf      []string
	primaryRID    int64
	manager       string
	dnsHostName   string
	rid           int64
}

func (g gtLDAP) objects(f ldapfilter.Filter) []gtObject {
	g.t.Helper()
	var out []gtObject
	err := g.sess.Search(context.Background(), ad.SearchRequest{Base: g.base, Scope: ad.ScopeSubtree, Filter: f,
		Attributes: []string{"objectGUID", "distinguishedName", "sAMAccountName", "memberOf", "primaryGroupID", "manager", "dNSHostName", "objectSid"}},
		func(e *ad.Entry) error {
			id, err := e.GUID()
			if err != nil {
				return err
			}
			o := gtObject{guid: strings.ToLower(id.String()), memberOf: e.Strings("memberOf")}
			if v := e.Strings("distinguishedName"); len(v) == 1 {
				o.dn = strings.ToLower(v[0])
			}
			if v := e.Strings("sAMAccountName"); len(v) == 1 {
				o.sam = v[0]
			}
			if v := e.Strings("primaryGroupID"); len(v) == 1 {
				o.primaryRID, _ = strconv.ParseInt(v[0], 10, 64)
			}
			if v := e.Strings("manager"); len(v) == 1 {
				o.manager = strings.ToLower(v[0])
			}
			if v := e.Strings("dNSHostName"); len(v) == 1 {
				o.dnsHostName = strings.ToLower(v[0])
			}
			for _, raw := range e.Raw("objectSid") { // the RID is the last sub-authority, little-endian
				if n := len(raw); n >= 4 {
					o.rid = int64(raw[n-4]) | int64(raw[n-3])<<8 | int64(raw[n-2])<<16 | int64(raw[n-1])<<24
				}
			}
			for i := range o.memberOf {
				o.memberOf[i] = strings.ToLower(o.memberOf[i])
			}
			out = append(out, o)
			return nil
		})
	if err != nil {
		g.t.Fatalf("ground-truth LDAP search: code %s", ad.CodeOf(err))
	}
	return out
}

func TestLabGroupingReportsMatchLDAPGroundTruth(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newReportsRig(t, s)
		le := r.le
		admin := labadmin.Dial(t, le.Port, le.Pool, "Administrator@"+labUPNSuffix, le.Values["LAB_ADMIN_PASSWORD"])
		cs := openCountSession(t, r.ctx, le, "")
		g := gtLDAP{t: t, sess: cs.s, base: cs.base}

		tag := fmt.Sprintf("t1113-%d", time.Now().UnixNano()%1_000_000)
		ou := admin.CreateOU(tag, labDom)
		mkUser := func(n string) string { return admin.CreateUser(tag+"-"+n, ou) }
		mkGroup := func(n string) string { return admin.CreateGroup(tag+"-"+n, ou) }
		_ = mkUser("only") // only Domain Users: no memberships at all
		uTwo, uOne := mkUser("two"), mkUser("one")
		uBoss, uTop, uCustom := mkUser("boss"), mkUser("top"), mkUser("custom")
		gA, gB, gNest, gPrimary := mkGroup("a"), mkGroup("b"), mkGroup("nest"), mkGroup("primary")
		admin.AddMemberDN(gA, uTwo)
		admin.AddMemberDN(gB, uTwo)
		admin.AddMemberDN(gA, uOne)
		admin.AddMemberDN(gNest, gA) // A is nested in Nest
		// a custom primary group: the user must be a member of the group first, then primaryGroupID is set to its RID
		admin.AddMemberDN(gPrimary, uCustom)
		var primaryRID string
		for _, o := range g.objects(ldapfilter.Eq(attr(t, "objectClass"), ldapfilter.String("group"))) {
			if o.dn == strings.ToLower(gPrimary) {
				primaryRID = strconv.FormatInt(o.rid, 10)
			}
		}
		if primaryRID == "" || primaryRID == "0" {
			t.Fatalf("no RID read for %s", gPrimary)
		}
		admin.ReplaceValues(uCustom, "primaryGroupID", primaryRID)
		admin.ReplaceValues(uTwo, "manager", uBoss)
		admin.ReplaceValues(uOne, "manager", uBoss)
		admin.ReplaceValues(uBoss, "manager", uTop)

		// Computers sharing a DNS host name (case differs: a DNS name is case-insensitive) and one alone.
		cA, cB, cSolo := admin.CreateComputer(tag+"-pca", ou), admin.CreateComputer(tag+"-pcb", ou), admin.CreateComputer(tag+"-pcs", ou)
		admin.ReplaceValuesOwned(cA, "dNSHostName", tag+"-dup.lab.activediq.test")
		admin.ReplaceValuesOwned(cB, "dNSHostName", strings.ToUpper(tag)+"-DUP.lab.activediq.test")
		admin.ReplaceValuesOwned(cSolo, "dNSHostName", tag+"-solo.lab.activediq.test")

		cid := r.activateAndSync()

		isUser := ldapfilter.And(ldapfilter.Eq(attr(t, "objectClass"), ldapfilter.String("user")),
			ldapfilter.Not(ldapfilter.Eq(attr(t, "objectClass"), ldapfilter.String("computer"))))
		users := g.objects(isUser)
		groups := g.objects(ldapfilter.Eq(attr(t, "objectClass"), ldapfilter.String("group")))
		groupByRID, groupByDN := map[int64]string{}, map[string]gtObject{}
		for _, gr := range groups {
			groupByRID[gr.rid], groupByDN[gr.dn] = gr.dn, gr
		}
		// the groups a user is a member of: explicit memberOf, plus the primary group when withPrimary, plus
		// every group above those when nested (the groups' own memberOf, walked with a visited set)
		groupsOf := func(u gtObject, withPrimary, nested bool) map[string]bool {
			set := map[string]bool{}
			var add func(string)
			add = func(dn string) {
				if set[dn] {
					return
				}
				set[dn] = true
				if nested {
					for _, up := range groupByDN[dn].memberOf {
						add(up)
					}
				}
			}
			for _, dn := range u.memberOf {
				add(dn)
			}
			if p, ok := groupByRID[u.primaryRID]; ok {
				if withPrimary {
					add(p)
				} else {
					delete(set, p) // the primary group is left out even when the user is also an explicit member
				}
			}
			return set
		}
		pick := func(keep func(gtObject) bool) map[string]struct{} {
			out := map[string]struct{}{}
			for _, u := range users {
				if keep(u) {
					out[u.guid] = struct{}{}
				}
			}
			return out
		}
		managed := map[string]bool{}
		for _, u := range users {
			if u.manager != "" {
				managed[u.manager] = true
			}
		}
		domainUsers := groupByRID[513]
		truths := map[string]map[string]struct{}{
			"usr-12/all_managers":  pick(func(u gtObject) bool { return managed[u.dn] }),
			"usr-13/more_than_one": pick(func(u gtObject) bool { return len(groupsOf(u, false, false)) >= 2 }),
			"usr-13/with_primary":  pick(func(u gtObject) bool { return len(groupsOf(u, true, false)) >= 2 }),
			"usr-13/effective":     pick(func(u gtObject) bool { return len(groupsOf(u, true, true)) >= 2 }),
			"grp-06/only_domain_users": pick(func(u gtObject) bool {
				if u.primaryRID != 513 {
					return false
				}
				for _, m := range u.memberOf {
					if m != domainUsers {
						return false
					}
				}
				return true
			}),
		}
		dnsCount := map[string]int{}
		computers := g.objects(ldapfilter.Eq(attr(t, "objectClass"), ldapfilter.String("computer")))
		for _, c := range computers {
			if c.dnsHostName != "" {
				dnsCount[c.dnsHostName]++
			}
		}
		dupes := map[string]struct{}{}
		for _, c := range computers {
			if c.dnsHostName != "" && dnsCount[c.dnsHostName] >= 2 {
				dupes[c.guid] = struct{}{}
			}
		}
		truths["cmp-04/dns_host_name"] = dupes
		boss := pick(func(u gtObject) bool { return u.dn == strings.ToLower(uBoss) })
		var bossGUID string
		for k := range boss {
			bossGUID = k
		}
		truths["usr-12/manager_based"] = pick(func(u gtObject) bool { return u.manager == strings.ToLower(uBoss) })

		nonEmpty := map[string]bool{"usr-12/all_managers": true, "usr-12/manager_based": true, "usr-13/more_than_one": true, "usr-13/with_primary": true,
			"usr-13/effective": true, "grp-06/only_domain_users": true, "cmp-04/dns_host_name": true}
		for _, key := range sortedKeys2(truths) {
			t.Run(strings.ReplaceAll(key, "/", "_"), func(t *testing.T) {
				def, preset, _ := strings.Cut(key, "/")
				var run map[string]any
				if key == "usr-12/manager_based" {
					run = r.reportBody(fmt.Sprintf(`{"definitionId":"usr-12","presetId":"manager_based","parameters":{"subjects":[{"connectionId":%q,"guid":%q}]}}`, string(cid), bossGUID))
				} else {
					run = r.report(def, preset)
				}
				got, want := r.runRowGUIDs(run), truths[key]
				if msg, ok := guidSetDiff(want, inter(got, want)); !ok {
					t.Errorf("%s: rows missing from the report: %s", key, msg)
				}
				if msg, ok := guidSetDiff(inter(got, want), got); !ok {
					t.Errorf("%s: rows with no LDAP match: %s", key, msg)
				}
				if nonEmpty[key] && len(want) == 0 {
					t.Errorf("%s: the LDAP ground truth is empty, the comparison proves nothing", key)
				}
				t.Logf("%s: %d rows, LDAP ground truth %d", key, len(got), len(want))
			})
		}
	})
}
