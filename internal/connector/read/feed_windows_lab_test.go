//go:build lab && windowslab

package read_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/read"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dirsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-1320: DirSync ObjectChange shapes captured from the Windows lab DC (dc1). Samba cannot produce tombstone,
// recycled or ranged-member behaviour, so contract §6.4's [UNVERIFIED Windows] claims are pinned here.
//
//	lab/windows/bin/with-dc1-lock -- env WIN_LAB_ENV=/home/khushi/AD/activeDIQ/lab/windows/.win-lab.env \
//	  WIN_LAB_CA=/home/khushi/AD/activeDIQ/lab/windows/.win-lab-ca.pem WIN_LAB_DC_ADDR=<dc1 ip> \
//	  WIN_CAPTURE_DIR=$PWD/internal/directory/sync/testdata/windows \
//	  go test -count=1 -tags 'lab windowslab' ./internal/connector/read -run TestWinLabFeed -v
//
// The connection binds as Administrator: DirSync needs DS-Replication-Get-Changes, and tombstones need
// read rights on CN=Deleted Objects. Everything it creates sits under one OU that the test removes.

const winDom = "DC=win,DC=activediq,DC=test"

func winEnvFile(t *testing.T) map[string]string {
	t.Helper()
	p := os.Getenv("WIN_LAB_ENV")
	if p == "" {
		p = filepath.Join("..", "..", "..", "lab", "windows", ".win-lab.env")
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("windows lab env: %v", err)
	}
	defer f.Close()
	env := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = strings.Trim(v, `"'`)
		}
	}
	return env
}

type winFeed struct {
	*feed
	adm *ldap.Conn
}

// fixedLife reports a 180-day deletion lifetime whatever the DC says: the recycled test lowers msDS-DeletedObjectLifetime
// to make the DC recycle, and the feed's honest pre-check would then refuse every cookie as too old (CC-FEED-10).
type fixedLife struct{ *read.ADSource }

func (fixedLife) DeletionLifetime(context.Context) (time.Duration, error) {
	return 180 * 24 * time.Hour, nil
}

func newWinFeed(t *testing.T, wrap ...func(*read.ADSource) read.Source) *winFeed {
	t.Helper()
	env := winEnvFile(t)
	addr := os.Getenv("WIN_LAB_DC_ADDR")
	if addr == "" {
		addr = env["WIN_LAB_DC_ADDR"]
	}
	if addr == "" {
		t.Fatal("WIN_LAB_DC_ADDR is required (no default: confirm it is dc1)")
	}
	caPath := os.Getenv("WIN_LAB_CA")
	if caPath == "" {
		caPath = filepath.Join("..", "..", "..", "lab", "windows", ".win-lab-ca.pem")
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad CA")
	}
	adm, err := ldap.DialURL("ldaps://"+addr+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: pool, ServerName: "dc1.win.activediq.test"}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { adm.Close() })
	user := "Administrator@win.activediq.test"
	if err := adm.Bind(user, env["WIN_LAB_ADMIN_PASSWORD"]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	sess, err := ad.Open(ctx, ad.Config{Servers: []string{addr + ":636"}, ServerName: "dc1.win.activediq.test", RootCAs: pool, PageSize: 500,
		Credential: ad.Credential{BindName: user, Password: secret.FromBytes([]byte(env["WIN_LAB_ADMIN_PASSWORD"]))}, Schema: ad.DefaultSchema()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	gb := guidOfConn(t, adm, winDom)
	ident := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: write.GUIDToWire(gb)}}}
	prov := write.NewADProvider(sess, nil, ident, &memPins{})
	src, err := read.NewADSource(sess, prov)
	if err != nil {
		t.Fatal(err)
	}
	var fs read.Source = src
	for _, f := range wrap {
		fs = f(src)
	}
	return &winFeed{feed: &feed{c: startFeed(t, fs), src: src, prov: prov, nc: write.GUIDToWire(gb)}, adm: adm}
}

func guidOfConn(t *testing.T, c *ldap.Conn, dn string) guid.GUID {
	t.Helper()
	r, err := c.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"objectGUID"}, nil))
	if err != nil || len(r.Entries) != 1 {
		t.Fatalf("guid of %s: %v", dn, err)
	}
	g, err := guid.FromBytes(r.Entries[0].GetRawAttributeValue("objectGUID"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (w *winFeed) add(t *testing.T, dn string, attrs map[string][]string) guid.GUID {
	t.Helper()
	r := ldap.NewAddRequest(dn, nil)
	for k, v := range attrs {
		r.Attribute(k, v)
	}
	if err := w.adm.Add(r); err != nil {
		t.Fatalf("add %s: %v", dn, err)
	}
	return guidOfConn(t, w.adm, dn)
}

func (w *winFeed) modify(t *testing.T, dn string, f func(*ldap.ModifyRequest)) {
	t.Helper()
	r := ldap.NewModifyRequest(dn, nil)
	f(r)
	if err := w.adm.Modify(r); err != nil {
		t.Fatalf("modify %s: %v", dn, err)
	}
}

// delTree removes dn and everything under it (the OU is not protected: the test created it).
func (w *winFeed) delTree(dn string) {
	r, err := w.adm.Search(ldap.NewSearchRequest(dn, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"1.1"}, nil))
	if err != nil {
		return
	}
	for i := len(r.Entries) - 1; i >= 0; i-- {
		_ = w.adm.Del(ldap.NewDelRequest(r.Entries[i].DN, nil))
	}
}

// pull drains the feed from cookie and returns the changes by object GUID plus the last cookie.
func (w *winFeed) pull(t *testing.T, ck *connectorv1.FeedCookie, attrs []string) (map[string]*connectorv1.ObjectChange, *connectorv1.FeedCookie) {
	t.Helper()
	bs, err := w.resume(ck, attrs...)
	if err != nil || len(bs) == 0 || !bs[len(bs)-1].GetCycleComplete() {
		t.Fatalf("resume: %v (%d batches)", err, len(bs))
	}
	return changes(bs), bs[len(bs)-1].GetCookieAfter()
}

func capture(t *testing.T, name string, oc *connectorv1.ObjectChange) {
	t.Helper()
	dir := os.Getenv("WIN_CAPTURE_DIR")
	if dir == "" {
		return
	}
	b, err := protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(oc)
	if err != nil || os.MkdirAll(dir, 0o755) != nil || os.WriteFile(filepath.Join(dir, name+".json"), append(b, '\n'), 0o644) != nil {
		t.Fatalf("capture %s: %v", name, err)
	}
}

func attrNames(oc *connectorv1.ObjectChange) []string {
	var out []string
	for _, a := range oc.GetAttributes() {
		out = append(out, a.GetName())
	}
	return out
}

func TestWinLabFeedLifecycleShapes(t *testing.T) {
	w := newWinFeed(t)
	stamp := time.Now().UnixNano() % 1_000_000
	ou := fmt.Sprintf("OU=t1320-%d,%s", stamp, winDom)
	w.add(t, ou, map[string][]string{"objectClass": {"organizationalUnit"}})
	t.Cleanup(func() { w.delTree(ou) })

	m, err := dirsync.NewMapper(dirsync.Config{NC: inventory.GUID(fmt.Sprint(guidOfConn(t, w.adm, winDom)))})
	if err != nil {
		t.Fatal(err)
	}
	attrs := append(m.Attributes(), "member")
	prime := w.prime(t, attrs...)
	ck := prime.GetCookieAfter()

	user := func(cn string) string { return "CN=" + cn + "," + ou }
	mk := func(cn, sam string) guid.GUID {
		return w.add(t, user(cn), map[string][]string{"objectClass": {"top", "person", "organizationalPerson", "user"}, "sAMAccountName": {sam},
			"displayName": {"Ramán, " + cn}, "description": {"t1320"}})
	}
	key := func(g guid.GUID) string { return string(write.GUIDToWire(g).GetValue()) }

	// Poll 1: created.
	gMod := mk(fmt.Sprintf("mod%d", stamp), fmt.Sprintf("t1320m%d", stamp))
	gDel := mk(fmt.Sprintf("del%d", stamp), fmt.Sprintf("t1320d%d", stamp))
	grpDN := "CN=grp" + fmt.Sprint(stamp) + "," + ou
	gGrp := w.add(t, grpDN, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {fmt.Sprintf("t1320g%d", stamp)}, "groupType": {"-2147483646"}})
	cs, ck := w.pull(t, ck, attrs)
	for n, g := range map[string]guid.GUID{"created-user": gMod, "created-group": gGrp, "created-user-to-delete": gDel} {
		oc := cs[key(g)]
		if oc == nil {
			t.Fatalf("%s not in the feed", n)
		}
		t.Logf("%s: state=%v dn=%q attrs=%v", n, oc.GetState(), oc.GetDn().GetDisplayDn(), attrNames(oc))
		capture(t, n, oc)
	}

	// Poll 2: modify (one attribute), then member add.
	w.modify(t, user(fmt.Sprintf("mod%d", stamp)), func(r *ldap.ModifyRequest) { r.Replace("description", []string{"t1320 changed"}) })
	cs, ck = w.pull(t, ck, attrs)
	if oc := cs[key(gMod)]; oc != nil {
		t.Logf("modified-user: attrs=%v", attrNames(oc))
		capture(t, "modified-user", oc)
	} else {
		t.Error("modified user not in the feed")
	}
	w.modify(t, grpDN, func(r *ldap.ModifyRequest) {
		r.Add("member", []string{user(fmt.Sprintf("mod%d", stamp)), user(fmt.Sprintf("del%d", stamp))})
	})
	cs, ck = w.pull(t, ck, attrs)
	if oc := cs[key(gGrp)]; oc != nil {
		t.Logf("member-added: attrs=%v", attrNames(oc))
		capture(t, "member-added", oc)
	} else {
		t.Error("group with added members not in the feed")
	}
	w.modify(t, grpDN, func(r *ldap.ModifyRequest) { r.Delete("member", []string{user(fmt.Sprintf("mod%d", stamp))}) })
	cs, ck = w.pull(t, ck, attrs)
	if oc := cs[key(gGrp)]; oc != nil {
		t.Logf("member-removed: attrs=%v", attrNames(oc))
		capture(t, "member-removed", oc)
	} else {
		t.Error("group with removed member not in the feed")
	}

	// Poll 3: delete (Recycle Bin on: a deleted-but-not-yet-recycled object).
	if err := w.adm.Del(ldap.NewDelRequest(user(fmt.Sprintf("del%d", stamp)), nil)); err != nil {
		t.Fatal(err)
	}
	cs, ck = w.pull(t, ck, attrs)
	oc := cs[key(gDel)]
	if oc == nil {
		t.Fatal("deleted user not in the feed")
	}
	t.Logf("deleted-user: state=%v dn=%q attrs=%v", oc.GetState(), oc.GetDn().GetDisplayDn(), attrNames(oc))
	capture(t, "deleted-user", oc)
	if oc.GetState() != connectorv1.ObjectState_OBJECT_STATE_DELETED {
		t.Errorf("state %v, want DELETED", oc.GetState())
	}
	if oc := cs[key(gGrp)]; oc != nil {
		// The deleted user leaves group.member as a link-value change on the group.
		t.Logf("group after member's deletion: attrs=%v", attrNames(oc))
		capture(t, "member-removed-by-deletion", oc)
	}
	_ = ck
}

// TestWinLabFeedRecycledShape recycles a deleted object for real: it lowers msDS-DeletedObjectLifetime on the
// Directory Service object, asks the DC to garbage-collect (rootDSE doGarbageCollection), and restores the
// original value before it reads the feed. The objects dc1 had already deleted become recycled too: that is
// irreversible and harmless (they are lab leftovers); the setting is put back as found.
func TestWinLabFeedRecycledShape(t *testing.T) {
	w := newWinFeed(t, func(s *read.ADSource) read.Source { return fixedLife{s} })
	stamp := time.Now().UnixNano() % 1_000_000
	ou := fmt.Sprintf("OU=t1320r-%d,%s", stamp, winDom)
	w.add(t, ou, map[string][]string{"objectClass": {"organizationalUnit"}})
	t.Cleanup(func() { w.delTree(ou) })
	m, err := dirsync.NewMapper(dirsync.Config{NC: inventory.GUID(fmt.Sprint(guidOfConn(t, w.adm, winDom)))})
	if err != nil {
		t.Fatal(err)
	}
	attrs := append(m.Attributes(), "member", "isDeleted", "isRecycled")
	ck := w.prime(t, attrs...).GetCookieAfter()

	cn := fmt.Sprintf("rec%d", stamp)
	udn := "CN=" + cn + "," + ou
	g := w.add(t, udn, map[string][]string{"objectClass": {"top", "person", "organizationalPerson", "user"}, "sAMAccountName": {fmt.Sprintf("t1320r%d", stamp)}})
	if err := w.adm.Del(ldap.NewDelRequest(udn, nil)); err != nil {
		t.Fatal(err)
	}
	cs, ck := w.pull(t, ck, attrs)
	key := string(write.GUIDToWire(g).GetValue())
	if oc := cs[key]; oc != nil {
		// Created and deleted between two polls: the one change carries the full attribute set, with the tombstone DN.
		t.Logf("created-and-deleted: state=%v attrs=%v", oc.GetState(), attrNames(oc))
		capture(t, "created-and-deleted-user", oc)
	}

	ds := "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration," + winDom
	read1 := func() []string {
		r, err := w.adm.Search(ldap.NewSearchRequest(ds, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"msDS-DeletedObjectLifetime"}, nil))
		if err != nil || len(r.Entries) != 1 {
			t.Fatalf("read Directory Service: %v", err)
		}
		return r.Entries[0].GetAttributeValues("msDS-DeletedObjectLifetime")
	}
	orig := read1()
	t.Logf("msDS-DeletedObjectLifetime originally %v", orig)
	restore := func() {
		r := ldap.NewModifyRequest(ds, nil)
		if len(orig) == 0 {
			r.Delete("msDS-DeletedObjectLifetime", nil)
		} else {
			r.Replace("msDS-DeletedObjectLifetime", orig)
		}
		if err := w.adm.Modify(r); err != nil {
			t.Errorf("RESTORE msDS-DeletedObjectLifetime FAILED, fix by hand: %v", err)
		}
	}
	set := ldap.NewModifyRequest(ds, nil)
	set.Replace("msDS-DeletedObjectLifetime", []string{"1"})
	if err := w.adm.Modify(set); err != nil {
		t.Fatalf("lower lifetime: %v", err)
	}
	defer restore()
	gc := ldap.NewModifyRequest("", nil)
	gc.Replace("doGarbageCollection", []string{"1"})
	if err := w.adm.Modify(gc); err != nil {
		t.Fatalf("doGarbageCollection: %v", err)
	}

	deadline := time.Now().Add(2 * time.Minute)
	for {
		bs, err := w.resume(ck, attrs...)
		if err != nil {
			t.Fatalf("resume after GC: %v (stale reason %v)", err, staleReason(t, err))
		}
		cs, next := changes(bs), bs[len(bs)-1].GetCookieAfter()
		ck = next
		// The lifetime is in days, so an object deleted a moment ago stays "deleted"; the ones the lab deleted days
		// ago (earlier tickets' leftovers) become recycled. Any RECYCLED change is the shape this test pins.
		for _, oc := range cs {
			if oc.GetState() == connectorv1.ObjectState_OBJECT_STATE_RECYCLED {
				t.Logf("after GC: state=%v dn=%q attrs=%v", oc.GetState(), oc.GetDn().GetDisplayDn(), attrNames(oc))
				capture(t, "recycled-object", oc)
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("no change for the recycled object within 2 minutes")
		}
		time.Sleep(5 * time.Second)
	}
}

// TestWinLabFeedRangedMembers adds more members than MaxValRange (1500) to a group in one poll and records how
// the change arrives (range suffix, op, how many values), then removes them in one poll.
func TestWinLabFeedRangedMembers(t *testing.T) {
	w := newWinFeed(t)
	stamp := time.Now().UnixNano() % 1_000_000
	ou := fmt.Sprintf("OU=t1320x-%d,%s", stamp, winDom)
	w.add(t, ou, map[string][]string{"objectClass": {"organizationalUnit"}})
	t.Cleanup(func() { w.delTree(ou) })
	grpDN := "CN=big," + ou
	gGrp := w.add(t, grpDN, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {fmt.Sprintf("t1320x%d", stamp)}, "groupType": {"-2147483646"}})
	const n = 1600
	var members []string
	for i := 0; i < n; i++ {
		dn := fmt.Sprintf("CN=c%04d,%s", i, ou)
		r := ldap.NewAddRequest(dn, nil)
		r.Attribute("objectClass", []string{"contact"})
		if err := w.adm.Add(r); err != nil {
			t.Fatal(err)
		}
		members = append(members, dn)
	}
	m, err := dirsync.NewMapper(dirsync.Config{NC: inventory.GUID(fmt.Sprint(guidOfConn(t, w.adm, winDom)))})
	if err != nil {
		t.Fatal(err)
	}
	attrs := append(m.Attributes(), "member")
	ck := w.prime(t, attrs...).GetCookieAfter()
	key := string(write.GUIDToWire(gGrp).GetValue())

	w.modify(t, grpDN, func(r *ldap.ModifyRequest) { r.Add("member", members) })
	cs, ck := w.pull(t, ck, attrs)
	oc := cs[key]
	if oc == nil {
		t.Fatal("group not in the feed after adding members")
	}
	got := 0
	for _, a := range oc.GetAttributes() {
		t.Logf("added: attribute %q op=%v values=%d", a.GetName(), a.GetOp(), len(a.GetValues()))
		if a.GetName() == "member" {
			got += len(a.GetValues())
		}
	}
	if got != n {
		t.Errorf("member values after one add of %d: %d", n, got)
	}
	capture(t, "member-added-ranged", oc)

	w.modify(t, grpDN, func(r *ldap.ModifyRequest) { r.Delete("member", members) })
	cs, _ = w.pull(t, ck, attrs)
	if oc := cs[key]; oc != nil {
		got = 0
		for _, a := range oc.GetAttributes() {
			t.Logf("removed: attribute %q op=%v values=%d", a.GetName(), a.GetOp(), len(a.GetValues()))
			got += len(a.GetValues())
		}
		if got != n {
			t.Errorf("member values after one removal of %d: %d", n, got)
		}
	} else {
		t.Error("group not in the feed after removing members")
	}
}
