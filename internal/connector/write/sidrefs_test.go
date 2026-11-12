package write

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
)

const (
	delSID     = "S-1-5-21-1-2-3-1500" // the SID of delRig's clean deleted user
	foreignSID = "S-1-5-21-9-9-9-4242"
)

func refRig(t *testing.T) *delRig {
	t.Helper()
	r := newDelRig(t)
	r.objs.dnOf = map[guidT]dn.DN{newParentID: mustDN(t, "OU=New,DC=lab")}
	return r
}

func addRef(t *testing.T, r *delRig, b tier0.Basis, s string, mask uint32, owner bool) {
	t.Helper()
	x, err := sid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	r.set.AddSIDRef(tier0.SIDRef{Basis: b, Object: mk(60), Trustee: x, Mask: mask, Owner: owner})
}

func wantRefused(t *testing.T, name string, v Verdict, err error, want ...Basis) {
	t.Helper()
	if err != nil || !v.Tier0 || len(v.Bases) != len(want) {
		t.Errorf("%s: %+v %v", name, v, err)
		return
	}
	for i, b := range want {
		if v.Bases[i] != b {
			t.Errorf("%s: bases %v, want %v", name, v.Bases, want)
		}
	}
	if len(want) > 0 && len(v.Hits) == 0 {
		t.Errorf("%s: no matched reference shown", name)
	}
}

// CC-WK-41: a deleted user with no group, RID >= 1000, adminCount 0, that is a direct trustee of
// a root of trust is refused with the C17 basis; with the reference gone it classifies clean.
func TestClassifyDeletedSIDReferenceC17(t *testing.T) {
	for name, mask := range map[string]uint32{"Get-Changes-All": 0x100, "Get-Changes": 0x100, "WRITE_DAC": 0x40000} {
		r := refRig(t)
		addRef(t, r, tier0.C17, delSID, mask, false)
		noGroups := func(a map[string][][]byte) { delete(a, "memberOf") }
		v, err := r.restore(t, noGroups)
		wantRefused(t, name, v, err, tier0.C17)
		if len(v.Hits) == 1 && v.Hits[0].Mask != mask {
			t.Errorf("%s: evidence mask %x", name, v.Hits[0].Mask)
		}
	}
	r := refRig(t)
	addRef(t, r, tier0.C17, delSID, 0, true) // owner of AdminSDHolder
	v, err := r.restore(t, nil)
	wantRefused(t, "owner", v, err, tier0.C17)
	if !v.Hits[0].Owner {
		t.Error("owner role not in the evidence")
	}
	r = refRig(t) // the twin: a reference to someone else
	addRef(t, r, tier0.C17, foreignSID, 0x100, false)
	if v, err := r.restore(t, nil); err != nil || v.Tier0 {
		t.Errorf("unrelated reference: %+v %v", v, err)
	}
}

// CC-WK-42: C19, C12 and C13 references give their own basis; every hit is listed.
func TestClassifyDeletedSIDReferenceBases(t *testing.T) {
	for _, b := range []tier0.Basis{tier0.C19, tier0.C12, tier0.C13} {
		r := refRig(t)
		addRef(t, r, b, delSID, 0x20, false)
		v, err := r.restore(t, nil)
		wantRefused(t, b.String(), v, err, b)
	}
	r := refRig(t)
	addRef(t, r, tier0.C17, delSID, 0x100, false)
	addRef(t, r, tier0.C19, delSID, 0x20, false)
	addRef(t, r, tier0.C17, delSID, 0x40000, false)
	v, err := r.restore(t, nil)
	wantRefused(t, "all hits", v, err, tier0.C17, tier0.C19)
	if len(v.Hits) != 3 {
		t.Errorf("hits %d, want 3", len(v.Hits))
	}
}

// CC-WK-43: sIDHistory values match by SID equality; a SID from another domain that resolves to
// nothing matches like any other; the target class does not matter (a computer, no objectSid).
func TestClassifyDeletedSIDReferenceHistory(t *testing.T) {
	r := refRig(t)
	addRef(t, r, tier0.C17, foreignSID, 0x100, false)
	hist := func(a map[string][][]byte) { a["sIDHistory"] = [][]byte{sidBytes(t, foreignSID)} }
	v, err := r.restore(t, hist)
	wantRefused(t, "sIDHistory", v, err, tier0.C17)
	if !v.Hits[0].History {
		t.Error("history match not flagged")
	}
	r = refRig(t)
	addRef(t, r, tier0.C17, foreignSID, 0x100, false)
	contact := func(a map[string][][]byte) {
		a["objectClass"] = [][]byte{[]byte("top"), []byte("contact")}
		delete(a, "objectSid")
		delete(a, "userAccountControl")
		delete(a, "primaryGroupID")
		hist(a)
	}
	v, err = r.restore(t, contact)
	wantRefused(t, "contact", v, err, tier0.C17)
	r = refRig(t)
	addRef(t, r, tier0.C17, delSID, 0x100, false)
	comp := func(a map[string][][]byte) { a["objectClass"] = [][]byte{[]byte("top"), []byte("computer")} }
	v, err = r.restore(t, comp)
	wantRefused(t, "computer", v, err, tier0.C17)
}

// CC-WK-44: whatever the snapshot cannot say is tier0 with no basis (UNKNOWN); a refusal never
// turns into a restore.
func TestClassifyDeletedSIDReferenceFailsClosed(t *testing.T) {
	r := refRig(t)
	r.set.SetDCCount(0)
	v, err := r.restore(t, nil)
	wantRefused(t, "empty DC list", v, err)

	r = refRig(t)
	boom := errors.New("snapshot")
	r.p.snapshot = func(_ context.Context, _ []guidT) (*tier0.ADSet, error) { return nil, boom }
	if v, err := r.restore(t, nil); err == nil || !v.Tier0 {
		t.Errorf("snapshot error: %+v %v", v, err)
	}

	r = refRig(t)
	bad := func(a map[string][][]byte) { a["sIDHistory"] = [][]byte{{1, 2, 3}} }
	v, err = r.restore(t, bad)
	wantRefused(t, "malformed sIDHistory", v, err)
	_ = ad.CodeProtocol
}
