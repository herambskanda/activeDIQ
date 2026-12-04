package tier0

import (
	"context"
	"testing"
)

// T-1826 (TM-D33 rule 8 input): the snapshot exposes the SID references a restore would re-arm.
// Replication rights count singly, deny ACEs are not recorded, an RBCD trustee and a C13 group's
// own SID are recorded, and the snapshot counts its domain controllers.
func TestSIDRefsRecorded(t *testing.T) {
	f := forest()
	in := dsid + "-7001" // Get-Changes only
	filt := dsid + "-7002"
	deny := dsid + "-7003"
	setSD(f, dom,
		aceSpec{sid: in, mask: 0x100, objType: &getChanges},
		aceSpec{sid: filt, mask: 0x100, objType: &getChangesInFilteredSet},
		aceSpec{sid: deny, mask: wDACL, typ: 1})
	set, err := NewAD(f).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if set.DCCount() == 0 {
		t.Fatal("no DC counted")
	}
	have := map[string][]SIDRef{}
	for _, r := range set.SIDRefs() {
		have[r.Trustee.String()] = append(have[r.Trustee.String()], r)
	}
	for _, s := range []string{in, filt} {
		if len(have[s]) != 1 || have[s][0].Basis != C17 || have[s][0].Mask != 0x100 || have[s][0].ObjectType == nil {
			t.Errorf("%s: %+v", s, have[s])
		}
	}
	if len(have[deny]) != 0 {
		t.Errorf("deny ACE recorded: %+v", have[deny])
	}
	if r := have[dsid+"-1301"]; len(r) != 1 || r[0].Basis != C12 { // DC2's RBCD trustee
		t.Errorf("RBCD trustee: %+v", r)
	}
	c13 := 0
	for _, r := range set.SIDRefs() {
		if r.Basis == C13 {
			c13++
		}
		if r.Basis == C17 && r.Owner && r.Trustee.String() == "" {
			t.Error("empty owner")
		}
	}
	if c13 == 0 {
		t.Error("no C13 group SID recorded")
	}
}
