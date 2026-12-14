package ad_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/accountkind"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/modules/ad"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func planSteps(t *testing.T, a operation.Action, in operation.Input) []operation.StepPlan {
	t.Helper()
	steps, err := a.Plan(context.Background(), operation.PlanContext{Pins: pins(), Tx: &storetest.FakeTx{}}, in)
	if err != nil {
		t.Fatalf("%s plan: %v", a.Describe().ID, err)
	}
	return steps
}

// A state that already shows the after-state plans no step; any other plans one marked step.
func TestPlanDiffUnlockEnableDisable(t *testing.T) {
	for _, tc := range []struct {
		id           operation.ActionID
		attr         string
		change, done string
	}{
		{ad.UnlockID, "lockoutTime", "133500000000000000", "0"},
		{ad.UnlockID, "lockoutTime", "133500000000000000", ""},
		{ad.EnableID, "userAccountControl", uacDisabled, uacEnabled},
		{ad.DisableID, "userAccountControl", uacEnabled, uacDisabled},
	} {
		a := newAccounts()
		a.dir.Seed(obj, tc.attr, tc.change)
		sp := planSteps(t, actions(t, a)[tc.id], inputs(t)[tc.id])
		if len(sp) != 1 || !sp[0].KindOnly || len(sp[0].Diff) != 0 {
			t.Errorf("%s on %q: %+v", tc.id, tc.change, sp)
		}
		a.dir.Seed(obj, tc.attr, tc.done)
		if sp := planSteps(t, actions(t, a)[tc.id], inputs(t)[tc.id]); len(sp) != 0 {
			t.Errorf("%s on %q planned %+v, want no step", tc.id, tc.done, sp)
		}
	}
}

// The digest the server binds to a step equals the one the connector recomputes from the typed
// request (accountkind for the account kinds, writechange for delete): no attribute is refused.
func TestAccountDigestRoundTripKindOnly(t *testing.T) {
	cases := kindOnlyCases()
	if len(cases) != 9 {
		t.Fatalf("%d digest-less kinds, want 9", len(cases))
	}
	for _, c := range cases {
		act, in := c.action(t)
		steps := planSteps(t, act, in)
		if len(steps) != 1 || !steps[0].KindOnly || len(steps[0].Diff) != 0 {
			t.Fatalf("%s: %+v", c.id, steps)
		}
		sp := steps[0]
		server := step.Compute(sp.Kind, sp.Target, nil) // the kernel's digest of an empty Diff
		var connector step.Digest
		if sp.Kind == writechange.KeyObjectDelete {
			change, err := writechange.Decode(sp.Kind, nil)
			if err != nil {
				t.Fatalf("%s: %v", c.id, err)
			}
			key, attrs, err := writechange.Encode(change)
			if err != nil {
				t.Fatalf("%s: %v", c.id, err)
			}
			connector = step.Compute(key, authority.TargetRef{Connection: conn, GUID: sp.Target.GUID, NC: nc}, attrs)
		} else {
			change, err := accountkind.ChangeFromAttrs(sp.Kind, nil)
			if err != nil {
				t.Fatalf("%s: %v", c.id, err)
			}
			attrs, err := accountkind.AttrsOf(sp.Kind, change, false)
			if err != nil {
				t.Fatalf("%s: %v", c.id, err)
			}
			connector = step.Compute(sp.Kind, accountkind.Target(conn, sp.Target.GUID, sp.Target.Class, nc), attrs)
		}
		if !bytes.Equal(server[:], connector[:]) {
			t.Errorf("%s: server and connector digests differ", c.id)
		}
	}
}

// Every registered ad Action, planned on a state it changes: an empty Diff carries the marker, so the
// only step the kernel skips is none at all. An Action with no input here fails the test.
func TestNoUnmarkedEmptyDiffSteps(t *testing.T) {
	var all []operation.Action
	in := map[operation.ActionID]operation.Input{}

	for _, c := range kindOnlyCases() {
		a, i := c.action(t)
		all, in[c.id] = append(all, a), i
	}
	acc := actions(t, newAccounts())
	all, in[ad.ResetPasswordID] = append(all, acc[ad.ResetPasswordID]), inputs(t)[ad.ResetPasswordID]

	live := kindOnlyDir()
	gone := kindOnlyDir()
	for g, st := range gone.objs {
		st.Deleted, st.LastKnownParent, st.LastKnownRDN = st.Class != "organizationalUnit" || g == ouX, ouA, st.RDN
		gone.objs[g] = st
	}
	liveActs, goneActs := lifeActions(t, live, defsFake{userTemplate()}), lifeActions(t, gone, nil)
	for seg, g := range map[string]string{"user": obj, "group": grp, "computer": cmp, "contact": cnt, "ou": ouX} {
		add := func(m map[operation.ActionID]operation.Action, verb string, v any) {
			id := ad.VerbID(seg, verb)
			all, in[id] = append(all, m[id]), input(t, v)
		}
		add(liveActs, "update", ad.UpdateInput{Target: tgt(g), Set: map[string]string{"description": "new"}})
		add(liveActs, "move", ad.MoveInput{Target: tgt(g), NewParentGuid: ouB})
		add(liveActs, "rename", ad.RenameInput{Target: tgt(g), NewName: "Renamed"})
		add(goneActs, "restore", ad.RestoreInput{Target: tgt(g)})
		if seg == "user" {
			add(liveActs, "create", createIn(map[string]string{"givenName": "Ann", "sn": "Smith"}))
		} else {
			oc := ad.ObjectCreateInput{ConnectionID: conn, NamingContext: nc, ParentGuid: ouA, Name: "New One"}
			if seg == "group" {
				oc.GroupScope, oc.GroupSecurity = "global", true
			}
			add(liveActs, "create", oc)
		}
	}
	members := memberActions(t, live)
	member := ad.MemberInput{ConnectionID: conn, NamingContext: nc, GroupGuid: grp, MemberGuid: obj, MemberClass: "user"}
	all, in[ad.AddMemberID] = append(all, members[ad.AddMemberID]), input(t, member)
	nest := member
	nest.MemberGuid, nest.MemberClass = grp2, "group"
	all, in[ad.NestGroupID] = append(all, members[ad.NestGroupID]), input(t, nest)
	live.members = map[string]bool{grp2 + "/" + obj: true}
	rem := member
	rem.GroupGuid = grp2
	all, in[ad.RemoveMemberID] = append(all, members[ad.RemoveMemberID]), input(t, rem)

	registered := registeredActions(t)
	if len(all) != len(registered) {
		t.Fatalf("audited %d Actions, the module registers %d", len(all), len(registered))
	}
	for _, a := range all {
		id := a.Describe().ID
		if !registered[id] {
			t.Errorf("%s is not registered", id)
		}
		delete(registered, id)
		steps := planSteps(t, a, in[id])
		if len(steps) != 1 {
			t.Errorf("%s: planned %d steps on a state it changes", id, len(steps))
			continue
		}
		if len(steps[0].Diff) == 0 && !steps[0].KindOnly {
			t.Errorf("%s: empty Diff and no KindOnly marker: the kernel would skip it", id)
		}
	}
}

func registeredActions(t *testing.T) map[operation.ActionID]bool {
	t.Helper()
	d := newDir()
	acc, err := ad.Actions(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	life, err := ad.LifecycleActions(ad.LifecyclePorts{Reader: d, Writer: d})
	if err != nil {
		t.Fatal(err)
	}
	mem, err := ad.MemberActions(ad.LifecyclePorts{Reader: d, Writer: d})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[operation.ActionID]bool{}
	for _, a := range append(append(acc, life...), mem...) {
		ids[a.Describe().ID] = true
	}
	return ids
}
