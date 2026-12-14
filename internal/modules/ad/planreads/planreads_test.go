// Package planreads_test checks PlanReadsOnlyAddressed (ADR-0005 amendment M2b-F4K P1) for every
// lifecycle and membership Action: each Plan reads the directory, and only what preauth was told of.
// The account Actions have it from operationtest.Contract (ad.TestContract). It needs no database.
package planreads_test

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/modules/ad"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

const (
	conn  = "conn-1"
	nc    = "11111111-1111-4111-8111-111111111111"
	obj   = "22222222-2222-4222-8222-222222222222"
	home  = "33333333-3333-4333-8333-333333333333"
	dest  = "44444444-4444-4444-8444-444444444444"
	group = "55555555-5555-4555-8555-555555555555"
)

// reader is the directory of one case. It records the GUID of every object it is asked about.
type reader struct {
	objs  map[string]client.ObjectState
	asked []string
}

func (r *reader) get(t authority.TargetRef) client.ObjectState {
	r.asked = append(r.asked, t.GUID)
	return r.objs[t.GUID]
}

func (r *reader) Object(_ context.Context, _ authority.Pins, t authority.TargetRef, _ []string, deleted bool) (client.ObjectState, error) {
	if st := r.get(t); st.Deleted == deleted {
		return st, nil
	}
	return client.ObjectState{}, nil
}

func (r *reader) ObjectWithChildCount(_ context.Context, _ authority.Pins, t authority.TargetRef) (client.ObjectState, error) {
	st := r.get(t)
	st.ChildCount = &client.ChildCount{}
	return st, nil
}

func (r *reader) ChildByRDN(_ context.Context, _ authority.Pins, parent authority.TargetRef, _, _ string) ([]client.ObjectState, error) {
	r.asked = append(r.asked, parent.GUID)
	return nil, nil
}

func (r *reader) DirectMember(_ context.Context, _ authority.Pins, g, m authority.TargetRef) (bool, error) {
	r.asked = append(r.asked, g.GUID, m.GUID)
	return false, nil
}

func (r *reader) RecycleBin(context.Context, authority.Pins, authority.NamingContextID) (bool, error) {
	return true, nil
}

// removing answers DirectMember with "is a member", for the removal.
type removing struct{ *reader }

func (r removing) DirectMember(ctx context.Context, p authority.Pins, g, m authority.TargetRef) (bool, error) {
	_, err := r.reader.DirectMember(ctx, p, g, m)
	return true, err
}

var live = map[string]string{"user": "user", "group": "group", "computer": "computer", "contact": "contact", "ou": "organizationalUnit"}

func world(class, verb string) *reader {
	ou := client.ObjectState{Exists: true, Class: "organizationalUnit"}
	o := client.ObjectState{Exists: true, Class: class, Parent: home, RDN: "Ann", Attrs: map[string][]string{"description": {"old"}}}
	if verb == "restore" {
		o.Deleted, o.LastKnownParent, o.LastKnownRDN = true, home, "Ann"
	}
	return &reader{objs: map[string]client.ObjectState{home: ou, dest: ou, obj: o, group: {Exists: true, Class: "group"}}}
}

func input(seg, verb string) any {
	t := ad.Target{ConnectionID: conn, ObjectGUID: obj, NamingContext: nc}
	switch verb {
	case "create":
		if seg == "user" {
			return ad.CreateInput{ConnectionID: conn, NamingContext: nc, ParentGuid: home,
				Attributes: map[string]string{"sAMAccountName": "ann", "cn": "Ann"}}
		}
		in := ad.ObjectCreateInput{ConnectionID: conn, NamingContext: nc, ParentGuid: home, Name: "New"}
		if seg == "group" {
			in.GroupScope = "global"
		}
		return in
	case "update":
		return ad.UpdateInput{Target: t, Set: map[string]string{"description": "new"}}
	case "delete":
		return ad.DeleteInput{Target: t}
	case "move":
		return ad.MoveInput{Target: t, NewParentGuid: dest}
	case "rename":
		return ad.RenameInput{Target: t, NewName: "Bea"}
	case "restore":
		return ad.RestoreInput{Target: t}
	}
	return nil
}

// check plans once and judges the reads: at least one, each of an addressed object, a step target, or an
// ancestor of one.
func check(t *testing.T, a operation.Action, r *reader, in any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := a.Plan(context.Background(), operation.PlanContext{Pins: authority.Pins{nc: "dc1.example"}}, b)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(r.asked) == 0 {
		t.Fatal("a directory Plan recorded no read")
	}
	addresser, ok := a.(operation.Addresser)
	if !ok {
		t.Fatal("a directory Action with no Addresser")
	}
	units, err := addresser.Addressed(context.Background(), b, nil, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	var refs []authority.TargetRef
	for _, u := range units {
		for _, x := range u.Refs {
			refs = append(refs, x.Ref)
		}
	}
	for _, s := range steps {
		refs = append(refs, s.Target)
	}
	var known []string
	for _, ref := range refs {
		for _, g := range []string{ref.GUID, ref.Parent} {
			for ; g != ""; g = r.objs[g].Parent {
				known = append(known, g)
			}
		}
	}
	for _, g := range r.asked {
		if !slices.Contains(known, g) {
			t.Errorf("Plan read object %q, which is not addressed, a step target or an ancestor", g)
		}
	}
}

func TestLifecyclePlansReadOnlyAddressed(t *testing.T) {
	ids, err := ad.LifecycleActions(ad.LifecyclePorts{})
	if err != nil {
		t.Fatal(err)
	}
	for i, x := range ids {
		id := x.Describe().ID
		parts := strings.Split(string(id), ".") // ad.<class>.<verb>
		seg, verb := parts[len(parts)-2], parts[len(parts)-1]
		t.Run(string(id), func(t *testing.T) {
			r := world(live[seg], verb)
			as, err := ad.LifecycleActions(ad.LifecyclePorts{Reader: r})
			if err != nil {
				t.Fatal(err)
			}
			check(t, as[i], r, input(seg, verb))
		})
	}
}

func TestMemberPlansReadOnlyAddressed(t *testing.T) {
	ids, err := ad.MemberActions(ad.LifecyclePorts{})
	if err != nil {
		t.Fatal(err)
	}
	for i, x := range ids {
		id := x.Describe().ID
		t.Run(string(id), func(t *testing.T) {
			r := world("user", "")
			var port client.ObjectReader = r
			member := "user"
			switch id {
			case ad.NestGroupID:
				member, r.objs[obj] = "group", client.ObjectState{Exists: true, Class: "group", Parent: home}
			case ad.RemoveMemberID:
				port = removing{r}
			}
			as, err := ad.MemberActions(ad.LifecyclePorts{Reader: port})
			if err != nil {
				t.Fatal(err)
			}
			check(t, as[i], r, ad.MemberInput{ConnectionID: conn, NamingContext: nc, GroupGuid: group, MemberGuid: obj, MemberClass: member})
		})
	}
}
