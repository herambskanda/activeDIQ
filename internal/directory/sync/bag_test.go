package sync_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// These tests are pure: they start no container.

func plan(t *testing.T, ch *connectorv1.ObjectChange) inventory.Patch {
	t.Helper()
	p, err := changeMapper(t).Plan(ch)
	if err != nil {
		t.Fatal(err)
	}
	return p.Patch
}

func TestBagFeedChangeAndClear(t *testing.T) {
	pt := plan(t, live(priya, "", 0, cset("department", txt("Finance")), cset("title", txt("Analyst"))))
	if want := map[string]any{"department": "Finance", "title": "Analyst"}; !reflect.DeepEqual(pt.Attributes, want) {
		t.Errorf("set: %v, want %v", pt.Attributes, want)
	}
	pt = plan(t, live(priya, "", 0, cclear("department"), cclear("title"), cclear("thumbnailPhoto")))
	slices.Sort(pt.ClearAttributes)
	if want := []string{"department", "hasThumbnailPhoto", "title"}; !slices.Equal(pt.ClearAttributes, want) || pt.Attributes != nil {
		t.Errorf("cleared: %v %v", pt.ClearAttributes, pt.Attributes)
	}
}

// DirSync reports a single-valued link as link values.
func TestBagFeedSingleValuedLink(t *testing.T) {
	boss := dnv("CN=Boss,"+root, gid(40))
	old := dnv("CN=Old,"+root, gid(41))
	for _, name := range []string{"manager", "managedBy"} {
		pt := plan(t, live(priya, "", 0, cdel(name, old), cadd(name, boss)))
		if pt.Attributes[name] != "CN=Boss,"+root || pt.ClearAttributes != nil {
			t.Errorf("%s replaced: %v %v", name, pt.Attributes, pt.ClearAttributes)
		}
		pt = plan(t, live(priya, "", 0, cdel(name, old)))
		if !slices.Equal(pt.ClearAttributes, []string{name}) || pt.Attributes != nil {
			t.Errorf("%s removed: %v %v", name, pt.Attributes, pt.ClearAttributes)
		}
	}
}

// driftSamples has a value for every closed-list attribute, so that a new one cannot be added without the
// comparison below covering it.
func driftSamples() map[string][]*connectorv1.AttributeValue {
	one := func(v *connectorv1.AttributeValue) []*connectorv1.AttributeValue {
		return []*connectorv1.AttributeValue{v}
	}
	octets := func(n int) []*connectorv1.AttributeValue {
		return one(&connectorv1.AttributeValue{Value: &connectorv1.AttributeValue_Octets{Octets: []byte(strings.Repeat("\x11", n))}})
	}
	dnRef := one(dnv("CN=Ref,"+root, gid(40)))
	out := map[string][]*connectorv1.AttributeValue{
		"objectSid": one(sidv(domSID(rid))), "sIDHistory": one(sidv(domSID(7))),
		"managedBy": dnRef, "manager": dnRef, "lastKnownParent": dnRef, "member": dnRef,
		"mS-DS-ConsistencyGuid": octets(16), "logonHours": octets(21), "thumbnailPhoto": octets(3), "jpegPhoto": octets(3),
		"whenCreated": one(at(t0)), "whenChanged": one(at(t0)), "lockoutTime": one(at(t0)), "pwdLastSet": one(at(t0)),
		"accountExpires": one(at(t0)), "lastLogonTimestamp": one(at(t0)),
		"userAccountControl": one(i32(0x200)), "primaryGroupID": one(i32(513)), "groupType": one(i32(2)),
		"isDeleted": one(boolean(false)), "isRecycled": one(boolean(false)),
		"msNPAllowDialin": one(boolean(true)), "msRTCSIP-UserEnabled": one(boolean(false)),
		"printColor": one(boolean(true)), "printDuplexSupported": one(boolean(false)),
	}
	for _, name := range dsync.Attributes() {
		if _, ok := out[name]; !ok {
			out[name] = one(txt("v-" + name))
		}
	}
	return out
}

// The feed and the full read must store the same attributes, in the same encoding.
func TestBagFeedMatchesFullRead(t *testing.T) {
	for _, name := range dsync.BagAttrNames() {
		if !slices.Contains(dsync.Attributes(), name) {
			t.Errorf("%s is stored but never requested", name)
		}
	}
	samples := driftSamples()
	full, err := dsync.NewMapper(dsync.Config{NC: inventory.GUID(gtext(hGUID))})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		classes []string
		state   connectorv1.ObjectState
	}{
		{"user", []string{"top", "user"}, connectorv1.ObjectState_OBJECT_STATE_LIVE},
		{"printer", []string{"top", "printQueue"}, connectorv1.ObjectState_OBJECT_STATE_LIVE},
		{"deleted user", []string{"top", "user"}, connectorv1.ObjectState_OBJECT_STATE_DELETED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as := attrs{}.classes(tc.classes...)
			changes := []*connectorv1.AttributeChange{classes(tc.classes...)}
			var cleared []*connectorv1.AttributeChange
			for _, name := range dsync.Attributes() {
				switch name {
				case "objectClass", "member", "isDeleted", "isRecycled":
					continue
				}
				as = as.with(name, samples[name]...)
				changes = append(changes, cset(name, samples[name]...))
				cleared = append(cleared, cclear(name))
			}
			if tc.state != connectorv1.ObjectState_OBJECT_STATE_LIVE {
				as = as.with("isDeleted", boolean(true))
			}
			m, err := full.Map(entry(priya, "CN=X,"+root, gid(ouGUID), as))
			if err != nil {
				t.Fatal(err)
			}
			want := m.Observation.Attributes
			delete(want, inventory.ReadMarkerKey)
			pt := plan(t, change(priya, tc.state, "CN=X,"+root, gid(ouGUID), changes...))
			got := map[string]any{}
			for k, v := range pt.Attributes {
				got[k] = v
			}
			for k, v := range pt.PrintQueueAttributes {
				got[k] = v
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("feed stores %v\nfull read stores %v", got, want)
			}
			if tc.state != connectorv1.ObjectState_OBJECT_STATE_LIVE {
				return
			}
			// Everything the full read stores can be cleared by the feed (identity attributes excepted: AD never
			// removes them from a live object).
			cleared = slices.DeleteFunc(cleared, func(c *connectorv1.AttributeChange) bool {
				return slices.ContainsFunc([]string{"objectSid", "sAMAccountName", "userAccountControl", "whenCreated", "primaryGroupID"},
					func(n string) bool { return strings.EqualFold(n, c.Name) })
			})
			pt = plan(t, change(priya, tc.state, "", nil, append(cleared, classes(tc.classes...))...))
			for k := range want {
				if !slices.Contains(pt.ClearAttributes, k) {
					t.Errorf("clearing does not remove %s", k)
				}
			}
		})
	}
}
