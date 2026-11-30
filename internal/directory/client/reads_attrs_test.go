package client

import (
	"testing"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

func TestAttributesReturnsSingleValuedTextAndTier0(t *testing.T) {
	f := &fakeConnector{mutate: func(g string) []*connectorv1.ReadResponse {
		txt := func(s string) []*connectorv1.AttributeValue {
			return []*connectorv1.AttributeValue{{Value: &connectorv1.AttributeValue_Text{Text: s}}}
		}
		e := &connectorv1.DirectoryEntry{ObjectGuid: guidOf(g), Attributes: []*connectorv1.Attribute{
			{Name: "mail", Values: txt("a@example.test")},
			{Name: "userAccountControl", Values: []*connectorv1.AttributeValue{{Value: &connectorv1.AttributeValue_Int32Value{Int32Value: 514}}}},
			{Name: "memberOf", Values: append(txt("x"), txt("y")...)}, // multi-valued: left out
		}}
		return []*connectorv1.ReadResponse{
			{Event: &connectorv1.ReadResponse_Header{Header: &connectorv1.ReadHeader{Entry: e, Tier0: &connectorv1.Tier0Verdict{Tier0: true}}}},
			{Event: &connectorv1.ReadResponse_Completed{Completed: &connectorv1.ReadCompleted{}}},
		}
	}}
	r := setup(t, f)
	got, err := r.Attributes(ctxFor(tTenant, nil), tgt, tUser, []string{"mail", "userAccountControl", "memberOf"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Exists || !got.Tier0 || got.Attrs["mail"] != "a@example.test" || got.Attrs["useraccountcontrol"] != "514" {
		t.Fatalf("%+v", got)
	}
	if _, ok := got.Attrs["memberof"]; ok {
		t.Fatal("multi-valued attribute must not be rendered as one text")
	}
	if len(f.got) != 1 || f.got[0].GetDc() != nil || !f.got[0].GetIncludeTier0() {
		t.Fatalf("request %+v", f.got)
	}
}
