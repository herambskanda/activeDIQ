package client

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// A5b: the connection's managed roots go out as managed_roots; a malformed root never reaches the wire.
func TestVerifyRequestSendsManagedRoots(t *testing.T) {
	st := &fakeStream{msgs: []*connectorv1.VerifyConnectionResponse{
		header(), completed(connectorv1.VerificationVerdict_VERIFICATION_VERDICT_PASS, 0, 0),
	}}
	asked := []connectorv1.RightsFamily{connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE}
	cl, fv := newVerifyClient(st, fixedScope{sc: VerifyScope{EnabledFamilies: asked}})
	req := vreq()
	req.ManagedRoots = []string{vDom, string(vIdentity)}
	res, err := cl.VerifyConnection(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	got := fv.got.GetManagedRoots()
	if len(got) != 2 {
		t.Fatalf("managed roots on the wire: %v", got)
	}
	for i, r := range req.ManagedRoots {
		want, err := parseUUID(r)
		if err != nil || !bytes.Equal(got[i].GetValue(), want) {
			t.Fatalf("root %d = %x, want %s", i, got[i].GetValue(), r)
		}
	}
	if len(res.EnabledFamilies) != 1 || res.EnabledFamilies[0] != asked[0] {
		t.Fatalf("the result does not record what was asked: %v", res.EnabledFamilies)
	}

	cl, fv = newVerifyClient(&fakeStream{}, fixedScope{})
	req.ManagedRoots = []string{"OU=x,DC=corp"}
	if _, err := cl.VerifyConnection(context.Background(), req); !errors.Is(err, ErrVerifyInput) || fv.got != nil {
		t.Fatalf("bad root: %v", err)
	}
}

// A V9 excess finding is tagged with the lowest family asked, which says nothing about that family.
func TestMapFindingKeepsFamilyOnlyForMissingRights(t *testing.T) {
	const r3 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE
	for name, tc := range map[string]struct {
		kind connectorv1.FindingKind
		want connectorv1.RightsFamily
	}{
		"excess":  {connectorv1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, 0},
		"missing": {connectorv1.FindingKind_FINDING_KIND_MISSING_RIGHT, r3},
	} {
		got, err := mapFinding(&connectorv1.RightsFinding{
			Check: connectorv1.VerificationCheck_VERIFICATION_CHECK_V9_EXCESS_IN_MANAGED_OUS, Kind: tc.kind,
			Severity: connectorv1.FindingSeverity_FINDING_SEVERITY_WARN, Code: "x", Object: g16(3), Family: r3, Fingerprint: fp(1),
		})
		if err != nil || got.Family != tc.want || got.Kind == connection.FindingKind("") {
			t.Errorf("%s: family %v err %v, want %v", name, got.Family, err, tc.want)
		}
	}
}
