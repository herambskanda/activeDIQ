//go:build lab

package read_test

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-2480 AC1 on Samba: DescribeSchema streams the whole attribute schema ending in last=true, with the
// kinds, link ids, constructed and secret flags the schema (and the connector's secret set) say, and the
// fingerprint Describe reports. The Windows-only part (flags on a real AD schema, the Exchange/LAPS
// extensions) is a Windows-lab ticket.
func TestLabDescribeSchema(t *testing.T) {
	l := newSearchLab(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	conn := &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: l.ident}
	st, err := l.client.DescribeSchema(ctx, &connectorv1.DescribeSchemaRequest{Connection: conn})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*connectorv1.AttributeSchema{}
	var fp string
	var last, chunks int
	for {
		r, err := st.Recv()
		if err != nil {
			break
		}
		chunks++
		if r.GetLast() {
			last++
		} else if last > 0 {
			t.Fatal("chunk after last")
		}
		fp = r.GetSchemaFingerprint()
		for _, a := range r.GetAttributes() {
			by[a.GetLdapDisplayName()] = a
		}
	}
	if last != 1 || chunks < 1 {
		t.Fatalf("stream: %d chunks, %d last", chunks, last)
	}

	// Independent count: the attributeSchema objects, read directly by the admin.
	res, err := l.adm.SearchWithPaging(ldap.NewSearchRequest("CN=Schema,CN=Configuration,"+labDom, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=attributeSchema)", []string{"lDAPDisplayName"}, nil), 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(by) != len(res.Entries) || len(by) < 1000 {
		t.Errorf("DescribeSchema has %d attributes, the schema has %d", len(by), len(res.Entries))
	}

	if by["objectGUID"].GetKind() != connectorv1.ValueKind_VALUE_KIND_GUID {
		t.Errorf("objectGUID kind = %v", by["objectGUID"].GetKind())
	}
	if m := by["member"]; !m.GetLinked() || m.LinkId == nil || m.GetLinkId()%2 != 0 || m.GetKind() != connectorv1.ValueKind_VALUE_KIND_DN {
		t.Errorf("member = %v", m)
	}
	if !by["msDS-User-Account-Control-Computed"].GetConstructed() {
		t.Error("msDS-User-Account-Control-Computed is not constructed")
	}
	if !by["unicodePwd"].GetSecret() || by["sAMAccountName"].GetSecret() {
		t.Errorf("secret flags: unicodePwd %v sAMAccountName %v", by["unicodePwd"].GetSecret(), by["sAMAccountName"].GetSecret())
	}
	d, err := l.client.Describe(ctx, &connectorv1.DescribeRequest{Connection: conn})
	if err != nil {
		t.Fatal(err)
	}
	if fp == "" || d.GetSchemaFingerprint() != fp {
		t.Errorf("Describe fingerprint %q, DescribeSchema %q", d.GetSchemaFingerprint(), fp)
	}
}
