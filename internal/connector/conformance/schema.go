package conformance

import (
	"context"
	"errors"
	"io"

	"github.com/go-ldap/ldap/v3"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// CC-SCH-01: DescribeSchema streams to last = true; objectGUID kind GUID, member linked with a link id,
// msDS-User-Account-Control-Computed constructed, unicodePwd secret; the fingerprint equals Describe's;
// the attribute count equals the schema NC's attributeSchema count.
func schemaStream(ctx context.Context, c *Case) error {
	cl := c.Main()
	st, err := cl.DescribeSchema(ctx, &connectorv1.DescribeSchemaRequest{Connection: c.Conn()})
	if err != nil {
		return err
	}
	by := map[string]*connectorv1.AttributeSchema{}
	var fp string
	var last, chunks int
	var v verdict
	for {
		r, err := st.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		chunks++
		if r.GetLast() {
			last++
		} else if last > 0 {
			v.Errorf("chunk after last")
		}
		fp = r.GetSchemaFingerprint()
		for _, a := range r.GetAttributes() {
			by[a.GetLdapDisplayName()] = a
		}
	}
	if last != 1 || chunks < 1 {
		v.Errorf("stream: %d chunks, %d last", chunks, last)
	}
	res, err := c.Lab.Admin.SearchWithPaging(ldap.NewSearchRequest("CN=Schema,CN=Configuration,"+LabDomainDN, ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases, 0, 0, false, "(objectClass=attributeSchema)", []string{"lDAPDisplayName"}, nil), 500)
	if err != nil {
		return err
	}
	if len(by) != len(res.Entries) || len(by) < 1000 {
		v.Errorf("DescribeSchema has %d attributes, the schema has %d", len(by), len(res.Entries))
	}
	if by["objectGUID"].GetKind() != connectorv1.ValueKind_VALUE_KIND_GUID {
		v.Errorf("objectGUID kind = %v", by["objectGUID"].GetKind())
	}
	if m := by["member"]; !m.GetLinked() || m.LinkId == nil || m.GetLinkId()%2 != 0 || m.GetKind() != connectorv1.ValueKind_VALUE_KIND_DN {
		v.Errorf("member = %v", m)
	}
	if !by["msDS-User-Account-Control-Computed"].GetConstructed() {
		v.Errorf("msDS-User-Account-Control-Computed is not constructed")
	}
	if !by["unicodePwd"].GetSecret() || by["sAMAccountName"].GetSecret() {
		v.Errorf("secret flags: unicodePwd %v sAMAccountName %v", by["unicodePwd"].GetSecret(), by["sAMAccountName"].GetSecret())
	}
	d, err := c.describe(ctx, cl)
	if err != nil {
		return err
	}
	if fp == "" || d.GetSchemaFingerprint() != fp {
		v.Errorf("Describe fingerprint %q, DescribeSchema %q", d.GetSchemaFingerprint(), fp)
	}
	return v.err()
}
