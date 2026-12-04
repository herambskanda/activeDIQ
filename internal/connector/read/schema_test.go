package read_test

import (
	"context"
	"io"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/read"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// schemaing adds the schema half to the topology fake.
type schemaing struct {
	*describing
	attrs []ad.SchemaAttribute
	pages int
}

func (s *schemaing) SchemaAttributes(_ context.Context, page func([]ad.SchemaAttribute) error) error {
	n := s.pages
	if n < 1 {
		n = 1
	}
	step := (len(s.attrs) + n - 1) / n
	for i := 0; i < len(s.attrs); i += step {
		if err := page(s.attrs[i:min(i+step, len(s.attrs))]); err != nil {
			return err
		}
	}
	return nil
}

func schemaFixture() *schemaing {
	return &schemaing{describing: &describing{src: &src{dsa: dsaA}, top: &ad.Topology{}}, pages: 3, attrs: []ad.SchemaAttribute{
		{Name: "unicodePwd", SyntaxOID: "2.5.5.10", OMSyntax: 4, SingleValued: true, SearchFlags: 0x80, Secret: true},
		{Name: "objectGUID", SyntaxOID: "2.5.5.10", OMSyntax: 4, SingleValued: true},
		{Name: "member", SyntaxOID: "2.5.5.1", OMSyntax: 127, LinkID: 2, HasLinkID: true, SearchFlags: 1},
		{Name: "memberOf", SyntaxOID: "2.5.5.1", OMSyntax: 127, LinkID: 3, HasLinkID: true, SystemFlags: 0x14},
		{Name: "msDS-User-Account-Control-Computed", SyntaxOID: "2.5.5.9", OMSyntax: 2, SystemFlags: 0x4},
		{Name: "objectSid", SyntaxOID: "2.5.5.17", OMSyntax: 4, SingleValued: true},
		{Name: "accountExpires", SyntaxOID: "2.5.5.16", OMSyntax: 65, SingleValued: true},
		{Name: "whenCreated", SyntaxOID: "2.5.5.11", OMSyntax: 24, SingleValued: true},
		{Name: "tokenGroups", SyntaxOID: "2.5.5.17", OMSyntax: 4}, // Samba-style: not flagged, still constructed
		{Name: "weird", SyntaxOID: "9.9.9", OMSyntax: 1},
	}}
}

func collectSchema(t *testing.T, c connectorv1.ConnectorClient, from string) (attrs []*connectorv1.AttributeSchema, fp string, chunks int) {
	t.Helper()
	st, err := c.DescribeSchema(context.Background(), &connectorv1.DescribeSchemaRequest{
		Connection: &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: ident}, IfFingerprintDiffersFrom: from})
	if err != nil {
		t.Fatal(err)
	}
	last := false
	for {
		r, err := st.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if last {
			t.Fatal("chunk after last")
		}
		chunks++
		last = r.GetLast()
		fp = r.GetSchemaFingerprint()
		attrs = append(attrs, r.GetAttributes()...)
	}
	if !last {
		t.Fatal("stream ended without last")
	}
	return
}

func TestDescribeSchemaKindsFlagsAndFingerprint(t *testing.T) {
	c := start(t, schemaFixture())
	attrs, fp, _ := collectSchema(t, c, "")
	by := map[string]*connectorv1.AttributeSchema{}
	for _, a := range attrs {
		by[a.GetLdapDisplayName()] = a
	}
	if len(by) != 10 {
		t.Fatalf("%d attributes", len(by))
	}
	for name, k := range map[string]connectorv1.ValueKind{
		"objectGUID": connectorv1.ValueKind_VALUE_KIND_GUID, "objectSid": connectorv1.ValueKind_VALUE_KIND_SID,
		"member": connectorv1.ValueKind_VALUE_KIND_DN, "accountExpires": connectorv1.ValueKind_VALUE_KIND_FILETIME,
		"whenCreated": connectorv1.ValueKind_VALUE_KIND_GENERALIZED_TIME, "unicodePwd": connectorv1.ValueKind_VALUE_KIND_OCTETS,
		"weird": connectorv1.ValueKind_VALUE_KIND_UNSPECIFIED,
	} {
		if by[name].GetKind() != k {
			t.Errorf("%s kind = %v, want %v", name, by[name].GetKind(), k)
		}
	}
	if m := by["member"]; !m.GetLinked() || m.LinkId == nil || m.GetLinkId() != 2 || !m.GetIndexed() {
		t.Errorf("member = %v", m)
	}
	if m := by["memberOf"]; m.GetLinked() || m.GetLinkId() != 3 {
		t.Errorf("memberOf (back-link) = %v", m)
	}
	if !by["msDS-User-Account-Control-Computed"].GetConstructed() || !by["tokenGroups"].GetConstructed() || by["objectGUID"].GetConstructed() {
		t.Error("constructed flags wrong")
	}
	if !by["unicodePwd"].GetSecret() || by["member"].GetSecret() {
		t.Error("secret flags wrong")
	}
	if by["objectGUID"].GetLinkId() != 0 || by["objectGUID"].LinkId != nil {
		t.Error("unlinked attribute carries a link id")
	}

	// Describe reports the same fingerprint.
	d, err := c.Describe(context.Background(), describeReq())
	if err != nil {
		t.Fatal(err)
	}
	if fp == "" || d.GetSchemaFingerprint() != fp {
		t.Errorf("Describe fingerprint %q, DescribeSchema %q", d.GetSchemaFingerprint(), fp)
	}

	// Current fingerprint: one empty last chunk.
	a2, fp2, n := collectSchema(t, c, fp)
	if len(a2) != 0 || n != 1 || fp2 != fp {
		t.Errorf("unchanged: %d attrs in %d chunks, fp %q", len(a2), n, fp2)
	}
}

func TestDescribeSchemaFingerprintTracksChangesNotPageOrder(t *testing.T) {
	a := schemaFixture()
	_, fpA, _ := collectSchema(t, start(t, a), "")
	b := schemaFixture()
	b.pages = 1
	b.attrs[0], b.attrs[9] = b.attrs[9], b.attrs[0]
	_, fpB, _ := collectSchema(t, start(t, b), "")
	if fpA != fpB {
		t.Error("fingerprint depends on the DC's page order")
	}
	c := schemaFixture()
	c.attrs[2].LinkID = 4
	_, fpC, _ := collectSchema(t, start(t, c), "")
	if fpC == fpA {
		t.Error("a changed link id left the fingerprint unchanged")
	}
}

func TestDescribeSchemaChunksLargeSchema(t *testing.T) {
	s := schemaFixture()
	s.attrs = nil
	for i := 0; i < 12000; i++ {
		s.attrs = append(s.attrs, ad.SchemaAttribute{Name: "attr" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676%26)), SyntaxOID: "2.5.5.12", OMSyntax: 64})
	}
	attrs, _, n := collectSchema(t, start(t, s, read.WithOperations(nil)), "")
	if n < 2 || len(attrs) != 12000 {
		t.Errorf("%d attrs in %d chunks", len(attrs), n)
	}
}

func TestDescribeSchemaUnsupportedWithoutFacet(t *testing.T) {
	c := start(t, &describing{src: &src{dsa: dsaA}, top: &ad.Topology{}})
	st, err := c.DescribeSchema(context.Background(), &connectorv1.DescribeSchemaRequest{
		Connection: &connectorv1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: ident}})
	if err == nil {
		_, err = st.Recv()
	}
	if err == nil {
		t.Fatal("served a schema without the facet")
	}
}
