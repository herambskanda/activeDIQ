package ad

import (
	"context"
	"strconv"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
)

// SchemaAttribute is one attributeSchema object of the forest, reduced to what DescribeSchema serves
// (connector-contract §9.1). Secret is the session's verdict (static list plus the schema-flagged
// half), the same one every search and read is refused by.
type SchemaAttribute struct {
	Name         string // lDAPDisplayName
	SyntaxOID    string // attributeSyntax
	OMSyntax     uint32
	SingleValued bool
	SystemFlags  uint32
	SearchFlags  uint32
	LinkID       int32
	HasLinkID    bool
	GC           bool // isMemberOfPartialAttributeSet
	Secret       bool
}

const (
	sysFlagConstructed uint32 = 0x4 // FLAG_ATTR_IS_CONSTRUCTED
	searchFlagIndexed  uint32 = 0x1 // fATTINDEX
)

// Constructed reports whether the DC computes the attribute on a base read: the schema's
// FLAG_ATTR_IS_CONSTRUCTED bit or the connector's own list of known constructed attributes (Samba does
// not flag every one).
func (a SchemaAttribute) Constructed() bool {
	if a.SystemFlags&sysFlagConstructed != 0 {
		return true
	}
	_, ok := constructedReadOnly[lowerASCII(a.Name)]
	return ok
}

// Indexed reports fATTINDEX.
func (a SchemaAttribute) Indexed() bool { return a.SearchFlags&searchFlagIndexed != 0 }

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// SchemaAttributes streams every attributeSchema object of the schema naming context to page, one
// paged-search page at a time (the lock is held per round trip only). An object without a
// lDAPDisplayName is skipped. The call fails if the schema yields no attribute at all: a real forest
// always has some, so an empty answer is a filtered or truncated read.
func (s *Session) SchemaAttributes(ctx context.Context, page func([]SchemaAttribute) error) error {
	if page == nil {
		return fail(CodeInvalidArgument, "callback required", nil)
	}
	rd, err := s.RootDSE(ctx)
	if err != nil {
		return err
	}
	if rd.SchemaNamingContext == "" {
		return fail(CodeProtocol, "schemaNamingContext missing", nil)
	}
	sc := DefaultSchema()
	oc, err := ldapfilter.ParseAttrName("objectClass", sc)
	if err != nil {
		return fail(CodeInvalidArgument, "schema allowlist", nil)
	}
	flt, err := ldapfilter.Render(ldapfilter.Eq(oc, ldapfilter.String("attributeSchema")), sc)
	if err != nil {
		return fail(CodeFilterRejected, ldapfilter.Code(err), err)
	}
	attrs := []string{"lDAPDisplayName", "attributeSyntax", "oMSyntax", "isSingleValued", "systemFlags",
		"searchFlags", "linkID", "isMemberOfPartialAttributeSet"}
	total := 0
	err = s.pages(ctx, rd.SchemaNamingContext, ldap.ScopeSingleLevel, flt.String(), attrs, s.pageSize, func(es []*Entry) error {
		out := make([]SchemaAttribute, 0, len(es))
		for _, e := range es {
			a, ok, perr := schemaAttributeOf(e, s.schema.IsSecret)
			if perr != nil {
				return perr
			}
			if !ok {
				continue
			}
			out = append(out, a)
		}
		total += len(out)
		return page(out)
	})
	if err != nil {
		return err
	}
	if total == 0 {
		return fail(CodeProtocol, "schema returned no attributes", nil)
	}
	return nil
}

// schemaAttributeOf maps one attributeSchema entry. ok is false for an entry without a
// lDAPDisplayName. Secret is the session's set OR the live searchFlags bits, so a flag set after
// bind is never reported as open.
func schemaAttributeOf(e *Entry, isSecret func(string) bool) (a SchemaAttribute, ok bool, err error) {
	name := first(e.Strings("lDAPDisplayName"))
	if name == "" {
		return a, false, nil
	}
	a = SchemaAttribute{Name: name, SyntaxOID: first(e.Strings("attributeSyntax")),
		SingleValued: eqTrue(e.Strings("isSingleValued")), GC: eqTrue(e.Strings("isMemberOfPartialAttributeSet")),
		Secret: isSecret(name)}
	a.OMSyntax = uintOf(e, "oMSyntax")
	a.SystemFlags = uintOf(e, "systemFlags")
	a.SearchFlags = uintOf(e, "searchFlags")
	a.Secret = a.Secret || a.SearchFlags&secretSearchFlags != 0
	if v := first(e.Strings("linkID")); v != "" {
		n, perr := strconv.ParseInt(v, 10, 32)
		if perr != nil {
			return a, false, fail(CodeProtocol, "linkID malformed", perr)
		}
		a.LinkID, a.HasLinkID = int32(n), true
	}
	return a, true, nil
}

func eqTrue(v []string) bool { return len(v) == 1 && (v[0] == "TRUE" || v[0] == "true") }

// uintOf reads an Integer attribute as its 32-bit pattern (systemFlags may be signed in the schema).
func uintOf(e *Entry, name string) uint32 {
	v := first(e.Strings(name))
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0
	}
	return uint32(n)
}
