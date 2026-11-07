package sd

// CC-WK-33 (unit half), connector-contract §8.10.3 kind 6 step-7 mechanic 3 "An absent attribute is
// unreadable, not unset, unless proven" (T-1730, TM-D33; T-1736).
//
// A deleted object whose retained descriptor denies the connection identity Read Property on an
// optional R2 attribute comes back from the DC with that attribute ABSENT, not as an error (measured,
// T-1633 v4). The rule therefore reads: an absent optional attribute means "not set" only when the
// retained descriptor, evaluated for the identity's token, PROVES Read Property on it. Everything
// else (a deny, no matching allow, an ACE the primitive cannot evaluate, a callback ACE, an
// incomplete token, an unresolved property set) is "unreadable", which the classifier turns into
// tier0 basis UNKNOWN.
//
// What this file pins is the three-valued evaluator that rule stands on (Grants): that the only
// Decision which may be read as "proven readable" is Yes, and that every hostile shape the contract
// lists lands on No or Unknown. The classifier that consumes it (T-1624) is covered by the W half of
// CC-WK-33 (TestWindowsLabCCWK33AbsentAttributes in internal/connector/tier0/win_restore_cc_wk_lab_test.go), which Samba cannot run.
//
// The expected values are written from the contract, not read off Grants' output.

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
)

// Fixed stand-ins for GUIDs the product reads from the forest's schema at run time.
var (
	ccwk33Attr      = guid.GUID{0xA1, 0x33} // the optional attribute's schemaIDGUID
	ccwk33PropSet   = guid.GUID{0xB2, 0x33} // the property set that contains it
	ccwk33OtherAttr = guid.GUID{0xC3, 0x33} // an unrelated attribute
)

var (
	ccwk33Conn     = mustSID("S-1-5-21-1-2-3-1105") // the connection identity
	ccwk33Group    = mustSID("S-1-5-21-1-2-3-2001") // a group in its token
	ccwk33Auth     = mustSID("S-1-5-11")            // Authenticated Users
	ccwk33Stranger = mustSID("S-1-5-21-1-2-3-9999") // someone not in the token
)

func ccwk33Token() Principal {
	return PrincipalFromToken(ccwk33Conn, []sid.SID{ccwk33Group, ccwk33Auth, mustSID("S-1-1-0")})
}

func ccwk33ACE(typ uint8, mask uint32, who sid.SID, obj *guid.GUID, flags uint8) ACE {
	k := Basic
	if obj != nil {
		k = Object
	}
	return ACE{Kind: k, Type: typ, Flags: flags, Mask: mask, Trustee: who, ObjectType: obj}
}

func ccwk33SD(aces ...ACE) SD {
	return SD{DACL: ACL{Kind: List, Revision: 4, ACEs: aces}}
}

func TestCCWK33OptionalAttributeReadProof(t *testing.T) {
	a, ps, other := ccwk33Attr, ccwk33PropSet, ccwk33OtherAttr
	allow := func(who sid.SID, obj *guid.GUID) ACE { return ccwk33ACE(TypeAccessAllowed, MaskReadProp, who, obj, 0) }
	deny := func(who sid.SID, obj *guid.GUID) ACE { return ccwk33ACE(TypeAccessDenied, MaskReadProp, who, obj, 0) }
	obj := func(t uint8) uint8 { return t + 5 } // basic type -> object form

	type tc struct {
		name string
		sd   SD
		ask  *guid.GUID // the GUID the rule asks about (the attribute's schemaIDGUID)
		kind RightKind
		want Decision
	}
	cases := []tc{
		// The default descriptor of an untouched user: Authenticated Users read all properties.
		{"untouched user: allow RP on all properties to Authenticated Users", ccwk33SD(allow(ccwk33Auth, nil)), &a, Attribute, Yes},
		{"allow RP on the attribute itself, to the identity", ccwk33SD(ccwk33ACE(obj(TypeAccessAllowed), MaskReadProp, ccwk33Conn, &a, 0)), &a, Attribute, Yes},
		{"allow RP on the attribute, to a group in the token", ccwk33SD(ccwk33ACE(obj(TypeAccessAllowed), MaskReadProp, ccwk33Group, &a, 0)), &a, Attribute, Yes},

		// CC-WK-33: Deny Read Property for the connection identity on the attribute, before deletion.
		{"deny RP on the attribute, then allow all properties", ccwk33SD(ccwk33ACE(obj(TypeAccessDenied), MaskReadProp, ccwk33Conn, &a, 0), allow(ccwk33Auth, nil)), &a, Attribute, No},
		{"deny RP on the attribute to a group in the token", ccwk33SD(ccwk33ACE(obj(TypeAccessDenied), MaskReadProp, ccwk33Group, &a, 0), allow(ccwk33Auth, nil)), &a, Attribute, No},
		// CC-WK-33: Deny RP+RC on the whole object.
		{"deny RP and RC on the whole object", ccwk33SD(ccwk33ACE(TypeAccessDenied, MaskReadProp|MaskReadControl, ccwk33Conn, nil, 0), allow(ccwk33Auth, nil)), &a, Attribute, No},
		// A deny that does not apply to the token must not poison the answer.
		{"deny for a SID not in the token is ignored", ccwk33SD(deny(ccwk33Stranger, nil), allow(ccwk33Auth, nil)), &a, Attribute, Yes},
		// An object ACE on another GUID might be the asked attribute's property set; with no schema
		// catalogue the helper cannot rule that out, so it answers Unknown, which the rule treats as
		// unreadable (the safe direction). It must never be Yes.
		{"deny on another GUID (maybe the property set) is unknown, not ignored", ccwk33SD(ccwk33ACE(obj(TypeAccessDenied), MaskReadProp, ccwk33Conn, &other, 0), allow(ccwk33Auth, nil)), &a, Attribute, Unknown},
		{"an INHERIT_ONLY deny does not apply to this object", ccwk33SD(ccwk33ACE(TypeAccessDenied, MaskReadProp, ccwk33Conn, nil, FlagInheritOnly|FlagContainerInherit), allow(ccwk33Auth, nil)), &a, Attribute, Yes},

		// No matching allow: the attribute is unreadable, not unset.
		{"empty DACL: nobody may read", ccwk33SD(), &a, Attribute, No},
		{"allow only for a SID not in the token", ccwk33SD(allow(ccwk33Stranger, nil)), &a, Attribute, No},
		{"the only allow is on another GUID (maybe the property set): unknown, never yes", ccwk33SD(ccwk33ACE(obj(TypeAccessAllowed), MaskReadProp, ccwk33Conn, &other, 0)), &a, Attribute, Unknown},
		{"allow of a different right only (List Contents)", ccwk33SD(ccwk33ACE(TypeAccessAllowed, MaskListContents, ccwk33Conn, nil, 0)), &a, Attribute, No},
		{"absent DACL is unknown, never readable", SD{}, &a, Attribute, Unknown},

		// A property-set ACE covers the attribute, but without the schema catalogue the primitive
		// cannot tell, so the answer is Unknown (fail closed), not Yes and not No.
		{"allow RP on the containing property set, asked by attribute GUID", ccwk33SD(ccwk33ACE(obj(TypeAccessAllowed), MaskReadProp, ccwk33Conn, &ps, 0)), &a, Attribute, Unknown},
		{"deny RP on the containing property set, then allow all, asked by attribute GUID", ccwk33SD(ccwk33ACE(obj(TypeAccessDenied), MaskReadProp, ccwk33Conn, &ps, 0), allow(ccwk33Auth, nil)), &a, Attribute, Unknown},
		// ... and the rule resolves it by ALSO asking about the property set's rightsGuid.
		{"allow RP on the property set, asked by property-set GUID", ccwk33SD(ccwk33ACE(obj(TypeAccessAllowed), MaskReadProp, ccwk33Conn, &ps, 0)), &ps, PropertySet, Yes},
		{"deny RP on the property set, asked by property-set GUID", ccwk33SD(ccwk33ACE(obj(TypeAccessDenied), MaskReadProp, ccwk33Conn, &ps, 0), allow(ccwk33Auth, nil)), &ps, PropertySet, No},

		// ACEs the primitive cannot evaluate must never read as a grant.
		{"opaque ACE ahead of the allow", ccwk33SD(ACE{Kind: Opaque, Type: 0x7F}, allow(ccwk33Auth, nil)), &a, Attribute, Unknown},
		{"conditional (callback) allow for the identity", ccwk33SD(ACE{Kind: Callback, Type: TypeAllowedCallback, Mask: MaskReadProp, Trustee: ccwk33Conn}), &a, Attribute, Unknown},
		{"conditional (callback) deny for the identity", ccwk33SD(ACE{Kind: Callback, Type: TypeDeniedCallback, Mask: MaskReadProp, Trustee: ccwk33Conn}, allow(ccwk33Auth, nil)), &a, Attribute, Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Grants(ccwk33Token(), Right{Mask: MaskReadProp, Object: c.ask, Kind: c.kind}, c.sd)
			if r.Decision != c.want {
				t.Fatalf("Read Property decision = %v (why %q), want %v", r.Decision, r.Why, c.want)
			}
			if r.Incomplete {
				t.Error("a token with groups must not be marked incomplete")
			}
		})
	}
}

// The token itself can be the unknown: a principal built without tokenGroups may be missing the group
// that carries the deny, so a "Yes" from it is not proof. The rule must see Incomplete and refuse.
func TestCCWK33IncompleteTokenIsNotProof(t *testing.T) {
	sdesc := ccwk33SD(ccwk33ACE(TypeAccessAllowed, MaskReadProp, ccwk33Auth, nil, 0))
	a := ccwk33Attr
	// Built from the identity alone, with Authenticated Users listed by hand: still no claim to completeness.
	p := PrincipalFromSIDs(ccwk33Conn, ccwk33Auth)
	r := Grants(p, Right{Mask: MaskReadProp, Object: &a, Kind: Attribute}, sdesc)
	if !r.Incomplete {
		t.Fatal("PrincipalFromSIDs must report Incomplete; the absent-attribute rule treats that as unreadable")
	}
	// And a token read from the DC with no groups at all is incomplete too (every real token holds Everyone).
	if p2 := PrincipalFromToken(ccwk33Conn, nil); !p2.Incomplete() {
		t.Fatal("a token with an empty tokenGroups list must be Incomplete")
	}
}

// Confidential attributes (searchFlags 0x80) need Control Access in addition to Read Property. The
// rule asks for CA on the object; Grants must answer No when only RP is held and Yes when CA is too.
func TestCCWK33ConfidentialAttributeNeedsControlAccess(t *testing.T) {
	ca := Right{Mask: MaskControlAccess}
	rp := ccwk33Attr
	readOnly := ccwk33SD(ccwk33ACE(TypeAccessAllowed, MaskReadProp, ccwk33Auth, nil, 0))
	if got := Grants(ccwk33Token(), Right{Mask: MaskReadProp, Object: &rp, Kind: Attribute}, readOnly).Decision; got != Yes {
		t.Fatalf("setup: Read Property = %v, want yes", got)
	}
	if got := Grants(ccwk33Token(), ca, readOnly).Decision; got != No {
		t.Errorf("Control Access with only Read Property held = %v, want no", got)
	}
	withCA := ccwk33SD(
		ccwk33ACE(TypeAccessAllowed, MaskReadProp, ccwk33Auth, nil, 0),
		ccwk33ACE(TypeAccessAllowed, MaskControlAccess, ccwk33Group, nil, 0),
	)
	if got := Grants(ccwk33Token(), ca, withCA).Decision; got != Yes {
		t.Errorf("Control Access held = %v, want yes", got)
	}
	denyCA := ccwk33SD(
		ccwk33ACE(TypeAccessDenied, MaskControlAccess, ccwk33Conn, nil, 0),
		ccwk33ACE(TypeAccessAllowed, MaskReadProp|MaskControlAccess, ccwk33Auth, nil, 0),
	)
	if got := Grants(ccwk33Token(), ca, denyCA).Decision; got != No {
		t.Errorf("Control Access denied to the identity = %v, want no", got)
	}
}
