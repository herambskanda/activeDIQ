//go:build lab && windowslab

package tier0

// Reference reader for the kind 6 (OBJECT_RESTORE) step-7 read mechanics, connector-contract §8.10.3
// "Step 7 read mechanics for the deleted target" steps 1 to 4 (T-1730, TM-D33), for the Windows-lab
// conformance cases CC-WK-32..35 (T-1736).
//
// WHY THIS EXISTS AND WHAT IT IS NOT. The product code for steps 1 to 4 is T-1624 (unmerged when this was
// written; its owner builds the grant check, the (b1) target read, the absent-attribute rule and the C2
// cross-check). A conformance case needs something to drive, so this file restates the contract's steps
// literally, from the contract and not from any product file, and drives them over the lab's real
// LDAPS channel as the real connection identity (svc-activediq). The cases therefore pin two things:
//
//   - what a real Windows DC answers to exactly these requests (the facts the contract's rules stand on);
//   - what the rules must conclude from those answers.
//
// When T-1624 and T-1737 are merged, the product's grant check / target read / classifier replace
// refStep7 behind the same four calls (GrantCheck, ReadTarget, AbsentAttributeRule, C2) and these cases
// run unchanged against the product; that swap is a follow-up ticket (see the T-1736 advance note). The
// reference is test code: nothing in product code imports it.
//
// Safe primitives as far as they reach: the target DN is built by the DN type
// (dn.GUIDRef(...).ForRequest()), the container descriptor is decoded by the typed security-descriptor
// primitive (sd.Decode) and evaluated by sd.Grants. Two things are not built by a primitive: the
// schema-lookup filter in schemaGUIDs (the attribute name is escaped with ldap.EscapeFilter) and the
// schema-container DN (CN=Schema,CN=Configuration, + the lab domain DN); both inputs are constants.

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

const (
	oidShowDeleted         = "1.2.840.113556.1.4.417"  // LDAP_SERVER_SHOW_DELETED_OID
	oidShowDeactivatedLink = "1.2.840.113556.1.4.2065" // LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID
	oidExtendedDNControl   = "1.2.840.113556.1.4.529"  // LDAP_SERVER_EXTENDED_DN_OID
	oidSDFlags             = "1.2.840.113556.1.4.801"  // LDAP_SERVER_SD_FLAGS_OID
	oidTreeDelete          = "1.2.840.113556.1.4.805"  // LDAP_SERVER_TREE_DELETE_OID
	wkGUIDDeletedObjects   = "18E2EA80684F11D2B9AA00C04F79F805"
)

// restoreSDFlags asks for the owner (1), group (2), DACL (4) and SACL (8) parts named by flags.
func restoreSDFlags(flags byte, critical bool) ldap.Control {
	return ldap.NewControlString(oidSDFlags, critical, string([]byte{0x30, 0x03, 0x02, 0x01, flags}))
}

// valueless is a control with no value (show-deleted, 2065, extended DN, tree delete).
func valueless(oid string, critical bool) ldap.Control {
	return ldap.NewControlString(oid, critical, "")
}

// The fixed R2 attribute list of the (b1) target read. objectClass is added by the reference because
// a conformance case has to know the class it is looking at; T-1737's check owns the exact product list.
var restoreR2 = []string{
	"objectGUID", "objectSid", "isDeleted", "isRecycled", "lastKnownParent", "msDS-LastKnownRDN",
	"nTSecurityDescriptor", "userAccountControl", "primaryGroupID",
	"sIDHistory", "memberOf", "adminCount", "msDS-AllowedToDelegateTo",
	"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-SecondaryKrbTgtNumber", "isCriticalSystemObject",
	"objectClass",
}

// restoreOptional is the contract's optional set (step 3).
var restoreOptional = []string{
	"sIDHistory", "memberOf", "adminCount", "msDS-AllowedToDelegateTo",
	"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-SecondaryKrbTgtNumber", "isCriticalSystemObject",
}

// mustBePresent is the contract's must-be-present set for a class (step 3).
func mustBePresent(class string) []string {
	m := []string{"objectGUID", "isDeleted", "lastKnownParent", "msDS-LastKnownRDN", "nTSecurityDescriptor"}
	switch class {
	case "user", "computer":
		m = append(m, "objectSid", "userAccountControl", "primaryGroupID")
	case "group":
		m = append(m, "objectSid")
	}
	return m
}

// step7Err is the connector error a refusal carries: a code and, for INSUFFICIENT_RIGHTS, the named right.
type step7Err struct{ Code, Right string }

func (e *step7Err) Error() string {
	if e.Right != "" {
		return e.Code + " (" + e.Right + ")"
	}
	return e.Code
}

func asStep7(err error) *step7Err {
	var s *step7Err
	if errors.As(err, &s) {
		return s
	}
	return nil
}

// verdict is the step-7 classification outcome: tier0 and the bases that made it so, with where
// each C2 basis came from ("memberOf" or "member", the group-side cross-check).
type verdict struct {
	Tier0  bool
	Bases  []string
	Source map[string]string
}

func (v verdict) has(b string) bool {
	for _, x := range v.Bases {
		if x == b {
			return true
		}
	}
	return false
}

func (v *verdict) add(basis, source string) {
	v.Tier0 = true
	if !v.has(basis) {
		v.Bases = append(v.Bases, basis)
	}
	if v.Source == nil {
		v.Source = map[string]string{}
	}
	if _, ok := v.Source[basis]; !ok {
		v.Source[basis] = source
	}
}

// refStep7 is one connection-identity session driving steps 1 to 4.
type refStep7 struct {
	t           *testing.T
	conn        *ldap.Conn
	token       sd.Principal
	drop2065    bool // test build that omits control 2065 from the target read (CC-WK-34 mutation)
	targetReads int  // (b1) reads issued: CC-WK-32 pins zero when the grant is not proven
}

// dialSvc opens a fresh connection bound as the connector account, so its token reflects group
// memberships made since the lab handle was created.
func (l *winLab) dialSvc() *ldap.Conn {
	l.t.Helper()
	c, err := ldap.DialURL("ldaps://"+l.host+":636", ldap.DialWithTLSConfig(&tls.Config{RootCAs: l.pool, ServerName: winTLSName()}))
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { c.Close() })
	if err := c.Bind("svc-activediq@"+winFQDN, l.env["WIN_LAB_SVC_PASSWORD"]); err != nil {
		l.t.Fatalf("svc bind: %v", err)
	}
	return c
}

// newRefStep7 builds a reference session on a fresh connection. The token is read from the DC
// (objectSid plus tokenGroups), never from names.
func newRefStep7(l *winLab, drop2065 bool) *refStep7 {
	l.t.Helper()
	c := l.dialSvc()
	own, err := c.Search(ldap.NewSearchRequest(winDom, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 0, false,
		"(sAMAccountName=svc-activediq)", []string{"distinguishedName"}, nil))
	if err != nil || len(own.Entries) != 1 {
		l.t.Fatalf("find the connector account: %v", err)
	}
	tg, err := c.Search(ldap.NewSearchRequest(own.Entries[0].DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"tokenGroups"}, nil))
	if err != nil || len(tg.Entries) != 1 {
		l.t.Fatalf("read tokenGroups: %v", err)
	}
	user, err := sid.FromBytes(l.svcSID)
	if err != nil {
		l.t.Fatal(err)
	}
	var groups []sid.SID
	for _, raw := range tg.Entries[0].GetRawAttributeValues("tokenGroups") {
		g, err := sid.FromBytes(raw)
		if err != nil {
			l.t.Fatalf("tokenGroups value: %v", err)
		}
		groups = append(groups, g)
	}
	return &refStep7{t: l.t, conn: c, token: sd.PrincipalFromToken(user, groups), drop2065: drop2065}
}

// deletedObjectsDN resolves the container of the target's domain through the domain head's
// wellKnownObjects (step 1), never by a constructed name.
func (r *refStep7) deletedObjectsDN(head string) (string, error) {
	res, err := r.conn.Search(ldap.NewSearchRequest(head, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"wellKnownObjects"}, nil))
	if err != nil || len(res.Entries) != 1 {
		return "", fmt.Errorf("read wellKnownObjects of %s: %v", head, err)
	}
	prefix := "B:32:" + wkGUIDDeletedObjects + ":"
	for _, v := range res.Entries[0].GetAttributeValues("wellKnownObjects") {
		if strings.HasPrefix(strings.ToUpper(v), prefix) {
			return v[len(prefix):], nil
		}
	}
	return "", errors.New("no Deleted Objects WKGUID on " + head)
}

func listContentsNamed(head string) *step7Err {
	return &step7Err{Code: "INSUFFICIENT_RIGHTS", Right: "List Contents on Deleted Objects of " + head}
}

// ContainerSD is mechanic (b2): one base-scope read of the container's owner and DACL (SD_FLAGS 0x5,
// show-deleted control, attribute list exactly nTSecurityDescriptor, no paged-results control).
func (r *refStep7) ContainerSD(head string) (sd.SD, error) {
	cont, err := r.deletedObjectsDN(head)
	if err != nil {
		return sd.SD{}, listContentsNamed(head)
	}
	res, err := r.conn.Search(ldap.NewSearchRequest(cont, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"nTSecurityDescriptor"},
		[]ldap.Control{valueless(oidShowDeleted, true), restoreSDFlags(0x5, false)}))
	if err != nil || len(res.Entries) != 1 {
		return sd.SD{}, listContentsNamed(head)
	}
	raw := res.Entries[0].GetRawAttributeValue("nTSecurityDescriptor")
	if len(raw) == 0 {
		return sd.SD{}, listContentsNamed(head)
	}
	s, err := sd.Decode(sd.Raw(raw))
	if err != nil {
		return sd.SD{}, listContentsNamed(head)
	}
	return s, nil
}

// GrantCheck is step 1: List Contents on the container, proven from its descriptor for the connection
// identity's token. Not proven, or the descriptor unreadable: INSUFFICIENT_RIGHTS naming the right.
func (r *refStep7) GrantCheck(head string) error {
	s, err := r.ContainerSD(head)
	if err != nil {
		return err
	}
	g := sd.Grants(r.token, sd.Right{Mask: sd.MaskListContents}, s)
	if g.Decision != sd.Yes || g.Incomplete {
		return listContentsNamed(head)
	}
	return nil
}

// ReadTarget is step 2, mechanic (b1): one base-scope search on <GUID=…> with the show-deleted control
// (critical), 2065 (unless the mutation drops it), SD_FLAGS 0x7, the extended-DN control, for attrs.
// noSuchObject is OBJECT_NOT_FOUND; the caller has proven the grant first.
func (r *refStep7) ReadTarget(id guid.GUID, attrs []string) (*ldap.Entry, error) {
	r.targetReads++
	base, err := dn.GUIDRef(id).ForRequest()
	if err != nil {
		return nil, err
	}
	ctls := []ldap.Control{valueless(oidShowDeleted, true), restoreSDFlags(0x7, false), valueless(oidExtendedDNControl, false)}
	if !r.drop2065 {
		ctls = append(ctls, valueless(oidShowDeactivatedLink, false))
	}
	res, err := r.conn.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", attrs, ctls))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, &step7Err{Code: "OBJECT_NOT_FOUND"}
		}
		return nil, err
	}
	if len(res.Entries) != 1 {
		return nil, &step7Err{Code: "OBJECT_NOT_FOUND"}
	}
	return res.Entries[0], nil
}

// Step7 is steps 1 and 2 in the contract's order: the grant check first, the target read only after
// it is proven.
func (r *refStep7) Step7(head string, id guid.GUID) (*ldap.Entry, error) {
	if err := r.GrantCheck(head); err != nil {
		return nil, err
	}
	return r.ReadTarget(id, restoreR2)
}

func entryHas(e *ldap.Entry, name string) bool {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) && (len(a.Values) > 0 || len(a.ByteValues) > 0) {
			return true
		}
	}
	return false
}

func entryValues(e *ldap.Entry, name string) []string {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a.Values
		}
	}
	return nil
}

// restoreClass picks the most specific class a deleted object's objectClass values name.
func restoreClass(e *ldap.Entry) string {
	have := map[string]bool{}
	for _, c := range entryValues(e, "objectClass") {
		have[strings.ToLower(c)] = true
	}
	for _, c := range []string{"computer", "user", "group", "contact", "organizationalunit"} {
		if have[c] {
			if c == "organizationalunit" {
				return "organizationalUnit"
			}
			return c
		}
	}
	return ""
}

// schemaGUIDs reads an attribute's schemaIDGUID, its property set's rightsGuid (attributeSecurityGUID)
// and whether it is confidential (searchFlags 0x80), from the forest's schema at run time.
func (r *refStep7) schemaGUIDs(attr string) (a guid.GUID, set *guid.GUID, confidential bool, err error) {
	res, err := r.conn.Search(ldap.NewSearchRequest("CN=Schema,CN=Configuration,"+winDom, ldap.ScopeSingleLevel,
		ldap.NeverDerefAliases, 1, 0, false, "(&(objectClass=attributeSchema)(lDAPDisplayName="+ldap.EscapeFilter(attr)+"))",
		[]string{"schemaIDGUID", "attributeSecurityGUID", "searchFlags"}, nil))
	if err != nil || len(res.Entries) != 1 {
		return a, nil, false, fmt.Errorf("schema entry of %s: %v", attr, err)
	}
	e := res.Entries[0]
	if a, err = guid.FromBytes(e.GetRawAttributeValue("schemaIDGUID")); err != nil {
		return a, nil, false, err
	}
	if raw := e.GetRawAttributeValue("attributeSecurityGUID"); len(raw) != 0 {
		g, gerr := guid.FromBytes(raw)
		if gerr != nil {
			return a, nil, false, gerr
		}
		set = &g
	}
	var sf int
	_, _ = fmt.Sscanf(e.GetAttributeValue("searchFlags"), "%d", &sf)
	return a, set, sf&0x80 != 0, nil
}

// provesRead is the step-3 proof: the retained descriptor of the same response, evaluated for the
// connection identity's token, grants Read Property on the attribute (its schemaIDGUID, its property
// set's rightsGuid, or all properties) with no deny that applies, no ACE the primitive flags Unknown
// and no callback ACE, and, for a confidential attribute, Control Access as well. Only Yes counts.
func (r *refStep7) provesRead(retained sd.SD, attr string) (bool, string) {
	a, set, confidential, err := r.schemaGUIDs(attr)
	if err != nil {
		return false, "schema: " + err.Error()
	}
	if retained.DACL.Kind == sd.Absent {
		return false, "no retained descriptor"
	}
	byAttr := sd.Grants(r.token, sd.Right{Mask: sd.MaskReadProp, Object: &a, Kind: sd.Attribute}, retained)
	ok, why := byAttr.Decision == sd.Yes, "attribute: "+byAttr.Decision.String()+" "+byAttr.Why
	if !ok && set != nil {
		bySet := sd.Grants(r.token, sd.Right{Mask: sd.MaskReadProp, Object: set, Kind: sd.PropertySet}, retained)
		ok, why = bySet.Decision == sd.Yes && byAttr.Decision != sd.No, why+"; property set: "+bySet.Decision.String()+" "+bySet.Why
	}
	if byAttr.Incomplete {
		return false, "token incomplete"
	}
	if ok && confidential {
		ca := sd.Grants(r.token, sd.Right{Mask: sd.MaskControlAccess}, retained)
		if ca.Decision != sd.Yes {
			return false, "confidential attribute without Control Access: " + ca.Decision.String()
		}
	}
	return ok, why
}

// AbsentAttributeRule is step 3. A missing must-be-present attribute makes the target tier0 basis
// UNKNOWN; an absent optional attribute is "unreadable, not unset" (basis UNKNOWN) unless the retained
// descriptor proves Read Property on it. The reason of each UNKNOWN is returned for the failure message.
func (r *refStep7) AbsentAttributeRule(e *ldap.Entry) (verdict, []string) {
	var v verdict
	var why []string
	class := restoreClass(e)
	if class == "" {
		v.add("UNKNOWN", "class")
		return v, []string{"no recognisable objectClass"}
	}
	for _, n := range mustBePresent(class) {
		if !entryHas(e, n) {
			v.add("UNKNOWN", "must-be-present")
			why = append(why, "missing must-be-present "+n)
		}
	}
	var retained sd.SD
	var haveSD bool
	if raw := e.GetRawAttributeValue("nTSecurityDescriptor"); len(raw) != 0 {
		if s, err := sd.Decode(sd.Raw(raw)); err == nil {
			retained, haveSD = s, true
		}
	}
	for _, n := range restoreOptional {
		if entryHas(e, n) {
			continue
		}
		if !haveSD {
			v.add("UNKNOWN", "optional")
			why = append(why, "absent "+n+": no retained descriptor to prove it")
			continue
		}
		if ok, w := r.provesRead(retained, n); !ok {
			v.add("UNKNOWN", "optional")
			why = append(why, "absent "+n+" is unreadable: "+w)
		}
	}
	return v, why
}

// memberGUIDs reads a live group's member with 2065 and the extended-DN control (a plain read by the
// connection identity, no container grant) and returns each value's GUID, deleted members included.
func (r *refStep7) memberGUIDs(groupDN string) ([]guid.GUID, error) {
	res, err := r.conn.Search(ldap.NewSearchRequest(groupDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"member"}, []ldap.Control{valueless(oidShowDeactivatedLink, false), valueless(oidExtendedDNControl, false)}))
	if err != nil || len(res.Entries) != 1 {
		return nil, fmt.Errorf("read member of %s: %v", groupDN, err)
	}
	var out []guid.GUID
	for _, v := range res.Entries[0].GetAttributeValues("member") {
		lv, err := dn.ParseLinkValue(v)
		if err != nil || !lv.HasGUID {
			return nil, fmt.Errorf("member value %q has no GUID", v)
		}
		out = append(out, lv.GUID)
	}
	return out, nil
}

// C2 is step 4: C2 from both sides. memberOf (read with 2065) is judged against the connector's tier0
// groups; then the group-side cross-check reads `member` of every tier0 group with 2065 and a value
// whose GUID is the target's makes it tier0 basis C2 whatever memberOf said. A failed read is tier0.
func (r *refStep7) C2(e *ldap.Entry, target guid.GUID, tier0Groups map[guid.GUID]string) verdict {
	var v verdict
	for _, m := range entryValues(e, "memberOf") {
		lv, err := dn.ParseLinkValue(m)
		if err != nil || !lv.HasGUID {
			v.add("UNKNOWN", "memberOf")
			continue
		}
		if _, ok := tier0Groups[lv.GUID]; ok {
			v.add("C2", "memberOf")
		}
	}
	for _, gdn := range tier0Groups {
		members, err := r.memberGUIDs(gdn)
		if err != nil {
			v.add("UNKNOWN", "member")
			continue
		}
		for _, m := range members {
			if m == target {
				v.add("C2", "member")
			}
		}
	}
	return v
}
