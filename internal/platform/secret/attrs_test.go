package secret

import "testing"

func TestIsStaticAttrIgnoresCase(t *testing.T) {
	for _, a := range StaticAttrs() {
		if !IsStaticAttr(a) {
			t.Errorf("%s not recognised", a)
		}
	}
	if !IsStaticAttr("UNICODEPWD") || !IsStaticAttr("MS-MCS-ADMPWD") {
		t.Error("case-insensitive match failed")
	}
	if IsStaticAttr("mail") || IsStaticAttr("") {
		t.Error("false positive")
	}
}

func TestStaticAttrsReturnsACopy(t *testing.T) {
	s := StaticAttrs()
	s[0] = "tampered"
	if StaticAttrs()[0] == "tampered" {
		t.Fatal("StaticAttrs exposes the package's list")
	}
}

func TestCanonicalAttr(t *testing.T) {
	for _, ok := range []string{"unicodePwd", "UNICODEPWD", "ms-Mcs-AdmPwd", "msDS-ManagedPassword", "cn", "x500uniqueIdentifier", "allowed_domains", "tier0_designated"} {
		if !CanonicalAttr(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{
		"", "1.2.840.113556.1.4.90", "2.5.4.3", "unicodePwd;binary", "member;range=0-1499", "lang-en;lang-de",
		" unicodePwd", "unicodePwd ", "unicode Pwd", "unicodePwd\n", "\tcn", "unicodePwd\x00", "-cn", "0cn", "_cn", "cn=1", "cn:dn", "uni\u00e7odePwd",
		"u\u0000", string(make([]byte, 129)),
	} {
		if CanonicalAttr(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	long := make([]byte, 128)
	for i := range long {
		long[i] = 'a'
	}
	if !CanonicalAttr(string(long)) || CanonicalAttr(string(long)+"a") {
		t.Error("length bound is not 128")
	}
}

// Every spelling LDAP resolves to a static secret attribute is non-canonical, so the name match can
// only ever see canonical names.
func TestNoAliasOfAStaticAttributePassesCanonicalAttr(t *testing.T) {
	for _, a := range StaticAttrs() {
		for _, alias := range []string{a + ";binary", " " + a, a + " ", a + ";range=0-1"} {
			if CanonicalAttr(alias) {
				t.Errorf("%q accepted", alias)
			}
		}
	}
}
