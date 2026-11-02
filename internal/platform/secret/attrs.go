package secret

import (
	"slices"
	"strings"
)

// static is safe-primitives §3.7's static list of directory attributes whose values are secrets
// whether or not an estate's schema flags them, as the schema's ldapDisplayName spells each one. The
// schema-driven half (searchFlags 0x80, 0x200 or 0x1000) is computed at connect by the connector.
//
// It lives here, in the kernel, because the operation runner must recognise these names and the kernel
// imports nothing above it. internal/directory/attr/secretattr re-exports it; this is the one copy.
var static = []string{
	"unicodePwd", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "supplementalCredentials",
	"userPassword", "unixUserPassword", "msDS-ManagedPassword",
	"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
	"msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
	"msFVE-RecoveryPassword", "msFVE-KeyPackage", "msTPM-OwnerInformation",
	"msPKIAccountCredentials", "msPKIDPAPIMasterKeys",
}

// staticFold is static, lower-cased: AD attribute names are case-insensitive.
var staticFold = func() map[string]struct{} {
	m := make(map[string]struct{}, len(static))
	for _, a := range static {
		m[strings.ToLower(a)] = struct{}{}
	}
	return m
}()

// StaticAttrs returns a copy of the static secret-attribute list.
func StaticAttrs() []string { return slices.Clone(static) }

// IsStaticAttr reports whether name is on the static list, ignoring case.
func IsStaticAttr(name string) bool {
	_, ok := staticFold[strings.ToLower(name)]
	return ok
}

// maxAttrName bounds a canonical attribute name; AD's longest ldapDisplayName is well under it.
const maxAttrName = 128

// CanonicalAttr reports whether name is a bare attribute name: a letter, then letters, digits, hyphens
// or underscores. It is the shape the static-list match (IsStaticAttr) is sound on. LDAP accepts other
// spellings of the same attribute (RFC 4512 §2.5: a numeric OID, ';' options such as ";binary" or
// ";range=0-9"), and padded whitespace; none of those is canonical, so a name-based secret check would
// be bypassed by them and they are refused instead of normalised.
//
// The underscore is beyond RFC 4512 descr on purpose: operations on activeDIQ's own objects (settings,
// connections, holds) name their attributes in snake_case. An underscore cannot alias a directory
// attribute, so admitting it opens no bypass.
func CanonicalAttr(name string) bool {
	if name == "" || len(name) > maxAttrName {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '_'):
		default:
			return false
		}
	}
	return true
}
