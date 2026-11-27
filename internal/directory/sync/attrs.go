package sync

import (
	"slices"
	"strings"
)

// attributes is the closed list of directory attributes a sync requests, as the schema's
// ldapDisplayName spells each. It is the union of
//
//   - what the inventory datasets read today (internal/directory/inventory/datasets*.go: the D7 time
//     inputs, userAccountControl, primaryGroupID, servicePrincipalName, groupType, member, managedBy,
//     and the JSON attributes mail, company, description, dNSHostName, operatingSystem,
//     operatingSystemVersion, msDS-AllowedToDelegateTo), and
//   - the identifiers universal search and correlation already serve (objectSid, sAMAccountName,
//     userPrincipalName, displayName, mS-DS-ConsistencyGuid, whenCreated, whenChanged),
//   - plus objectClass (kind and class) and the deleted-object trio isDeleted, isRecycled and
//     lastKnownParent.
//
// objectGUID is not here: a DirectoryEntry carries it as its identity. A later ticket that needs
// another attribute (T-1111, T-1129) adds it here and to the mapping, in one change.
//
// No member of this list is a secret (secretattr.Static, or anything the connector's schema flags
// with searchFlags 0x80, 0x200 or 0x1000), and nTSecurityDescriptor, which the ScopedSearch handler
// refuses until T-0118, is not on it. Test_closed_list_* pin both.
var attributes = []string{
	"objectClass",
	"objectSid",
	"sAMAccountName",
	"userPrincipalName",
	"displayName",
	"mail",
	"company",
	"description",
	"managedBy",
	"mS-DS-ConsistencyGuid",
	"whenCreated",
	"whenChanged",
	"userAccountControl",
	"primaryGroupID",
	"lockoutTime",
	"pwdLastSet",
	"accountExpires",
	"lastLogonTimestamp",
	"servicePrincipalName",
	"msDS-AllowedToDelegateTo",
	"dNSHostName",
	"operatingSystem",
	"operatingSystemVersion",
	"groupType",
	"member",
	"isDeleted",
	"isRecycled",
	"lastKnownParent",
	// The domain head's policy inputs (T-1936): read from the naming-context head only, absent on every
	// other object, and stored through inventory.PolicyWriter.SetDomainPolicy.
	"lockoutDuration",
	"maxPwdAge",
	"msDS-LogonTimeSyncInterval",
	"msDS-Behavior-Version",
	// The search identifiers (T-1129, ADR-0011 rule 9). None is a secret. The BitLocker recovery key ID is
	// not read here: it lives on child objects (connector ad.Session.BitLockerKeyIDs, T-1931) and is gated by
	// the bitlocker.key.read permission.
	"givenName",
	"sn",
	"title",
	"department",
	"physicalDeliveryOfficeName",
	"proxyAddresses",
	"mailNickname",
	"employeeID",
	"employeeNumber",
	"sIDHistory",
	// The user-attribute reports (T-1111). thumbnailPhoto and jpegPhoto are read only to learn that a value
	// exists; the mapper never stores them. None is a secret.
	"msNPAllowDialin",
	"msRTCSIP-UserEnabled",
	"logonHours",
	"thumbnailPhoto",
	"jpegPhoto",
	"telephoneNumber",
	"mobile",
	"manager",
	"scriptPath",
	// The published-printers report (T-1719, reports-2-second-slice 7.2 and D13), read for printQueue objects
	// only. description is already on the list. None is a secret.
	"printerName",
	"serverName",
	"uNCName",
	"printShareName",
	"location",
	"driverName",
	"printColor",
	"printDuplexSupported",
}

// Attributes returns a copy of the closed attribute list.
func Attributes() []string { return slices.Clone(attributes) }

// inClosed reports whether name is on the closed list, ignoring case.
func inClosed(name string) bool {
	return slices.ContainsFunc(attributes, func(a string) bool { return strings.EqualFold(a, name) })
}
