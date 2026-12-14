package migration

import (
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// The reason codes of a column of an ADMP CSV. ReasonSetAtCreate is the "ours" side of a changed column's
// diff; the others are stored as the row's reason.
const (
	ReasonSetAtCreate    = "set_at_create_only"       // the user create Action takes it; update does not
	ReasonSeparateAction = "separate_action"          // activeDIQ does this per object, not from a column
	ReasonByReference    = "chosen_by_id_not_by_name" // activeDIQ picks the container or template itself
	ReasonDerived        = "naming_not_mapped"        // the object name is not a settable column
	ReasonNotWritable    = "attribute_not_writable"   // no activeDIQ Action writes the attribute
	ReasonUnknownColumn  = "column_not_recognised"    // not a column this importer knows: a person decides
)

type columnVerdict struct {
	class  Class
	reason string
}

// admpColumns maps the columns of ADManager Plus's documented user CSVs, by lower-cased header, to what
// activeDIQ's user Actions do today (internal/modules/ad: profileAttrs, createOnlyAttrs, and the enable,
// disable, reset-password and add-member Actions). A column is exact only when its attribute is in
// profileAttrs: both create and update set it.
var admpColumns = func() map[string]columnVerdict {
	m := map[string]columnVerdict{}
	add := func(c Class, reason string, names ...string) {
		for _, n := range names {
			m[strings.ToLower(n)] = columnVerdict{c, reason}
		}
	}
	add(ClassExact, "", "givenName", "sn", "displayName", "description", "telephoneNumber", "mobile", "homePhone",
		"department", "company", "physicalDeliveryOfficeName", "c", "co")
	add(ClassChanged, ReasonSetAtCreate, "sAMAccountName")
	add(ClassManual, ReasonSeparateAction, "memberOf", "userAccountControl", "pwdLastSet")
	add(ClassManual, ReasonByReference, "OUName", "templateName")
	add(ClassManual, ReasonDerived, "name")
	add(ClassNotSupported, ReasonNotWritable, "profilePath", "homeDirectory", "homeDrive", "managedBy", "manager",
		"userWorkstations", "accountExpires", "primaryGroupID", "countryCode", "tsHomeDir", "tsProfilePath",
		"proxyAddresses", "mailNickname", "homeMDB", "msExchHomeServerName", "targetAddress", "waadLicenseInfo", "location")
	return m
}()

// classifyColumn decides one header column from its name alone. It never makes a proposal and keeps
// nothing of the item but its ref, kind and name.
func classifyColumn(seq int, it Item) Classified {
	v, ok := admpColumns[strings.ToLower(it.Name)]
	if !ok {
		v = columnVerdict{ClassManual, ReasonUnknownColumn}
	}
	out := Classified{Seq: seq, Item: Item{Ref: it.Ref, Kind: it.Kind, Name: it.Name}, Class: v.class, Reason: v.reason}
	if v.class == ClassChanged { // a changed row carries a diff and no reason (migration_fidelity's CHECKs)
		out.Item.Diff, out.Reason = []DiffEntry{{Field: it.Name, Source: "set_on_create_and_modify", Ours: v.reason}}, ""
	}
	return out
}

// knownColumns counts the columns this importer recognises.
func knownColumns(items []Item) int {
	n := 0
	for _, it := range items {
		if _, ok := admpColumns[strings.ToLower(it.Name)]; ok {
			n++
		}
	}
	return n
}

func columnsOnly(items []Item) bool {
	return !slices.ContainsFunc(items, func(it Item) bool { return it.Kind != wire.KindColumn })
}
