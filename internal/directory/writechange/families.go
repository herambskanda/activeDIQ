package writechange

import (
	"slices"

	"github.com/skenzeriq/activediq/internal/directory/accountkind"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// The one table of which rights family (contract §8.4, threat model §6.3) a write needs. The families a
// verification asks about and the families a write gate reads both come from it. The account kinds own
// their rows (accountkind.Specs); the object lifecycle and membership kinds are here.

// objectFamilies: create, update and delete of an object, by class.
var objectFamilies = map[connectorv1.DirectoryObjectClass]connectorv1.RightsFamily{
	connectorv1.DirectoryObjectClass_DIRECTORY_OBJECT_CLASS_USER:                connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE,
	connectorv1.DirectoryObjectClass_DIRECTORY_OBJECT_CLASS_GROUP:               connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R6_GROUPS,
	connectorv1.DirectoryObjectClass_DIRECTORY_OBJECT_CLASS_COMPUTER:            connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R7_COMPUTERS,
	connectorv1.DirectoryObjectClass_DIRECTORY_OBJECT_CLASS_CONTACT:             connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R8_CONTACTS_OUS_MOVE,
	connectorv1.DirectoryObjectClass_DIRECTORY_OBJECT_CLASS_ORGANIZATIONAL_UNIT: connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R8_CONTACTS_OUS_MOVE,
}

// memberFamily: adding and removing a group member.
const memberFamily = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R6_GROUPS

// Families lists the rights families a write of the digest key needs. class is read for the object
// kinds only. An unknown key or class answers nil, which a gate must treat as "refuse".
func Families(key string, class connectorv1.DirectoryObjectClass) []connectorv1.RightsFamily {
	switch key {
	case KeyObjectCreate, KeyObjectUpdate, KeyObjectDelete:
		if f, ok := objectFamilies[class]; ok {
			return []connectorv1.RightsFamily{f}
		}
		return nil
	case KeyGroupMemberAdd, KeyGroupMemberRemove:
		return []connectorv1.RightsFamily{memberFamily}
	}
	if s, ok := accountkind.ByKey(key); ok {
		return slices.Clone(s.Families)
	}
	return nil
}

// WriteFamilies is every family a write of this build needs, sorted: the set a verification of an AD
// forest asks about. R9 (restore) is in no row: it is just-in-time only (threat model §6.3).
func WriteFamilies() []connectorv1.RightsFamily {
	out := []connectorv1.RightsFamily{memberFamily}
	for _, f := range objectFamilies {
		out = append(out, f)
	}
	for _, s := range accountkind.Specs() {
		out = append(out, s.Families...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
