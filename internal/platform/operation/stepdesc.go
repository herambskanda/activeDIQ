package operation

import "github.com/skenzeriq/activediq/internal/platform/authz"

// preauthPerms is the permissions preauth decides one addressed object under. For a single Action it is the
// Action's own permission; a composite adds its members' (M2c-F0 owns this file and extends this function).
func preauthPerms(d Descriptor) []authz.Permission {
	return []authz.Permission{d.Permission}
}
