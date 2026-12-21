package rbac

import (
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
)

// The compliance hold and agent policy Actions target rows of activeDIQ's own store. A tenant-wide
// grant must reach them; no built-in role other than tenant-owner may, and no directory grant may.
func TestLegalHoldAndAgentPolicyAreStoreTargets(t *testing.T) {
	const tn = "33333333-3333-4333-8333-333333333333" // ctxT's tenant
	for class, perms := range map[string][]authz.Permission{
		"legal_hold":   {"compliance.hold.set", "compliance.hold.release"},
		"agent_policy": {"agentfleet.policy.edit", "agentfleet.keyset.rotate"},
	} {
		tgt := authority.TargetRef{GUID: tn, Class: class}
		store := []Root{{Kind: TenantStore, Connection: tn, GUID: tn}}
		dir := []Root{{Kind: EntraTenant, Connection: conn, GUID: conn}}
		for _, perm := range perms {
			authorize := func(a Assignment) error {
				a.ID = "a1"
				z := az(t, a)
				return z.Authorize(ctxT(), human(acct), perm, tgt, authority.Facts{Exists: true})
			}
			if err := authorize(Assignment{TenantOwner: true, Roots: store}); err != nil {
				t.Errorf("tenant-owner, %s on %s: %v", perm, class, err)
			}
			if err := authorize(Assignment{Permissions: []authz.Permission{perm}, Roots: store}); err != nil {
				t.Errorf("explicit grant, %s on %s: %v", perm, class, err)
			}
			if err := authorize(Assignment{TenantOwner: true, Roots: dir}); !errors.Is(err, ErrDenied) {
				t.Errorf("directory root, %s on %s: %v", perm, class, err)
			}
			for _, r := range BuiltInRoles() {
				if r.Name == TenantOwnerRole {
					continue
				}
				if err := authorize(Assignment{Permissions: r.Permissions, Roots: store}); !errors.Is(err, ErrDenied) {
					t.Errorf("role %s, %s on %s: want denied, got %v", r.Name, perm, class, err)
				}
			}
		}
	}
}
