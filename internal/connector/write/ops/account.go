package ops

import (
	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
)

// ClearLockout is the USER_UNLOCK write (contract §8.10.3 kind 8): one Modify, one replace of
// lockoutTime with 0, the documented way to unlock (KB 305144). No other attribute.
func ClearLockout(m ad.Modifier, dn string) error {
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("lockoutTime", []string{"0"})
	return m.Modify(req)
}

// SwapUAC is the ACCOUNT_ENABLE / ACCOUNT_DISABLE write (kinds 9 and 10): one Modify that deletes the
// userAccountControl value just read and adds the computed one. The delete names the old value, so a
// change to any bit by a second writer fails the request (noSuchAttribute) instead of being
// overwritten: a compare-and-set, not a replace.
func SwapUAC(old, updated string) ad.ModifySender {
	return func(m ad.Modifier, dn string) error {
		req := ldap.NewModifyRequest(dn, nil)
		req.Delete("userAccountControl", []string{old})
		req.Add("userAccountControl", []string{updated})
		return m.Modify(req)
	}
}
