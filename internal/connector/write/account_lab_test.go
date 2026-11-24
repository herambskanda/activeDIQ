//go:build lab

package write

import (
	"fmt"
	"testing"

	"github.com/go-ldap/ldap/v3"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// CC-WK-24..27 (kinds 8-10) against Samba AD: `make lab-up && go test -tags lab ./internal/connector/write -run TestWKAccount`.
// Samba proves the LDAP shapes (replace lockoutTime 0, delete-old + add-new userAccountControl, the class
// matrix, the second-writer compare-and-set, the retry). A real lockout, the Windows acceptance of the
// lockoutTime write and the connector-identity Tier-0 case are Windows rows (CC-WK-24 W, 26 W, 27): T-1638.

const (
	kUnlock  = connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK
	kEnable  = connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE
	kDisable = connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE
)

func accountChange(k connectorv1.WriteKind) *connectorv1.WriteChange {
	switch k {
	case kUnlock:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_UserUnlock{UserUnlock: &connectorv1.UserUnlock{}}}
	case kEnable:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_AccountEnable{AccountEnable: &connectorv1.AccountEnable{}}}
	}
	return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_AccountDisable{AccountDisable: &connectorv1.AccountDisable{}}}
}

func TestWKAccountKinds(t *testing.T) {
	r := newWKRig(t)
	user := "CN=wkau," + r.ou
	// 546 = NORMAL_ACCOUNT | PASSWD_NOTREQD | ACCOUNTDISABLE: a disabled user that needs no password.
	r.adminAdd(user, "user", map[string][]string{"sAMAccountName": {"wkau"}, "userAccountControl": {"546"}})
	comp := "CN=wkac," + r.ou
	r.adminAdd(comp, "computer", map[string][]string{"sAMAccountName": {"wkac$"}, "userAccountControl": {"4098"}})
	grp := r.mkGroup("wkag", nil)
	uid, cid, gid := r.guidOf(user), r.guidOf(comp), r.guidOf(grp)
	uac := func(d string) string { return r.entry(d, "userAccountControl").GetAttributeValue("userAccountControl") }

	do := func(k connectorv1.WriteKind, id [16]byte) (*connectorv1.ApplyResponse, error) {
		return r.planApply(k, id, accountChange(k))
	}
	applied := func(what string, resp *connectorv1.ApplyResponse, err error) {
		t.Helper()
		wantApplied(t, what, resp, err)
	}

	t.Run("CC-WK-26 enable user and computer", func(t *testing.T) {
		resp, err := do(kEnable, uid)
		applied("enable user", resp, err)
		if got := uac(user); got != "544" {
			t.Fatalf("user uac %s", got)
		}
		resp, err = do(kEnable, cid)
		applied("enable computer", resp, err)
		if got := uac(comp); got != "4096" {
			t.Fatalf("computer uac %s", got)
		}
	})
	t.Run("CC-WK-26 second writer changes another bit", func(t *testing.T) {
		p := r.planReq(kDisable, uid, accountChange(kDisable))
		pr, err := r.plan(p)
		if err != nil {
			t.Fatal(err)
		}
		m := ldap.NewModifyRequest(user, nil)
		m.Replace("userAccountControl", []string{fmt.Sprint(544 | 0x10000)}) // DONT_EXPIRE_PASSWORD
		if err := r.admin.Modify(m); err != nil {
			t.Fatal(err)
		}
		_, err = r.apply(r.applyFrom(p, pr, nil))
		wantCode(t, "second writer", err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED)
		if got := uac(user); got != fmt.Sprint(544|0x10000) {
			t.Fatalf("second writer's bits lost: %s", got)
		}
	})
	t.Run("CC-WK-27 disable keeps other bits, retry is ALREADY_APPLIED", func(t *testing.T) {
		p := r.planReq(kDisable, uid, accountChange(kDisable))
		pr, err := r.plan(p)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := r.apply(r.applyFrom(p, pr, nil))
		applied("disable", resp, err)
		if got := uac(user); got != fmt.Sprint(546|0x10000) {
			t.Fatalf("uac %s", got)
		}
		resp, err = r.apply(r.applyFrom(p, pr, nil))
		if err != nil || resp.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED {
			t.Fatalf("retry: %v %v", err, resp.GetOutcome())
		}
		resp, err = do(kDisable, cid)
		applied("disable computer", resp, err)
		if got := uac(comp); got != "4098" {
			t.Fatalf("computer uac %s", got)
		}
	})
	t.Run("group is ClassNotAllowed", func(t *testing.T) {
		for _, k := range []connectorv1.WriteKind{kEnable, kDisable, kUnlock} {
			_, err := do(k, gid)
			wantRule(t, k.String(), err, "ClassNotAllowed")
		}
	})
	t.Run("CC-WK-24/25 unlock", func(t *testing.T) {
		_, err := do(kUnlock, cid)
		wantRule(t, "unlock computer", err, "ClassNotAllowed")
		m := ldap.NewModifyRequest(user, nil)
		m.Replace("lockoutTime", []string{"133500000000000000"})
		if err := r.admin.Modify(m); err != nil {
			t.Skipf("this DC does not accept an administrative lockoutTime write: %v", err)
		}
		resp, err := do(kUnlock, uid)
		applied("unlock", resp, err)
		if got := r.entry(user, "lockoutTime").GetAttributeValue("lockoutTime"); got != "0" {
			t.Fatalf("lockoutTime %q", got)
		}
	})
}
