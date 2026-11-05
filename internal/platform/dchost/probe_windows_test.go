//go:build windows

package dchost

import "testing"

// Product types: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-osversioninfoexw
func TestRoleFromProductType(t *testing.T) {
	for pt, want := range map[byte]Role{1: RoleOther, 2: RoleDomainController, 3: RoleOther, 0: RoleOther} {
		if got := roleFromProductType(pt); got != want {
			t.Errorf("product type %d: got %v want %v", pt, got, want)
		}
	}
}
