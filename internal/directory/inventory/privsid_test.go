package inventory

import "testing"

func TestIsPrivilegedGroupSID(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-21-1-2-3-512": true, "S-1-5-21-1-2-3-516": true, "S-1-5-21-1-2-3-518": true, "S-1-5-21-1-2-3-519": true,
		"S-1-5-21-1-2-3-521": true, "S-1-5-21-1-2-3-526": true, "S-1-5-21-1-2-3-527": true,
		"S-1-5-32-544": true, "S-1-5-32-548": true, "S-1-5-32-549": true, "S-1-5-32-550": true, "S-1-5-32-551": true,
		"S-1-5-21-1-2-3-5120": false, "S-1-5-21-1-2-3-51": false, "S-1-5-21-1-2-3-513": false,
		"S-1-5-21-1-2-512": false, "S-1-5-21-1-2-3-4-512": false, "S-1-5-21-1-2-x-512": false, "S-1-5-21-1--3-512": false,
		"S-1-5-32-545": false, "S-1-5-32-547": false, "S-1-5-22-1-2-3-512": false, "S-1-5-21-1-2-3-512 ": false,
		"x S-1-5-21-1-2-3-512": false, "Domain Admins": false, "": false,
	} {
		if got := isPrivilegedGroupSID(sid); got != want {
			t.Errorf("isPrivilegedGroupSID(%q) = %v, want %v", sid, got, want)
		}
	}
}
