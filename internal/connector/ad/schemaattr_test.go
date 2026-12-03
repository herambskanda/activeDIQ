package ad

import "testing"

func TestSchemaAttributeSecretFromLiveFlags(t *testing.T) {
	never := func(string) bool { return false }
	for _, c := range []struct {
		flags  string
		secret bool
	}{{"0", false}, {"1", false}, {"128", true}, {"512", true}, {"4096", true}} {
		e := NewEntry("cn=x", map[string][][]byte{"lDAPDisplayName": {[]byte("custom")}, "searchFlags": {[]byte(c.flags)}})
		a, ok, err := schemaAttributeOf(e, never)
		if err != nil || !ok {
			t.Fatalf("flags %s: ok=%v err=%v", c.flags, ok, err)
		}
		if a.Secret != c.secret {
			t.Errorf("searchFlags %s: secret=%v want %v", c.flags, a.Secret, c.secret)
		}
	}
	e := NewEntry("cn=x", map[string][][]byte{"lDAPDisplayName": {[]byte("unicodePwd")}})
	if a, _, _ := schemaAttributeOf(e, func(string) bool { return true }); !a.Secret {
		t.Error("static-set member must stay secret")
	}
}
