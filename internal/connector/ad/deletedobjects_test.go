package ad

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/dn"
)

func TestDeletedObjectsDN(t *testing.T) {
	const head = "DC=corp,DC=example,DC=com"
	const guid = "18E2EA80684F11D2B9AA00C04F79F805"
	good := "CN=Deleted Objects," + head
	cases := []struct {
		name   string
		values []string
		want   string // "" = refused
	}{
		{"exact", []string{"B:32:" + guid + ":" + good}, good},
		{"prefix is case-insensitive", []string{"b:32:" + "18e2ea80684f11d2b9aa00c04f79f805" + ":" + good}, good},
		{"rdn is case-insensitive", []string{"B:32:" + guid + ":cn=deleted objects," + head}, "cn=deleted objects," + head},
		{"other well-known GUID ignored", []string{"B:32:AA312825768811D1ADED00C04FD8D5CD:CN=Computers," + head}, ""},
		{"no values", nil, ""},
		{"other GUID ignored, ours accepted", []string{"B:32:AA312825768811D1ADED00C04FD8D5CD:CN=Computers," + head, "B:32:" + guid + ":" + good}, good},
		{"different parent refused", []string{"B:32:" + guid + ":CN=Deleted Objects,DC=evil,DC=com"}, ""},
		{"nested one level deeper refused", []string{"B:32:" + guid + ":CN=Deleted Objects,CN=Users," + head}, ""},
		{"nested beneath the container refused", []string{"B:32:" + guid + ":CN=x,CN=Deleted Objects," + head}, ""},
		{"head itself refused", []string{"B:32:" + guid + ":" + head}, ""},
		{"wrong RDN refused", []string{"B:32:" + guid + ":CN=Users," + head}, ""},
		{"wrong RDN type refused", []string{"B:32:" + guid + ":OU=Deleted Objects," + head}, ""},
		{"unparsable DN refused", []string{"B:32:" + guid + ":CN=Deleted Objects,,DC=com"}, ""},
		{"empty DN refused", []string{"B:32:" + guid + ":"}, ""},
		{"wrong length marker ignored", []string{"B:30:" + guid + ":" + good}, ""},
		{"first matching value decides (refusal is not skipped)", []string{"B:32:" + guid + ":CN=Deleted Objects,DC=evil,DC=com", "B:32:" + guid + ":" + good}, ""},
		{"first matching value decides (accepted)", []string{"B:32:" + guid + ":" + good, "B:32:" + guid + ":CN=Deleted Objects,DC=evil,DC=com"}, good},
	}
	h, err := dn.Parse(head, dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := deletedObjectsDN(tc.values, h)
			if tc.want == "" {
				if ok {
					t.Fatalf("accepted %q", got.String())
				}
				return
			}
			if !ok {
				t.Fatal("refused a valid value")
			}
			want, err := dn.Parse(tc.want, dn.Strict)
			if err != nil {
				t.Fatal(err)
			}
			if !dn.Equal(got, want) {
				t.Fatalf("got %q, want %q", got.String(), tc.want)
			}
		})
	}
}
