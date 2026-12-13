package inventory

import "testing"

func TestExplorerNameIsTheRDNValueNeverAPath(t *testing.T) {
	for _, c := range []struct{ rdn, display, want string }{
		{"CN=Pat Example", "Other", "Pat Example"},
		{`OU=Sales\, EMEA`, "", "Sales, EMEA"},
		{"DC=corp", "", "corp"},
		{"", "Shown", "Shown"},
		{"CN=a,OU=b", "Shown", "Shown"},
		{"not an rdn", "", "not an rdn"},
	} {
		if got := explorerName(c.rdn, c.display); got != c.want {
			t.Errorf("explorerName(%q, %q) = %q, want %q", c.rdn, c.display, got, c.want)
		}
	}
}
