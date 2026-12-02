package ad

import (
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/dn"
)

func TestPDCDecisionTable(t *testing.T) {
	head, err := dn.Parse("DC=lab,DC=test", dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("x")
	cases := []struct {
		name  string
		err   error
		code  Code
		valid []string
		route pdcRoute
		tri   Tri // checked for pdcByValid only
	}{
		{"names head", nil, "", []string{"DC=lab,DC=test", "CN=Schema,CN=Configuration,DC=lab,DC=test"}, pdcByValid, TriTrue},
		{"answered without head", nil, "", []string{"CN=Schema,CN=Configuration,DC=lab,DC=test"}, pdcByValid, TriFalse},
		{"answered empty: fSMORoleOwner not consulted", nil, "", nil, pdcByValid, TriFalse},
		{"Samba protocol refusal", boom, CodeProtocol, nil, pdcByOwner, TriUnknown},
		{"other error", boom, CodeUnreachable, nil, pdcFail, TriUnknown},
	}
	for _, c := range cases {
		r := pdcPath(c.err, c.code)
		if r != c.route {
			t.Errorf("%s: route %v want %v", c.name, r, c.route)
			continue
		}
		if r == pdcByValid {
			if got := pdcFromValid(c.valid, head); got != c.tri {
				t.Errorf("%s: %v want %v", c.name, got, c.tri)
			}
		}
	}
}
