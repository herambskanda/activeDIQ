package ad

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// The create read-back sends the planned RDN as a typed value (directory/client TestChildByRDNPinnedAndMarked);
// the connector turns that message into a filter through the AST, which escapes it (corpus LF-81).
func TestCreateVerifyHostileRdnUsesFilterBuilder(t *testing.T) {
	msg := &connectorv1.Filter{Node: &connectorv1.Filter_Equal{Equal: &connectorv1.Comparison{Attribute: "cn",
		Value: &connectorv1.FilterValue{Value: &connectorv1.FilterValue_Text{Text: "a,b+c)(cn=*"}}}}}
	f, err := ldapfilter.ParseFilterAST(msg, DefaultSchema(), nil, ldapfilter.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ldapfilter.Render(f, DefaultSchema())
	if want := `(cn=a,b+c\29\28cn=\2a)`; err != nil || string(got) != want {
		t.Fatalf("filter = %s (%v), want %s", got, err, want)
	}
}
