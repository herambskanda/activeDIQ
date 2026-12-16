package opalert

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

func TestHostileInputIsStorable(t *testing.T) {
	got := cleanFindings([]step.Tier0Finding{
		{Object: "22222222-2222-4222-8222-222222222222", Bases: []string{"C2", "designated", "CN=x\x00"}},
		{Object: "CN=Domain Admins,DC=x"},
	})
	if got[0].Object != "22222222-2222-4222-8222-222222222222" || strings.Join(got[0].Bases, ",") != "C2,designated,unclassified" {
		t.Fatalf("finding = %+v", got[0])
	}
	if got[1].Object != operation.InvalidObject || got[1].Bases == nil {
		t.Fatalf("finding = %+v", got[1])
	}
	if n := len(cleanFindings(make([]step.Tier0Finding, operation.MaxFindings+1))); n != operation.MaxFindings {
		t.Fatalf("findings = %d", n)
	}
	s := operation.BoundText("a\x00b\xff"+strings.Repeat("é", 100), 10)
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) || len(s) > 10 || !strings.HasPrefix(s, "ab") {
		t.Fatalf("bound = %q", s)
	}
}
