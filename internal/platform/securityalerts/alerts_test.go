package securityalerts

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authn"
)

func TestPermitRule(t *testing.T) {
	two, one := []string{"a", "b"}, []string{"a"}
	critical := Alert{Severity: "critical", Initiators: []string{"a"}, Subject: "b"}
	for name, c := range map[string]struct {
		a      Alert
		who    string
		owners []string
		want   Permit
	}{
		"initiator with another owner": {critical, "a", two, Refused},
		"subject with another owner":   {critical, "b", two, Refused},
		"sole owner initiator":         {critical, "a", one, NeedsStepUp},
		"sole owner subject":           {Alert{Severity: "critical", Subject: "a"}, "a", one, NeedsStepUp},
		"uninvolved owner":             {critical, "c", []string{"a", "c"}, Allowed},
		"non-owner":                    {critical, "z", two, Refused},
		"high, about the reader":       {Alert{Severity: "high", Initiators: []string{"a"}}, "a", two, Allowed},
	} {
		if got := permit(c.a, c.who, c.owners); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestSignInAlertNamesTheAccount(t *testing.T) {
	used := signIn(authn.AlertBanner{Event: authn.EventBreakGlassUsed, AccountID: "a"})
	if permit(used, "a", []string{"a", "b"}) != Refused || permit(used, "b", []string{"a", "b"}) != Allowed {
		t.Error("the break-glass account may not clear its own alert while another owner exists")
	}
	if got := signIn(authn.AlertBanner{Event: authn.EventBreakGlassFailures}); got.Severity != "high" || got.Subject != "" {
		t.Errorf("failures: %+v", got)
	}
}

func TestAcknowledgeActionDefines(t *testing.T) {
	a, err := Acknowledge()
	if err != nil {
		t.Fatal(err)
	}
	if d := a.Describe(); d.Permission != PermAcknowledge || d.StepUp {
		t.Errorf("descriptor: %+v", d)
	}
}
