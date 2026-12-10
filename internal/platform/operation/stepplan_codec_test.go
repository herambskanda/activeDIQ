package operation

import (
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// operation_steps.plan is this encoding: zero composite fields are absent, non-zero ones survive, and a
// JSON null reads back as zero (carried from the S1 checks).
func TestStepPlanCompositeRoundTrip(t *testing.T) {
	sub, err := step.SubjectOfObject("11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333")
	if err != nil {
		t.Fatal(err)
	}
	use, err := step.UseValue("member")
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]StepPlan{
		"zero": {Kind: "modify"},
		"set":  {Kind: "modify", Member: "test.member.a", MemberVersion: 3, Subject: sub, FromSubject: use},
	} {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{`"Member"`, `"MemberVersion"`, `"Subject"`, `"FromSubject"`} {
			if got := strings.Contains(string(b), f); got == (name == "zero") {
				t.Errorf("%s: field %s present = %v in %s", name, f, got, b)
			}
		}
		var out StepPlan
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if out.Member != in.Member || out.MemberVersion != in.MemberVersion || out.Subject != in.Subject || out.FromSubject != in.FromSubject {
			t.Errorf("%s: round trip changed the fields: %+v", name, out)
		}
	}
	var out StepPlan
	if err := json.Unmarshal([]byte(`{"Subject":null,"FromSubject":null}`), &out); err != nil || !out.Subject.IsZero() || !out.FromSubject.IsZero() {
		t.Errorf("null: %v %+v", err, out)
	}
	if err := json.Unmarshal([]byte(`{"Subject":""}`), &out); err == nil {
		t.Error(`an empty Subject string was accepted`)
	}
}
