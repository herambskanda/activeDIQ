package operation

// O8.compat.single-action (ADR-0005, Amendment 2026-12-09, A9 and A11). The composite plan adds fields
// to StepPlan and to the plan hash. A single-Action operation must not notice: its plan hash, its step
// digests and the bytes stored in operation_steps.plan stay what they were. The values below were taken
// from the UNCHANGED code at 594af79d4 (the internal/ tree is the same as at 1d09f35a3 and 0566540c3),
// before any composite code existed. They are golden: a later slice that moves one of them has changed
// what existing approvals and stored plans mean, and must fix its code, never these values.
//
// What is pinned here is pure (no database): the hash checkPlan computes, the digest stepDigest
// computes, and the bytes submit.go hands to the plan column (json.Marshal with Deterministic).
// TestCompatStoredPlanThroughPostgres pins the same stored column through a real submit.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

type compatFixture struct {
	name  string
	d     Descriptor
	steps []StepPlan
}

// compatBulkSteps is the 5,000-item bulk kernel Action's plan: one step per item, two phases, so the
// stable sort by phase is part of what is pinned. It is generated, not stored, and deterministic.
func compatBulkSteps() []StepPlan {
	steps := make([]StepPlan, 5000)
	for i := range steps {
		steps[i] = StepPlan{
			Target: authority.TargetRef{Connection: "conn-1", GUID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Class: "user", NC: "DC=corp,DC=example"},
			Kind:   "ldap.modify", Reversibility: Reversible, Phase: i % 2,
			Diff: []Change{{Attribute: "title", Before: []string{fmt.Sprintf("old-%d", i)}, After: []string{fmt.Sprintf("new-%d", i)}}},
		}
	}
	return steps
}

func compatFixtures() []compatFixture {
	return []compatFixture{
		{
			name: "ad.user.update",
			d: Descriptor{ID: "ad.user.update", Version: 1, Permission: "objects.user.update", Target: TargetAD, TargetClass: "user",
				Reversibility: Reversible, AuditKind: "ad.user.updated"},
			steps: []StepPlan{{
				Target: authority.TargetRef{Connection: "conn-1", GUID: "11111111-1111-4111-8111-111111111111", Class: "user", NC: "DC=corp,DC=example"},
				Kind:   "ldap.modify", Reversibility: Reversible, Phase: 0,
				Diff:          []Change{{Attribute: "set:title", Before: []string{"Analyst"}, After: []string{"Senior Analyst"}}, {Attribute: "set:department", Before: nil, After: []string{"Finance"}}},
				Preconditions: []string{"title=Analyst"},
				Payload:       []byte(`{"dn":"CN=A,OU=Users"}`),
			}},
		},
		{
			name: "kernel.bulk.5000",
			d: Descriptor{ID: "operationtest.bulk.set", Version: 3, Permission: "objects.user.update", Target: TargetAD, TargetClass: "user",
				Reversibility: Reversible, AuditKind: "ad.user.updated"},
			steps: compatBulkSteps(),
		},
		{
			name: "ad.user.resetPassword",
			d: Descriptor{ID: "ad.user.resetPassword", Version: 1, Permission: "objects.user.resetPassword", Target: TargetAD, TargetClass: "user",
				Reversibility: Irreversible, AuditKind: "ad.user.password_reset", SecretInput: true, StepUp: true},
			steps: []StepPlan{{
				Target: authority.TargetRef{Connection: "conn-1", GUID: "22222222-2222-4222-8222-222222222222", Class: "user", NC: "DC=corp,DC=example"},
				Kind:   "ldap.modify", Reversibility: Irreversible, ReversibilityReason: "password", Credential: true,
				// Before and After are set so the test also pins that checkPlan strips a secret's values.
				Diff: []Change{{Attribute: "set:unicodePwd", Secret: true, Before: []string{"must-not-survive"}, After: []string{"must-not-survive"}}},
			}},
		},
	}
}

// compatObserved is what a fixture produces on the code under test.
type compatObserved struct {
	PlanHash string
	First    string // stepDigest of the first step (after the phase sort), hex
	Last     string // stepDigest of the last step, hex
	Digests  string // sha256 over every step digest in order, hex
	Stored0  string // the bytes stored for the first step
	StoredN  string // the bytes stored for the last step
	Stored   string // sha256 over every stored plan in order, hex
}

func observeCompat(t *testing.T, fx compatFixture) compatObserved {
	t.Helper()
	r := &Runner{cfg: Config{SecretAttr: testSecretAttr}}
	u := &run{r: r, d: fx.d}
	steps := fx.steps // fixtures are built fresh per call: checkPlan may strip a secret's values in place
	if err := u.checkPlan(steps); err != nil {
		t.Fatalf("%s: checkPlan: %v", fx.name, err)
	}
	dg, st := sha256.New(), sha256.New()
	var first, last, s0, sN string
	for i, sp := range steps {
		d := stepDigest(sp)
		b, err := json.Marshal(sp, json.Deterministic(true)) // the call at submit.go:588
		if err != nil {
			t.Fatalf("%s: marshal: %v", fx.name, err)
		}
		dg.Write(d[:])
		st.Write(b)
		if i == 0 {
			first, s0 = hex.EncodeToString(d[:]), string(b)
		}
		if i == len(steps)-1 {
			last, sN = hex.EncodeToString(d[:]), string(b)
		}
	}
	return compatObserved{PlanHash: u.planHash, First: first, Last: last, Digests: hex.EncodeToString(dg.Sum(nil)),
		Stored0: s0, StoredN: sN, Stored: hex.EncodeToString(st.Sum(nil))}
}

// compatGolden is pinned from the unchanged code; see the file comment.
var compatGolden = map[string]compatObserved{
	"ad.user.update": {
		PlanHash: "9e66537fb7c4048945236f2365e8191499d9e3f8126a24baa40a55b3b1879949",
		First:    "ebb82cce83999a426ef1c01c0dfcd167631f6395a6e6f7b5ef05648b14b6c2d8",
		Last:     "ebb82cce83999a426ef1c01c0dfcd167631f6395a6e6f7b5ef05648b14b6c2d8",
		Digests:  "890ddd7cfe5b2d90533bd773032c38795d1f2ef2491c661eb61674a14e287ad2",
		Stored0:  "{\"Target\":{\"Connection\":\"conn-1\",\"GUID\":\"11111111-1111-4111-8111-111111111111\",\"Class\":\"user\",\"Parent\":\"\",\"RDN\":\"\",\"NC\":\"DC=corp,DC=example\"},\"Kind\":\"ldap.modify\",\"Diff\":[{\"Attribute\":\"set:title\",\"Before\":[\"Analyst\"],\"After\":[\"Senior Analyst\"],\"Secret\":false},{\"Attribute\":\"set:department\",\"Before\":[],\"After\":[\"Finance\"],\"Secret\":false}],\"Preconditions\":[\"title=Analyst\"],\"Reversibility\":\"reversible\",\"ReversibilityReason\":\"\",\"Phase\":0,\"Payload\":\"eyJkbiI6IkNOPUEsT1U9VXNlcnMifQ==\",\"Credential\":false}",
		StoredN:  "{\"Target\":{\"Connection\":\"conn-1\",\"GUID\":\"11111111-1111-4111-8111-111111111111\",\"Class\":\"user\",\"Parent\":\"\",\"RDN\":\"\",\"NC\":\"DC=corp,DC=example\"},\"Kind\":\"ldap.modify\",\"Diff\":[{\"Attribute\":\"set:title\",\"Before\":[\"Analyst\"],\"After\":[\"Senior Analyst\"],\"Secret\":false},{\"Attribute\":\"set:department\",\"Before\":[],\"After\":[\"Finance\"],\"Secret\":false}],\"Preconditions\":[\"title=Analyst\"],\"Reversibility\":\"reversible\",\"ReversibilityReason\":\"\",\"Phase\":0,\"Payload\":\"eyJkbiI6IkNOPUEsT1U9VXNlcnMifQ==\",\"Credential\":false}",
		Stored:   "d08fb91dde5a507155babac07138efc04f9631b328892fd51ece3a684fb1aaad",
	},
	"kernel.bulk.5000": {
		PlanHash: "513a958349d7241506138c8a52e735363239383b507f22602655d936c7ecd16f",
		First:    "ead0c618f4c7507d0625a97e508e9bff879462fc07f24c862abab70d0568d4c7",
		Last:     "5c8966c30718fbbf823033625a7c24e8e8d5b2401e639cf2071ad748fccea07f",
		Digests:  "b3341f2c17bcadba82d6718746a6b52a0bb0a41b04b2b797cfced1b1ed052ebf",
		Stored0:  "{\"Target\":{\"Connection\":\"conn-1\",\"GUID\":\"00000000-0000-4000-8000-000000000000\",\"Class\":\"user\",\"Parent\":\"\",\"RDN\":\"\",\"NC\":\"DC=corp,DC=example\"},\"Kind\":\"ldap.modify\",\"Diff\":[{\"Attribute\":\"title\",\"Before\":[\"old-0\"],\"After\":[\"new-0\"],\"Secret\":false}],\"Preconditions\":[],\"Reversibility\":\"reversible\",\"ReversibilityReason\":\"\",\"Phase\":0,\"Payload\":\"\",\"Credential\":false}",
		StoredN:  "{\"Target\":{\"Connection\":\"conn-1\",\"GUID\":\"00000000-0000-4000-8000-000000004999\",\"Class\":\"user\",\"Parent\":\"\",\"RDN\":\"\",\"NC\":\"DC=corp,DC=example\"},\"Kind\":\"ldap.modify\",\"Diff\":[{\"Attribute\":\"title\",\"Before\":[\"old-4999\"],\"After\":[\"new-4999\"],\"Secret\":false}],\"Preconditions\":[],\"Reversibility\":\"reversible\",\"ReversibilityReason\":\"\",\"Phase\":1,\"Payload\":\"\",\"Credential\":false}",
		Stored:   "3b1fdfbb808a9bc9ddc197360f5541ea6ac185a93c1cc9e1da25a57b1069bf6a",
	},
	"ad.user.resetPassword": {
		PlanHash: "4afffe5d88e9eeb5a8248bf4005bc64f358d0f742fe3fc6d5b1cab77a8026139",
		First:    "c268f1d48c1d99d50399ba9db9d7f191e0c99f7210e3ff9a90d40d02aeb76e29",
		Last:     "c268f1d48c1d99d50399ba9db9d7f191e0c99f7210e3ff9a90d40d02aeb76e29",
		Digests:  "7308be1d5625bb77c40d739fce4ce6d79b775d49e2abe6d351239882757159dc",
		Stored0:  "{\"Target\":{\"Connection\":\"conn-1\",\"GUID\":\"22222222-2222-4222-8222-222222222222\",\"Class\":\"user\",\"Parent\":\"\",\"RDN\":\"\",\"NC\":\"DC=corp,DC=example\"},\"Kind\":\"ldap.modify\",\"Diff\":[{\"Attribute\":\"set:unicodePwd\",\"Before\":[],\"After\":[],\"Secret\":true}],\"Preconditions\":[],\"Reversibility\":\"irreversible\",\"ReversibilityReason\":\"password\",\"Phase\":0,\"Payload\":\"\",\"Credential\":true}",
		StoredN:  "{\"Target\":{\"Connection\":\"conn-1\",\"GUID\":\"22222222-2222-4222-8222-222222222222\",\"Class\":\"user\",\"Parent\":\"\",\"RDN\":\"\",\"NC\":\"DC=corp,DC=example\"},\"Kind\":\"ldap.modify\",\"Diff\":[{\"Attribute\":\"set:unicodePwd\",\"Before\":[],\"After\":[],\"Secret\":true}],\"Preconditions\":[],\"Reversibility\":\"irreversible\",\"ReversibilityReason\":\"password\",\"Phase\":0,\"Payload\":\"\",\"Credential\":true}",
		Stored:   "41d6680b7ae44c92ff4d5c9680c794c08991b4c76c710fb4bbc99f6791eaff3d",
	},
}

// Test_compat_single_action_golden is the O8.compat.single-action clause for the pure encodings.
func Test_compat_single_action_golden(t *testing.T) {
	for _, fx := range compatFixtures() {
		t.Run(fx.name, func(t *testing.T) {
			got := observeCompat(t, fx)
			want, ok := compatGolden[fx.name]
			if !ok {
				t.Fatalf("no golden for %s", fx.name)
			}
			if got != want {
				t.Errorf("single-Action encoding changed for %s.\ngot  %#v\nwant %#v", fx.name, got, want)
			}
		})
	}
}
