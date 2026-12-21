package definitions

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

type env struct {
	accounts map[string][]Account // by assignee ID
	approve  map[string]bool
	noAcct   int
	err      error
}

func (e env) KnownAction(_ context.Context, id string) (bool, error) { return id != "nope", e.err }

// Scope, Role and Group know everything but "gone", and fold to lower case.
func (e env) Scope(_ context.Context, s Scope) (Scope, bool, error) {
	s.Object = strings.ToLower(s.Object)
	return s, s.Object != "gone", e.err
}
func (e env) Role(_ context.Context, id string) (string, bool, error) {
	return strings.ToLower(id), id != "gone", e.err
}
func (e env) Group(ctx context.Context, id string) (string, bool, error) { return e.Role(ctx, id) }
func (e env) Resolve(_ context.Context, a Assignee) ([]Account, error) {
	return e.accounts[a.ID], e.err
}
func (e env) MayApprove(_ context.Context, a string, _ AppliesTo) (bool, error) {
	return e.approve[a], e.err
}
func (e env) ManagersWithoutAccount(context.Context, AppliesTo) (int, []string, error) {
	return e.noAcct, []string{"m1"}, e.err
}

var (
	owner  = Assignee{Kind: AssigneeRole, ID: "tenant-owner"}
	role   = Assignee{Kind: AssigneeRole, ID: "approvers"}
	people = env{accounts: map[string][]Account{
		"tenant-owner": {{ID: "o", Kind: authority.Human}},
		"approvers":    {{ID: "a", Kind: authority.DirectoryUser}},
	}, approve: map[string]bool{"o": true}}
)

func preset() Definition {
	return ManagerApproves(10, []string{"ad.group.addMember"}, []Assignee{role})
}

func codes(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

// AC-05, AC-48 and the other FR-07 refusals.
func Test_publish_validation_findings(t *testing.T) {
	robot := env{accounts: map[string][]Account{"approvers": {{ID: "t", Kind: authority.APIToken}}}}
	cases := map[string]struct {
		edit  func(*Definition)
		env   env
		other []Published
		want  []string
	}{
		"preset publishes": {env: people, want: []string{FindingHoldsNotGoverned}},
		"no account and no fallback": {env: people, edit: func(d *Definition) {
			d.Stages[0].Fallback = nil
			d.Stages = append(d.Stages, Stage{Kind: StageApproval, Quorum: QuorumAny, Assignees: []Assignee{{Kind: AssigneeRole, ID: "empty"}}})
		}, want: []string{FindingNoFallback}},
		"empty static stage": {env: people, edit: func(d *Definition) {
			d.Stages = append(d.Stages, Stage{Kind: StageApproval, Quorum: QuorumAny, Assignees: []Assignee{{Kind: AssigneeRole, ID: "empty"}}})
		}, want: []string{FindingNoAccount, FindingKernelHold}},
		"empty fallback role": {env: env{}, want: []string{FindingNoAccount, FindingHoldsNotGoverned}},
		"order clash": {env: people, other: []Published{{ID: "other", Definition: Definition{Order: 10}}},
			want: []string{FindingOrderClash, FindingHoldsNotGoverned}},
		"own earlier version is no clash": {env: people, other: []Published{{ID: "d1", Definition: Definition{Order: 10}}}, want: []string{FindingHoldsNotGoverned}},
		"token assignee":                  {env: robot, want: []string{FindingNonPerson, FindingHoldsNotGoverned}},
		"lock out": {env: people, edit: func(d *Definition) { d.AppliesTo.Actions = []string{"workflow.definition.publish"} },
			want: []string{FindingLockOut, FindingHoldsNotGoverned}},
		"any action needs the owner too": {env: people, edit: func(d *Definition) { d.AppliesTo.Actions = nil },
			want: []string{FindingLockOut, FindingHoldsNotGoverned, FindingHelpdeskAction}},
		"repairable with the owner": {env: people, edit: func(d *Definition) {
			d.AppliesTo.Actions = []string{"workflow.definition.publish"}
			d.Stages[0].Fallback = []Assignee{owner}
		}, want: []string{FindingHoldsNotGoverned}},
		"manager cannot release a named hold": {env: people, edit: func(d *Definition) {
			d.AppliesTo.HoldReasons = slices.Clone(knownHolds)
			d.Stages[0].Fallback = []Assignee{owner}
		}, want: []string{FindingKernelHold}},
		"approvers may release": {env: people, edit: func(d *Definition) {
			d.AppliesTo.HoldReasons = slices.Clone(knownHolds)
			d.Stages[0] = Stage{Kind: StageApproval, Quorum: QuorumAny, Assignees: []Assignee{owner}}
		}},
		"one named hold": {env: people, edit: func(d *Definition) {
			d.AppliesTo.HoldReasons = []operation.HoldReason{operation.HoldIrreversible}
			d.Stages[0] = Stage{Kind: StageApproval, Quorum: QuorumAny, Assignees: []Assignee{owner}}
		}, want: []string{FindingPartialHolds}},
		"two levels must release": {env: people, edit: func(d *Definition) {
			d.Stages = append(d.Stages, Stage{Kind: StageApproval, Quorum: QuorumAny, Assignees: []Assignee{role}})
		}, want: []string{FindingKernelHold}},
		"all of a role must release": {env: people, edit: func(d *Definition) {
			d.Stages[0] = Stage{Kind: StageApproval, Quorum: QuorumAll, Assignees: []Assignee{role}}
		}, want: []string{FindingKernelHold}},
		"unknown scope": {env: people, edit: func(d *Definition) {
			d.AppliesTo.Scopes = []Scope{{Kind: ScopeOU, Connection: "c", Object: "gone"}}
		}, want: []string{FindingUnknownReference, FindingHoldsNotGoverned}},
		"unknown requester role": {env: people, edit: func(d *Definition) { d.AppliesTo.RequesterRoles = []string{"gone"} },
			want: []string{FindingUnknownReference, FindingHoldsNotGoverned}},
		"unknown requester group": {env: people, edit: func(d *Definition) { d.AppliesTo.RequesterGroups = []string{"gone"} },
			want: []string{FindingUnknownReference, FindingHoldsNotGoverned}},
		"owner fallback resolves to nobody": {env: env{accounts: map[string][]Account{"approvers": people.accounts["approvers"]}},
			edit: func(d *Definition) {
				d.AppliesTo.Actions = []string{"workflow.definition.publish"}
				d.Stages[0] = Stage{Kind: StageApproval, Quorum: QuorumAny, Assignees: []Assignee{role}, Fallback: []Assignee{owner}}
			}, want: []string{FindingLockOut, FindingHoldsNotGoverned}},
		"any quorum for managers": {env: people, edit: func(d *Definition) { d.Stages[0].Quorum = QuorumAny },
			want: []string{FindingAnyQuorumManager}},
		"unknown action": {env: people, edit: func(d *Definition) { d.AppliesTo.Actions = []string{"nope"} },
			want: []string{FindingUnknownAction, FindingHoldsNotGoverned}},
		"unknown origin": {env: people, edit: func(d *Definition) { d.AppliesTo.Origins = []string{"consol"} },
			want: []string{FindingShape}},
		"review after approval": {env: people, edit: func(d *Definition) {
			d.Stages = append(d.Stages, Stage{Kind: StageReview, Quorum: QuorumAny, Assignees: []Assignee{role}})
		}, want: []string{FindingShape}},
		"no approval stage": {env: people, edit: func(d *Definition) { d.Stages = nil }, want: []string{FindingLimit}},
		"expiry too short":  {env: people, edit: func(d *Definition) { d.ExpireAfterSeconds = 3599 }, want: []string{FindingLimit}},
		"expiry overflow":   {env: people, edit: func(d *Definition) { d.ExpireAfterSeconds = 1 << 62 }, want: []string{FindingLimit}},
		"itsm requester's manager": {env: people, edit: func(d *Definition) {
			d.AppliesTo.Origins = []string{"itsm"}
			d.Stages[0].Assignees = []Assignee{{Kind: AssigneeManagerOfRequester}}
		}, want: []string{FindingItsmRequesterManager}},
		"managers without account warns": {env: env{accounts: people.accounts, noAcct: 12},
			want: []string{FindingHoldsNotGoverned, FindingManagersNoAccount}},
	}
	warnings := []string{FindingManagersNoAccount, FindingHelpdeskAction, FindingHoldsNotGoverned}
	for name, c := range cases {
		d := preset()
		if c.edit != nil {
			c.edit(&d)
		}
		v, got, err := Validate(context.Background(), Draft{ID: "d1", Revision: 3, Definition: d}, c.other, c.env)
		if !slices.Equal(codes(got), c.want) {
			t.Errorf("%s: findings %v, want %v", name, codes(got), c.want)
		}
		refused := slices.ContainsFunc(c.want, func(s string) bool { return !slices.Contains(warnings, s) })
		if refused != errors.Is(err, ErrRefused) || refused == (v.ID() == "d1") {
			t.Errorf("%s: err %v, validated %q", name, err, v.ID())
		}
	}
}

func Test_publish_review_fails_closed_on_lookup_error(t *testing.T) {
	boom := errors.New("boom")
	v, _, err := Validate(context.Background(), Draft{ID: "d1", Definition: preset()}, nil, env{err: boom})
	if !errors.Is(err, boom) || v.ID() != "" {
		t.Fatalf("got %q, %v", v.ID(), err)
	}
}

func Test_decode_refuses_unknown_members(t *testing.T) {
	for _, raw := range []string{`{"nmae":"x"}`, `{"appliesTo":{"action":["a"]}}`, `{} {}`, `[]`} {
		if _, err := Decode([]byte(raw)); !errors.Is(err, ErrBadBody) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// A held operation keeps its configured levels: an unnamed definition that can release matches it.
func Test_match(t *testing.T) {
	pub := func(id string, order int, releases bool, a AppliesTo) Published {
		return Published{ID: id, Version: 1, ReleasesHolds: releases, Definition: Definition{Order: order, AppliesTo: a}}
	}
	ou := Scope{Kind: ScopeOU, Connection: "c", Object: "g"}
	all := []Published{
		pub("manager", 10, false, AppliesTo{Actions: []string{"a"}, Scopes: []Scope{ou}}),
		pub("two-level", 20, true, AppliesTo{Actions: []string{"a"}}),
		pub("held-only", 30, true, AppliesTo{HoldReasons: slices.Clone(knownHolds)}),
	}
	cases := []struct {
		s    Subject
		want string
	}{
		{Subject{Action: "a", Scopes: []Scope{ou}}, "manager"},
		{Subject{Action: "a"}, "two-level"},
		{Subject{Action: "a", Scopes: []Scope{ou}, HoldReason: operation.HoldIrreversible}, "two-level"},
		{Subject{Action: "a", HoldReason: operation.HoldStepUp}, "two-level"},
		{Subject{Action: "a", HoldReason: "a_reason_added_later"}, "two-level"},
		{Subject{Action: "b", HoldReason: operation.HoldBlastRadius}, "held-only"},
		{Subject{Action: "b"}, ""},
	}
	for _, c := range cases {
		if got, _ := Match(all, c.s); got.ID != c.want {
			t.Errorf("%+v: %q, want %q", c.s, got.ID, c.want)
		}
	}
	if _, ok := Match(nil, Subject{Action: "a"}); ok {
		t.Error("no definition must match nothing")
	}
}

func Test_review_stores_canonical_references(t *testing.T) {
	d := preset()
	d.AppliesTo.RequesterRoles = []string{"HelpDesk"}
	d.AppliesTo.Scopes = []Scope{{Kind: ScopeOU, Connection: "c", Object: "ABC"}}
	v, _, err := Validate(context.Background(), Draft{ID: "d1", Definition: d}, nil, people)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(v.Body())
	if err != nil || got.AppliesTo.RequesterRoles[0] != "helpdesk" || got.AppliesTo.Scopes[0].Object != "abc" {
		t.Fatalf("%+v %v", got.AppliesTo, err)
	}
}
