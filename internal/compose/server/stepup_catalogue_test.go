package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/module/moduletest"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// stepUpTable is the §7.4 table (TM-D16 part 1) as far as its operations exist. An operation of the
// table joins here in the change that adds it, with the row it implements. Rows with no operation yet
// (LAPS/BitLocker reveal, RBAC changes, API token and enrollment-token creation, IdP configuration,
// audit export and retention, break-glass use, authority
// factor approval) are not listed, and each of those tickets adds its row and sets Descriptor.StepUp (or StepUpWhen when the row applies only to some inputs).
var stepUpTable = map[operation.ActionID]string{
	// Publishing decides who may approve later changes; the handler and the runner refuse a stale session.
	"workflow.definition.publish":            "Publishing an approval workflow definition (spec e2-8 FR-07)",
	"connections.tier0_override.acknowledge": "The Tier-0 override acknowledgement (TM-D1)",
	// createConnection binds a directory credential; activate is a route, held by the connections.manage step-up row.
	"connections.connection.create": "Directory credential and connection changes: creating a connection",
	// The token admits a connector component and routes the connection's directory traffic to it (M2a-F3 S3).
	"connections.connector_token.issue": "Directory credential and connection changes: issuing a connector enrolment token (§7.5)",
	// Lifting a reconcile mass-delete refusal (T-1298) lets one reconcile delete past the 20% safety net.
	// Managed roots widen what the product may write in the directory (M2b-F11 S2b).
	"connections.managedroots.update":     "Directory credential and connection changes: the objects a connection may be written in",
	"connections.mass_delete.acknowledge": "Acknowledging a reconcile mass-delete refusal (T-1298)",
	"connections.hybrid_link.confirm":     "HybridLink confirmation (connections.hybrid_link.confirm)",
	// Declare writes a confirmed link directly, skipping proposed: the same cross-directory authority
	// path as confirm, so it carries the same flag.
	"connections.hybrid_link.declare": "HybridLink declaration confirms without a proposal; same path as confirm",
	// Re-confirming a correlation held for reconfirm_required (TM-D17 rule 4 (g)) is an irreversible
	// cross-directory authority decision; it also requires a current tenant-owner.
	"connections.correlation.reconfirm": "Correlation re-confirmation (TM-D17 rule 4 (g))",
	"inventory.tier0_designation.set":   "Designating or un-designating tier0 objects (§6.4)",
	// Legal holds (T-0605): lifting one lets the next retention purge destroy evidence, and placing one
	// withholds data from erasure; both are a compliance officer's act and need a fresh MFA.
	"compliance.hold.set":     "Placing a legal hold on a personal subject",
	"compliance.hold.release": "Releasing a legal hold (lets the retention purge destroy evidence)",
	// notify.settings.update widens the allowed recipient domains and re-points the SMTP relay (TM-D30 SX-7).
	"notify.settings.update": "Widening allowed recipient domains / re-pointing the SMTP relay (TM-D30 SX-7)",
	// Setting the relay's AUTH identity decides which account the tenant's mail is sent as (T-1002).
	"notify.settings.credentials.set": "Setting the SMTP relay's AUTH credentials (DM-82.I1)",
	// RBAC changes (§7.4): every role or assignment change is a step-up operation.
	// Resetting a password is a credential change and needs the OTP-before-reset rule of ENH-09 (TM-D16).
	"ad.user.resetPassword": "Password reset (TM-D16; ENH-09 OTP-before-reset)",
	// A computer account reset takes the machine off the domain and cannot be undone (TM-D28 class reset_computer, §7.4).
	"ad.computer.resetAccount":     "Computer account reset (TM-D28 reset_computer; no default grant)",
	"delegation.role.create":       "RBAC change: creating a custom role",
	"delegation.role.update":       "RBAC change: editing a custom role's permissions",
	"delegation.assignment.grant":  "RBAC change: granting an assignment",
	"delegation.assignment.revoke": "RBAC change: revoking an assignment",
	// Host-agent policy (T-0599, ADR-0007): the policy every DC agent enforces and the key that signs it.
	"agentfleet.policy.edit":   "Editing the addc password and event policy every DC agent enforces",
	"agentfleet.keyset.rotate": "Rotating the agent policy signing key (suspected exposure)",
}

// inOperationStepUp maps a StepUp Action to the one HTTP operation that enforces step-up itself, so it
// has no stepUp row in policy.yaml.
var inOperationStepUp = map[operation.ActionID]string{
	// handler/runner refuse and audit; TestPublishDraft
	"workflow.definition.publish": "publishWorkflowDefinition",
}

func catalogue(t *testing.T) []operation.Descriptor {
	t.Helper()
	var all []operation.Action
	for _, m := range generatedModules(platform.Deps{}, directory.Services{}) {
		c, err := moduletest.Register(m.Module)
		if err != nil {
			t.Fatalf("register %s: %v", m.ID, err)
		}
		all = append(all, c.Actions()...)
	}
	reg, err := operation.NewRegistry(all...)
	if err != nil {
		t.Fatal(err)
	}
	return reg.Catalogue()
}

// Every table operation that exists carries the flag (static StepUp, or the input-conditional
// StepUpWhen of TM-D30), and no operation carries it unlisted, so the
// table and the catalogue cannot drift in either direction.
func Test_stepup_flag_catalogue_matches_table(t *testing.T) {
	for _, v := range stepUpViolations(catalogue(t), stepUpTable) {
		t.Error(v)
	}
}

// stepUpViolations compares a catalogue with a §7.4 table in both directions.
func stepUpViolations(cat []operation.Descriptor, table map[operation.ActionID]string) []string {
	var bad []string
	byID := map[operation.ActionID]operation.Descriptor{}
	for _, d := range cat {
		byID[d.ID] = d
	}
	for id, why := range table {
		d, ok := byID[id]
		switch {
		case !ok:
			bad = append(bad, fmt.Sprintf("table operation %s (%s) is not in the catalogue: remove it from the table or register it", id, why))
		case !d.StepUp && d.StepUpWhen == nil:
			bad = append(bad, fmt.Sprintf("%s (%s) is in the §7.4 table but its Descriptor has neither StepUp nor StepUpWhen", id, why))
		}
	}
	for _, d := range cat {
		if _, listed := table[d.ID]; (d.StepUp || d.StepUpWhen != nil) && !listed {
			bad = append(bad, fmt.Sprintf("%s carries StepUp or StepUpWhen but is not in stepUpTable: add its §7.4 row", d.ID))
		}
		if d.StepUp && d.StepUpWhen != nil {
			bad = append(bad, fmt.Sprintf("%s carries both StepUp and StepUpWhen; they are mutually exclusive (TM-D30)", d.ID))
		}
	}
	return bad
}

// The check bites on the predicate in both directions (TM-D30).
func Test_stepup_check_covers_predicate_descriptors(t *testing.T) {
	pred := func(operation.Input) (bool, error) { return true, nil }
	cond := operation.Descriptor{ID: "x.sched.create", StepUpWhen: pred}
	plain := operation.Descriptor{ID: "x.sched.delete"}
	if bad := stepUpViolations([]operation.Descriptor{cond}, map[operation.ActionID]string{}); len(bad) != 1 {
		t.Errorf("predicate without a row: %v", bad)
	}
	if bad := stepUpViolations([]operation.Descriptor{plain}, map[operation.ActionID]string{plain.ID: "row"}); len(bad) != 1 {
		t.Errorf("row without a flag or predicate: %v", bad)
	}
	if bad := stepUpViolations([]operation.Descriptor{cond}, map[operation.ActionID]string{cond.ID: "row"}); len(bad) != 0 {
		t.Errorf("predicate with its row: %v", bad)
	}
	both := operation.Descriptor{ID: "x.sched.update", StepUp: true, StepUpWhen: pred}
	if bad := stepUpViolations([]operation.Descriptor{both}, map[operation.ActionID]string{both.ID: "row"}); len(bad) != 1 {
		t.Errorf("both: %v", bad)
	}
}

// groupTargetViolations lists the Actions that hold a group-membership permission without declaring the
// group class as their target.
func groupTargetViolations(cat []operation.Descriptor) []string {
	special := map[authz.Permission]bool{}
	for _, p := range rbac.GroupMembershipPermissions {
		special[p] = true
	}
	var bad []string
	for _, d := range cat {
		if special[d.Permission] && d.TargetClass != "group" {
			bad = append(bad, string(d.ID))
		}
	}
	return bad
}

// TM-D18: the group-membership guard computes reach from the authorisation Target, so every Action that
// changes who a group reaches must declare the group class as its target. An Action aimed at the member
// (the natural LDAP shape) would compute reach from the wrong object.
func Test_group_membership_actions_target_the_group(t *testing.T) {
	if bad := groupTargetViolations(catalogue(t)); len(bad) > 0 {
		t.Errorf("group-membership Actions without TargetClass \"group\": %v", bad)
	}
}

// T-1586 AC1: the membership Actions are in the catalogue, so the fitness check above covers them, and
// the permission each declares is the one the connector contract §8.10.3 fixes (GM1).
func Test_group_membership_actions_are_in_the_catalogue(t *testing.T) {
	want := map[operation.ActionID]authz.Permission{
		"ad.group.addMember":    "objects.group.add_member",
		"ad.group.nestGroup":    "objects.group.nest",
		"ad.group.removeMember": "objects.group.remove_member",
	}
	for _, d := range catalogue(t) {
		if p, ok := want[d.ID]; ok {
			if d.Permission != p || d.TargetClass != "group" {
				t.Errorf("%s: permission %s class %q", d.ID, d.Permission, d.TargetClass)
			}
			delete(want, d.ID)
		}
	}
	for id := range want {
		t.Errorf("%s is not registered", id)
	}
}

// The check bites: a member-targeted Action, or one with no class, is reported.
func Test_group_target_check_rejects_member_targets(t *testing.T) {
	cat := []operation.Descriptor{
		{ID: "x.group.add", Permission: "objects.group.add_member", TargetClass: "user"},
		{ID: "x.group.nest", Permission: "objects.group.nest"},
		{ID: "x.user.primary", Permission: "objects.user.set_primary_group", TargetClass: "group"},
		{ID: "x.user.reset", Permission: "objects.user.reset_password", TargetClass: "user"},
	}
	if bad := groupTargetViolations(cat); len(bad) != 2 || bad[0] != "x.group.add" || bad[1] != "x.group.nest" {
		t.Fatalf("got %v", bad)
	}
}

// The control_plane flag is the authz.NeverCrosses rule made visible in the catalogue: an Action carries
// it if and only if its permission is in a never-crosses family.
func Test_control_plane_flag_catalogue_matches_never_crosses(t *testing.T) {
	cat := catalogue(t)
	flagged := 0
	for _, d := range cat {
		if d.ControlPlane && !authz.NeverCrosses(d.Permission) {
			t.Errorf("%s (permission %s) is flagged control_plane but its permission is not in a never-crosses family", d.ID, d.Permission)
		}
		if authz.NeverCrosses(d.Permission) && !d.ControlPlane {
			t.Errorf("%s (permission %s) is in a never-crosses family and must be flagged control_plane", d.ID, d.Permission)
		}
		if d.ControlPlane {
			flagged++
		}
	}
	for _, id := range []operation.ActionID{"delegation.role.create", "delegation.role.update", "delegation.assignment.grant", "delegation.assignment.revoke"} {
		found := false
		for _, d := range cat {
			found = found || (d.ID == id && d.ControlPlane)
		}
		if !found {
			t.Errorf("%s is not in the catalogue flagged control_plane", id)
		}
	}
	if flagged == 0 {
		t.Error("no Action is flagged control_plane")
	}
}

// T-0617: every registered Action decodes its input strictly. An input with an extra member is refused
// with ErrInvalid before Plan's own logic runs, so a mistyped or drifted member can never be dropped
// silently (an expiring grant becoming permanent).
func Test_every_action_plan_refuses_unknown_input_member(t *testing.T) {
	var all []operation.Action
	for _, m := range generatedModules(platform.Deps{}, directory.Services{}) {
		c, err := moduletest.Register(m.Module)
		if err != nil {
			t.Fatalf("register %s: %v", m.ID, err)
		}
		all = append(all, c.Actions()...)
	}
	if len(all) == 0 {
		t.Fatal("no actions registered")
	}
	for _, a := range all {
		id := a.Describe().ID
		_, err := a.Plan(context.Background(), operation.PlanContext{}, operation.Input(`{"__unknown_member__":1}`))
		if !errors.Is(err, operation.ErrInvalid) {
			t.Errorf("%s: Plan with an unknown input member returned %v, want ErrInvalid", id, err)
		}
	}
}

// stepUpPolicyGaps lists the StepUp Actions whose permission is declared (x-permission) by an operation
// of the contract document but has no stepUp row. The routed set comes from the document itself, never
// from a hand-kept list: a route may declare any built-in role permission. An Action whose permission no
// operation declares yet cannot have a row (fitness-api A13 fails a row naming nothing); its row enters
// with its route. The Actions of inOperation are skipped by ID.
func stepUpPolicyGaps(cat []operation.Descriptor, rows []string, doc apihost.Document, inOperation map[operation.ActionID]string) []string {
	var routed []string
	for _, op := range doc.Operations() {
		routed = append(routed, op.Permission)
	}
	var bad []string
	for _, d := range cat {
		p := string(d.Permission)
		if _, ok := inOperation[d.ID]; ok {
			continue
		}
		if d.StepUp && slices.Contains(routed, p) && !slices.Contains(rows, p) {
			bad = append(bad, string(d.ID))
		}
	}
	return bad
}

// A permission of a StepUp Action that has an HTTP route must be a stepUp row of policy.yaml: apihost
// asks that list, and a route whose permission is missing from it would run on a stale session
// (T-0199 carried requirement; test step_up_permissions_all_in_policy).
func Test_step_up_permissions_all_in_policy(t *testing.T) {
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	cat := catalogue(t)
	for id, operationID := range inOperationStepUp {
		i := slices.IndexFunc(cat, func(d operation.Descriptor) bool { return d.ID == id })
		if i < 0 || !cat[i].StepUp {
			t.Errorf("inOperationStepUp: %s is not a StepUp Action", id)
			continue
		}
		if !slices.ContainsFunc(doc.Operations(), func(op apihost.Operation) bool {
			return op.ID == operationID && op.Permission == string(cat[i].Permission)
		}) {
			t.Errorf("inOperationStepUp: operation %s does not carry the permission %s of %s", operationID, cat[i].Permission, id)
		}
	}
	if bad := stepUpPolicyGaps(cat, pol.StepUp, doc, inOperationStepUp); len(bad) > 0 {
		t.Errorf("StepUp Actions with a routed permission and no stepUp row in api/openapi/policy.yaml: %v", bad)
	}
}

// The check bites on a fixture document: a routed StepUp permission without a row is reported, including
// one that is a built-in role permission rather than a module contribution; an unrouted one is not.
func Test_step_up_policy_gap_check_bites(t *testing.T) {
	const fixture = `{"paths":{
	 "/a":{"post":{"operationId":"a","tags":["t"],"x-permission":"a.do"}},
	 "/c":{"post":{"operationId":"c","tags":["t"],"x-permission":"c.do"}},
	 "/d":{"get":{"operationId":"d","tags":["t"],"x-permission":"d.do"}},
	 "/t0":{"post":{"operationId":"t0","tags":["t"],"x-permission":"inventory.tier0_designation.manage"}}}}`
	doc, err := apihost.ParseDocument([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(kernelPermissions(), "inventory.tier0_designation.manage") {
		t.Fatal("fixture premise broken: the Tier-0 permission is no longer a built-in role permission")
	}
	cat := []operation.Descriptor{
		{ID: "a.routed", Permission: "a.do", StepUp: true},
		{ID: "b.unrouted", Permission: "b.do", StepUp: true},
		{ID: "c.rowed", Permission: "c.do", StepUp: true},
		{ID: "d.plain", Permission: "d.do"},
		{ID: "t0.routed", Permission: "inventory.tier0_designation.manage", StepUp: true},
	}
	got := stepUpPolicyGaps(cat, []string{"c.do"}, doc, nil)
	if len(got) != 2 || got[0] != "a.routed" || got[1] != "t0.routed" {
		t.Fatalf("got %v", got)
	}
	// An in-operation entry skips its own ID only: unlisted Actions still fail.
	got = stepUpPolicyGaps(cat, []string{"c.do"}, doc, map[operation.ActionID]string{"a.routed": "a"})
	if len(got) != 1 || got[0] != "t0.routed" {
		t.Fatalf("with a.routed listed: got %v", got)
	}
}
