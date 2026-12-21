package workflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func gateDef(id string, order int, edit func(*definitions.Published)) definitions.Published {
	p := definitions.Published{ID: id, Version: 1, Definition: definitions.Definition{Order: order,
		Stages: []definitions.Stage{{Kind: definitions.StageApproval, Quorum: definitions.QuorumAny,
			Assignees: []definitions.Assignee{{Kind: definitions.AssigneeAccount, ID: "approver"}}}}}}
	if edit != nil {
		edit(&p)
	}
	return p
}

func TestGateRoute(t *testing.T) {
	boom := errors.New("boom")
	scoped := func(p *definitions.Published) {
		p.AppliesTo.Scopes = []definitions.Scope{{Kind: definitions.ScopeConnection, Connection: "c"}}
	}
	manager := func(p *definitions.Published) {
		p.Stages[0].Assignees = []definitions.Assignee{{Kind: definitions.AssigneeManagerOfTarget}}
	}
	other := func(p *definitions.Published) { p.AppliesTo.Actions = []string{"other.action"} }
	for name, tc := range map[string]struct {
		on   bool
		defs []definitions.Published
		read error
		want operation.RouteKind
		err  error
	}{
		"switch off":             {defs: []definitions.Published{gateDef("a", 1, nil)}, want: operation.RouteAllow},
		"read fails":             {read: boom, err: boom},
		"no definition":          {on: true, want: operation.RouteAllow},
		"match":                  {on: true, defs: []definitions.Published{gateDef("a", 1, nil)}, want: operation.RouteHold},
		"other action":           {on: true, defs: []definitions.Published{gateDef("a", 1, other)}, want: operation.RouteAllow},
		"unsupported criterion":  {on: true, defs: []definitions.Published{gateDef("a", 1, scoped)}, err: errGateUnsupported},
		"unsupported assignee":   {on: true, defs: []definitions.Published{gateDef("a", 1, manager)}, err: errGateUnsupported},
		"unsupported but behind": {on: true, defs: []definitions.Published{gateDef("a", 1, nil), gateDef("b", 2, scoped)}, want: operation.RouteHold},
		"unsupported in front":   {on: true, defs: []definitions.Published{gateDef("a", 2, nil), gateDef("b", 1, scoped)}, err: errGateUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			g := &Gate{published: func(context.Context, tenant.ID) (bool, []definitions.Published, error) {
				return tc.on, tc.defs, tc.read
			}}
			var tid tenant.ID
			got, err := g.Route(context.Background(), operation.PlanSummary{Tenant: tid, Operation: "op", Items: 1,
				Action: operation.Descriptor{ID: "test.action"}})
			if !errors.Is(err, tc.err) || got.Kind != tc.want {
				t.Fatalf("Route = %+v, %v; want %q, %v", got, err, tc.want, tc.err)
			}
			if got.Kind == operation.RouteHold && got.Ref != requestRef(tid, "op") {
				t.Fatalf("ref = %q", got.Ref)
			}
		})
	}
}

func TestRequestRefAndFirstStage(t *testing.T) {
	var tid tenant.ID
	if a := requestRef(tid, "op"); a != requestRef(tid, "op") || a == requestRef(tid, "op2") || len(a) != 36 || a[14] != '8' {
		t.Fatalf("ref = %q", a)
	}
	if _, _, _, err := firstStageOf(gateDef("a", 1, nil), "approver"); !errors.Is(err, errGateUnsupported) {
		t.Fatalf("requester as only assignee: %v", err)
	}
	_, who, _, err := firstStageOf(gateDef("a", 1, nil), "requester")
	if err != nil || len(who) != 1 || who[0] != "approver" {
		t.Fatalf("assignees = %v, %v", who, err)
	}
}

// A route no hold follows (a preview, a direct run, a conflict) does not stay in memory.
func TestGateForgetsRoutesNeverHeld(t *testing.T) {
	now := time.Unix(0, 0)
	g := &Gate{now: func() time.Time { return now }, published: func(context.Context, tenant.ID) (bool, []definitions.Published, error) {
		return true, []definitions.Published{gateDef("a", 1, nil)}, nil
	}}
	route := func(op string) {
		t.Helper()
		if _, err := g.Route(context.Background(), operation.PlanSummary{Operation: op, Items: 1,
			Action: operation.Descriptor{ID: "test.action"}}); err != nil {
			t.Fatal(err)
		}
	}
	route("preview-1")
	route("preview-2")
	now = now.Add(routedTTL)
	route("next")
	if len(g.routed) != 1 {
		t.Fatalf("%d routed entries, want only the last", len(g.routed))
	}
}

// A Request cannot release a Store operation, so none is opened for one.
func TestGateDoesNotHoldStoreOperations(t *testing.T) {
	g := &Gate{published: func(context.Context, tenant.ID) (bool, []definitions.Published, error) {
		return true, []definitions.Published{gateDef("a", 1, nil)}, nil
	}}
	var tid tenant.ID
	route, err := g.Route(context.Background(), operation.PlanSummary{Tenant: tid, Operation: "op", Items: 1,
		Action: operation.Descriptor{ID: "test.action", Target: operation.TargetStore}})
	if err != nil || route.Kind != operation.RouteHold {
		t.Fatalf("Route = %+v, %v; want a hold", route, err)
	}
	// The refusal comes before the transaction is used.
	err = g.OnHeld(context.Background(), nil, operation.HeldOperation{Tenant: tid, Operation: "op"}, route.Ref)
	if !errors.Is(err, errGateStoreHold) {
		t.Fatalf("OnHeld = %v; want %v", err, errGateStoreHold)
	}
}

// A resubmission no definition covers, or any while the switch is off, is denied, never allowed; one a
// definition covers is held like any other.
func TestGateDeniesUncoveredResubmission(t *testing.T) {
	for name, tc := range map[string]struct {
		on   bool
		defs []definitions.Published
		link string
		want operation.RouteKind
	}{
		"switch off":     {link: "r", want: operation.RouteDeny},
		"no definition":  {on: true, link: "r", want: operation.RouteDeny},
		"covered":        {on: true, defs: []definitions.Published{gateDef("a", 1, nil)}, link: "r", want: operation.RouteHold},
		"not a resubmit": {on: true, want: operation.RouteAllow},
	} {
		t.Run(name, func(t *testing.T) {
			g := &Gate{published: func(context.Context, tenant.ID) (bool, []definitions.Published, error) { return tc.on, tc.defs, nil }}
			got, err := g.Route(context.Background(), operation.PlanSummary{Operation: "op", Items: 1, LinkRef: tc.link,
				HoldReason: operation.HoldLinkedRequest, Action: operation.Descriptor{ID: "test.action"}})
			if err != nil || got.Kind != tc.want {
				t.Fatalf("Route = %+v, %v; want %q", got, err, tc.want)
			}
		})
	}
}
