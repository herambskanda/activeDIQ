package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

func TestITSMOriginHoldAndRecordedReason(t *testing.T) {
	itsm := holdInput{req: Request{Origin: OriginITSM}, items: 2}
	if got := kernelHold(itsm); got != HoldITSMOrigin {
		t.Fatalf("itsm: %q", got)
	}
	itsm.req.MaxObjects = 1
	if got := kernelHold(itsm); got != HoldBlastRadius {
		t.Fatalf("itsm over the blast radius: %q", got)
	}
	for _, tc := range []struct {
		kernel HoldReason
		route  RouteKind
		want   HoldReason
	}{
		{HoldNone, RouteHold, HoldGate},
		{HoldITSMOrigin, RouteHold, HoldGate},
		{HoldITSMOrigin, RouteAllow, HoldITSMOrigin},
		{HoldBlastRadius, RouteHold, HoldBlastRadius},
	} {
		if got := recordedHold(tc.kernel, Route{Kind: tc.route}); got != tc.want {
			t.Errorf("%q %q: %q, want %q", tc.kernel, tc.route, got, tc.want)
		}
	}
}

func TestITSMIsNotApprovable(t *testing.T) {
	if err := refuseUnclaimedITSM(opRecord{Origin: OriginITSM}); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("itsm: %v", err)
	}
	if err := refuseUnclaimedITSM(opRecord{Origin: OriginConsole}); err != nil {
		t.Fatalf("console: %v", err)
	}
}

func TestPlannedItemsPagesCoverageKeys(t *testing.T) {
	steps := plannedItems{{Target: authority.TargetRef{GUID: "a"}}, {Target: authority.TargetRef{GUID: "b"}}}
	got, err := steps.Page(context.Background(), -1, 1)
	if err != nil || len(got) != 1 || got[0].Key != "a" {
		t.Fatalf("first page: %+v %v", got, err)
	}
	if got, _ = steps.Page(context.Background(), got[0].Item, 10); len(got) != 1 || got[0].Key != "b" {
		t.Fatalf("second page: %+v", got)
	}
}

// A resubmission is held by the kernel whatever the gate says, under its own reason, and a gate that
// claims the hold records it as its own.
func TestLinkedRequestHold(t *testing.T) {
	linked := holdInput{req: Request{Origin: OriginConsole, LinkRef: "7d1a0000-0000-4000-8000-000000000001"}, items: 2}
	if got := kernelHold(linked); got != HoldLinkedRequest {
		t.Fatalf("linked: %q", got)
	}
	linked.req.LinkRef = ""
	if got := kernelHold(linked); got != HoldNone {
		t.Fatalf("not linked: %q", got)
	}
	linked.req.LinkRef = "7d1a0000-0000-4000-8000-000000000001"
	linked.req.MaxObjects, linked.req.Origin = 1, OriginAutomation
	if got := kernelHold(linked); got != HoldBlastRadius {
		t.Fatalf("another kernel rule keeps its own reason: %q", got)
	}
	for _, tc := range []struct {
		route RouteKind
		want  HoldReason
	}{{RouteHold, HoldGate}, {RouteAllow, HoldLinkedRequest}} {
		if got := recordedHold(HoldLinkedRequest, Route{Kind: tc.route}); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.route, got, tc.want)
		}
	}
	if outgrewBasis(HoldGate, HoldLinkedRequest) {
		t.Error("a gate-held resubmission is not outgrown by its own kernel hold")
	}
	if !outgrewBasis(HoldGate, HoldBlastRadius) {
		t.Error("another kernel hold still outgrows the basis")
	}
}
