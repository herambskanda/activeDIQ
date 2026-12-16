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
