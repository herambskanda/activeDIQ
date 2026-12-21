package connections

// Container-free checks of the fail-closed root check and of the problem mapping.

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type stateProbe struct {
	state connection.RootState
	err   error
}

func (p stateProbe) ProbeRoot(context.Context, tenant.ID, connection.Connection, string) (connection.RootState, error) {
	return p.state, p.err
}

func TestCheckRootsFailsClosed(t *testing.T) {
	const root = "11111111-aaaa-4bbb-8ccc-000000000001"
	tid, err := tenant.Parse("44444444-aaaa-4bbb-8ccc-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	other, err := tenant.Parse("44444444-aaaa-4bbb-8ccc-000000000002")
	if err != nil {
		t.Fatal(err)
	}
	conn := connection.Connection{ID: "55555555-aaaa-4bbb-8ccc-000000000001", Kind: connection.KindADForest,
		State: connection.StateActive, DirectoryIdentity: "forest"}
	ou := stateProbe{state: connection.RootState{Exists: true, Container: true}}
	probed := func(p connection.RootProbe, c connection.Connection) context.Context {
		return ProbeRoots(context.Background(), p, tid, c, []string{root})
	}
	if err := checkRoots(probed(ou, conn), tid, conn.ID, []string{root}); err != nil {
		t.Fatalf("control: %v", err)
	}
	refusal := func(name, code string, ctx context.Context, tid tenant.ID, id connection.ID) {
		var pr *operation.PlanRefusal
		if err := checkRoots(ctx, tid, id, []string{root}); !errors.As(err, &pr) || pr.Code != code {
			t.Errorf("%s: %v, want %s", name, err, code)
		}
	}
	refusal("no probe", reasonRootNotChecked, context.Background(), tid, conn.ID)
	refusal("other tenant", reasonRootNotChecked, probed(ou, conn), other, conn.ID)
	refusal("other connection", reasonRootNotChecked, probed(ou, conn), tid, "55555555-aaaa-4bbb-8ccc-000000000002")
	refusal("missing", connection.ReasonRootNotFound, probed(stateProbe{}, conn), tid, conn.ID)
	refusal("tier0", connection.ReasonRootTier0, probed(stateProbe{state: connection.RootState{Exists: true, Tier0: true, Container: true}}, conn), tid, conn.ID)
	refusal("leaf", connection.ReasonRootClass, probed(stateProbe{state: connection.RootState{Exists: true}}, conn), tid, conn.ID)

	unverified := conn
	unverified.DirectoryIdentity = ""
	for name, ctx := range map[string]context.Context{
		"probe error":    probed(stateProbe{err: errors.New("unreachable")}, conn),
		"no probe wired": probed(nil, conn),
		"never verified": probed(ou, unverified),
	} {
		if err := checkRoots(ctx, tid, conn.ID, []string{root}); !errors.Is(err, ErrRootProbeFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRootProblem(t *testing.T) {
	h := &AttestHandlers{}
	for name, c := range map[string]struct {
		err  error
		want *apitypes.Problem
	}{
		"not found":     {&operation.PlanRefusal{Code: connection.ReasonRootNotFound}, apitypes.ManagedRootNotFound("")},
		"tier0":         {&operation.PlanRefusal{Code: connection.ReasonRootTier0}, apitypes.ManagedRootTier0("")},
		"leaf":          {&operation.PlanRefusal{Code: connection.ReasonRootClass}, apitypes.ManagedRootNotContainer("")},
		"not checked":   {&operation.PlanRefusal{Code: reasonRootNotChecked}, apitypes.Internal("")},
		"probe":         {ErrRootProbeFailed, apitypes.ManagedRootsProbeUnavailable("")},
		"stale":         {operation.ErrStaleState, apitypes.Conflict("")},
		"too many":      {connection.ErrTooManyRoots, apitypes.TooManyManagedRoots("")},
		"not settable":  {connection.RootsSettable(connection.Connection{Kind: connection.KindEntraTenant}), apitypes.Conflict("")},
		"invalid":       {connection.ErrInvalid, apitypes.Validation("")},
		"denied":        {operation.ErrDenied, apitypes.Forbidden("")},
		"step up":       {operation.ErrStepUpRequired, apitypes.StepUpRequired("")},
		"anything else": {errors.New("boom"), apitypes.Internal("")},
	} {
		var got *apitypes.Problem
		if !errors.As(h.rootProblem("test", c.err), &got) || got.Type != c.want.Type || got.Status != c.want.Status {
			t.Errorf("%s: %+v, want %s", name, got, c.want.Type)
		}
	}
}
