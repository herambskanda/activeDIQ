package module_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/module/moduletest"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

type gateStub struct{ id operation.GateID }

func (g gateStub) ID() operation.GateID { return g.id }
func (gateStub) Route(context.Context, operation.PlanSummary) (operation.Route, error) {
	return operation.Route{Kind: operation.RouteAllow}, nil
}

type gateMod struct {
	id    module.ID
	calls []operation.Gate
}

func (m gateMod) ID() module.ID           { return m.id }
func (gateMod) Requires() []capability.ID { return nil }
func (m gateMod) Register(r *module.Registrar) error {
	for _, g := range m.calls {
		if err := r.ApprovalGate(g); err != nil {
			return err
		}
	}
	return nil
}

func TestApprovalGateRegistration(t *testing.T) {
	g := gateStub{id: "workflow-gate"}
	var nilGate operation.Gate
	tests := []struct {
		name  string
		mod   gateMod
		want  error
		wantG bool
	}{
		{"workflow registers one gate", gateMod{id: "workflow", calls: []operation.Gate{g}}, nil, true},
		{"workflow registers none", gateMod{id: "workflow"}, nil, false},
		{"workflow second gate refused", gateMod{id: "workflow", calls: []operation.Gate{g, g}}, module.ErrDuplicate, false},
		{"other module refused", gateMod{id: "reports", calls: []operation.Gate{g}}, module.ErrInvalid, false},
		{"unknown module refused", gateMod{id: "nosuchmodule", calls: []operation.Gate{g}}, module.ErrInvalid, false},
		{"nil gate refused", gateMod{id: "workflow", calls: []operation.Gate{nilGate}}, module.ErrInvalid, false},
		{"unnamed gate refused", gateMod{id: "workflow", calls: []operation.Gate{gateStub{}}}, module.ErrInvalid, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := moduletest.Register(tc.mod)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			if got := c.ApprovalGate() != nil; got != tc.wantG {
				t.Fatalf("gate registered = %v, want %v", got, tc.wantG)
			}
		})
	}
}

func TestApprovalGateZeroRegistrarClosed(t *testing.T) {
	var r module.Registrar
	if err := r.ApprovalGate(gateStub{id: "x"}); !errors.Is(err, module.ErrClosed) {
		t.Fatalf("zero registrar: %v, want ErrClosed", err)
	}
}
