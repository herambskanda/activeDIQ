package operation

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/authority"
)

type Pinned struct{ pins authority.Pins }

func (p Pinned) StepCtx(ctx context.Context) context.Context { return ctx }
func (p Pinned) Pins() authority.Pins                        { return p.pins }

type Authorizer interface{ Authorize(context.Context) error }

type DB interface {
	WithTenant(context.Context, func(context.Context) error) error
}

type PlanContext struct{ Pins authority.Pins }

type Runner struct {
	pin   Pinned
	db    DB
	authz Authorizer
}

// SubmitDirectory stands for the kernel's write entry point.
func (r *Runner) Submit(ctx context.Context) {}
