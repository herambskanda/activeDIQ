package op

import (
	"context"

	"planted/authority"
)

// Reader is a read port: a directory read that takes the pins.
type Reader interface {
	Object(ctx context.Context, pins authority.Pins, guid string) (string, error)
}

type Runner struct {
	R    Reader
	pins authority.Pins
}

// Submit is the phase entrypoint.
func (r *Runner) Submit(ctx context.Context, guid string) error {
	if _, err := r.R.Object(ctx, r.pins, guid); err != nil { // pinned: passes the operation's pins
		return err
	}
	return r.advisory(ctx, guid)
}

// advisory is the planted violation: a directory read with no pins at all.
func (r *Runner) advisory(ctx context.Context, guid string) error {
	_, err := r.R.Object(ctx, nil, guid)
	return err
}

type impl struct{}

func (impl) Object(context.Context, authority.Pins, string) (string, error) { return "", nil }

func New() *Runner { return &Runner{R: impl{}} }
