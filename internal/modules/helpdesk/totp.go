package helpdesk

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// AuthnTOTP is the TOTPFactor over the end user's DM-37 enrolment (platform/authn). The cooling-off and the
// notice rule live in authn and its database; this only maps them to the help desk's errors.
type AuthnTOTP struct{ Svc *authn.Service }

var _ TOTPFactor = AuthnTOTP{}

func subject(t Target) authn.Subject {
	return authn.Subject{ConnectionID: t.ConnectionID, ObjectGUID: t.ObjectGUID}
}

// Status refuses a factor that is cooling off (ErrCoolingOff) and reports one that is missing or whose
// notice never arrived as ErrNoDestination: to the caller, no factor to use (4.18, DM-37.I9).
func (a AuthnTOTP) Status(ctx context.Context, tx store.Tx, t tenant.ID, target Target) (TOTPStatus, error) {
	f, err := a.Svc.UsableCallerFactor(ctx, tx, t, subject(target))
	switch {
	case err == nil:
		return TOTPStatus{EnrolledAt: f.EnrolledAt}, nil
	case errors.Is(err, authn.ErrCoolingOff):
		return TOTPStatus{EnrolledAt: f.EnrolledAt}, ErrCoolingOff
	case errors.Is(err, authn.ErrNoCallerFactor), errors.Is(err, authn.ErrNoticeNotDelivered):
		return TOTPStatus{}, ErrNoDestination
	}
	return TOTPStatus{}, err
}

// Check evaluates a code. Every reason it does not verify is ErrRefused; a fault is returned as is.
func (a AuthnTOTP) Check(ctx context.Context, tx store.Tx, t tenant.ID, target Target, code string) error {
	_, err := a.Svc.VerifyCaller(ctx, tx, t, subject(target), code)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, authn.ErrCoolingOff):
		return ErrCoolingOff
	case errors.Is(err, authn.ErrNoCallerFactor), errors.Is(err, authn.ErrNoticeNotDelivered):
		return ErrNoDestination
	case errors.Is(err, authn.ErrCodeRejected), errors.Is(err, authn.ErrCodeReplayed), errors.Is(err, authn.ErrFactorPaused):
		return ErrRefused
	}
	return err
}
