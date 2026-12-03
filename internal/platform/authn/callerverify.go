package authn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// CallerTOTP is the help desk's view of an end user's TOTP enrolment (ENH-09 §5, DM-37 I7 and I9, T-2345). It
// lives here because only this package reads authn_authenticator_enrollments; the help desk module reaches it
// through its TOTPVerifier port and never sees a seed.
//
// A factor can verify a caller only when it is active, its notice was accepted by the transport
// (notice_state = 'sent') and the cooling-off that followed has ended. Anything else, including a notice that is
// pending, failed or abandoned, is "not usable": the code is not evaluated, no attempt is charged and no seed is
// opened. Both methods apply the gate, so Check is safe to call without a prior Usable.
type CallerTOTP struct {
	Factors *Service
	Now     func() time.Time // nil: time.Now
}

func (c CallerTOTP) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// usable finds the one active, noticed, cooled-off enrolment of the directory user. The caller's own clock
// decides "cooling_off_until <= now".
func (c CallerTOTP) usable(ctx context.Context, tx store.Tx, t tenant.ID, connectionID, objectGUID string) (id string, enrolledAt time.Time, ok bool, err error) {
	if t.IsZero() || !validRef(connectionID) || !validRef(objectGUID) {
		return "", time.Time{}, false, nil
	}
	err = tx.QueryRow(ctx, `SELECT id::text, created_at FROM public.authn_authenticator_enrollments
WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND object_guid = $3::uuid AND account_id IS NULL
  AND method = 'totp' AND state = 'active' AND notice_state = 'sent'
  AND cooling_off_until IS NOT NULL AND cooling_off_until <= $4
ORDER BY created_at DESC, id LIMIT 1`, t.String(), connectionID, objectGUID, c.now()).Scan(&id, &enrolledAt)
	if store.IsNoRows(err) {
		return "", time.Time{}, false, nil
	}
	if err != nil {
		return "", time.Time{}, false, fmt.Errorf("authn: caller totp lookup: %w", err)
	}
	return id, enrolledAt, true, nil
}

// Usable reports whether the directory user has a TOTP that may verify a caller, and when it was enrolled (for
// the "enrolled < 7 days ago" badge).
func (c CallerTOTP) Usable(ctx context.Context, tx store.Tx, t tenant.ID, connectionID, objectGUID string) (time.Time, bool, error) {
	_, at, ok, err := c.usable(ctx, tx, t, connectionID, objectGUID)
	return at, ok, err
}

// Check evaluates code against the user's usable TOTP. usable is false, and the code is never evaluated, when no
// enrolment passes the gate. A wrong, replayed or paused code is matched=false with a nil error; any other
// error is a fault and must fail closed.
func (c CallerTOTP) Check(ctx context.Context, tx store.Tx, t tenant.ID, connectionID, objectGUID, code string) (matched, usable bool, err error) {
	id, _, ok, err := c.usable(ctx, tx, t, connectionID, objectGUID)
	if err != nil || !ok {
		return false, false, err
	}
	switch err := c.Factors.Verify(ctx, tx, t, id, code); {
	case err == nil:
		return true, true, nil
	case errors.Is(err, ErrCodeRejected), errors.Is(err, ErrCodeReplayed), errors.Is(err, ErrFactorPaused):
		return false, true, nil
	default:
		return false, true, err
	}
}

func validRef(s string) bool { _, err := tenant.Parse(s); return err == nil }
