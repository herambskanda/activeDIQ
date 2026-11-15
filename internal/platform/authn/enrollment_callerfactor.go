package authn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// CoolingOff is how long after the enrolment notice was accepted by the mail transport a directory user's
// TOTP cannot verify a caller (ENH-09 §5, DM-37.I7). Mirrors the interval in migrations/0080, which also
// pins cooling_off_until to notice_accepted_at + this; a test holds the two together.
const CoolingOff = 24 * time.Hour

// NoticeState is where the enrolment notice of ENH-09 §6.5 stands (DM-37).
type NoticeState string

// Notice states. Only NoticeSent starts the cooling-off clock.
const (
	NoticePending   NoticeState = "pending"
	NoticeSent      NoticeState = "sent"
	NoticeFailed    NoticeState = "failed" // the transport rejected it; retrying
	NoticeAbandoned NoticeState = "abandoned"
)

// Refusals of a directory user's TOTP as a caller-verification factor. Each is for the audit trail and the
// technician's steer toward another factor; none says anything about the code.
var (
	// ErrNoCallerFactor: the subject has no active TOTP enrolment.
	ErrNoCallerFactor = errors.New("authn: no active TOTP enrolment for this user")
	// ErrCoolingOff: the factor is inside its 24-hour cooling-off, or its notice has not been accepted yet,
	// so the cooling-off has not started (DM-37.I7, I9). The code is not evaluated and no attempt is charged.
	ErrCoolingOff = errors.New("authn: TOTP enrolment is cooling off")
	// ErrNoticeNotDelivered: the notice failed or was abandoned; the factor is never usable for caller
	// verification until the user re-enrols (DM-37.I9).
	ErrNoticeNotDelivered = errors.New("authn: TOTP enrolment notice was not delivered")
	// ErrNoticeTransition: the notice outcome is not allowed from the enrolment's current state.
	ErrNoticeTransition = errors.New("authn: notice outcome not allowed in this state")
)

// CallerFactor describes a directory user's active TOTP for the help desk. It has no seed.
type CallerFactor struct {
	ID              string
	EnrolledAt      time.Time
	NoticeState     NoticeState
	CoolingOffUntil *time.Time // nil until the notice was accepted
}

// Usable reports whether the factor may verify a caller at now: the notice was accepted and the cooling-off
// has run out.
func (f CallerFactor) Usable(at time.Time) error {
	switch f.NoticeState {
	case NoticeSent:
		if f.CoolingOffUntil == nil || at.Before(*f.CoolingOffUntil) {
			return ErrCoolingOff
		}
		return nil
	case NoticeFailed, NoticeAbandoned:
		return ErrNoticeNotDelivered
	default:
		return ErrCoolingOff // pending: the clock has not started
	}
}

// CallerFactor returns the subject's active TOTP enrolment. The subject must be a directory user.
func (s *Service) CallerFactor(ctx context.Context, tx store.Tx, tid tenant.ID, subject Subject) (CallerFactor, error) {
	if tid.IsZero() || subject.validate() != nil || subject.AccountID != "" {
		return CallerFactor{}, ErrInvalidInput
	}
	var (
		f      CallerFactor
		notice *string
	)
	err := tx.QueryRow(ctx, `SELECT id::text, created_at, notice_state, cooling_off_until
		FROM public.authn_authenticator_enrollments
		WHERE connection_id = $1::uuid AND object_guid = $2::uuid AND method = 'totp' AND state = 'active'
		ORDER BY created_at DESC LIMIT 1`, subject.ConnectionID, subject.ObjectGUID).
		Scan(&f.ID, &f.EnrolledAt, &notice, &f.CoolingOffUntil)
	if store.IsNoRows(err) {
		return CallerFactor{}, ErrNoCallerFactor
	}
	if err != nil {
		return CallerFactor{}, fmt.Errorf("authn: read caller factor: %w", err)
	}
	f.NoticeState = NoticeState(deref(notice))
	return f, nil
}

// UsableCallerFactor is CallerFactor that also refuses (ErrCoolingOff, ErrNoticeNotDelivered) a factor that may
// not verify a caller at the service's clock. The returned CallerFactor is filled even on those refusals, so the
// help desk can say when it enrolled.
func (s *Service) UsableCallerFactor(ctx context.Context, tx store.Tx, tid tenant.ID, subject Subject) (CallerFactor, error) {
	f, err := s.CallerFactor(ctx, tx, tid, subject)
	if err != nil {
		return CallerFactor{}, err
	}
	return f, f.Usable(s.now())
}

// VerifyCaller checks a code against the subject's TOTP for caller verification. The cooling-off and the
// notice are decided BEFORE anything is charged or evaluated, so a freshly enrolled factor learns nothing
// about its code and spends no attempt; then it is the same charged, replay-proof Verify as sign-in.
func (s *Service) VerifyCaller(ctx context.Context, tx store.Tx, tid tenant.ID, subject Subject, code string) (CallerFactor, error) {
	f, err := s.UsableCallerFactor(ctx, tx, tid, subject)
	if err != nil {
		return f, err
	}
	return f, s.Verify(ctx, tx, tid, f.ID, code)
}

// RecordNotice records what the transport did with the enrolment notice (ENH-09 §6.5). Accepted starts the
// 24-hour cooling-off, atomically with the state change; the database refuses any other way to set it, and
// refuses to move it once set. A failure or abandonment never starts it.
func (s *Service) RecordNotice(ctx context.Context, tx store.Tx, tid tenant.ID, enrollmentID string, outcome NoticeState) error {
	if tid.IsZero() {
		return ErrInvalidInput
	}
	if _, err := tenant.Parse(enrollmentID); err != nil {
		return ErrInvalidInput
	}
	now := s.now().UTC()
	var q string
	var args []any
	switch outcome {
	case NoticeSent:
		q, args = `UPDATE public.authn_authenticator_enrollments
			SET notice_state = 'sent', notice_accepted_at = $2, cooling_off_until = $2::timestamptz + interval '24 hours'
			WHERE id = $1::uuid AND object_guid IS NOT NULL AND state = 'active' AND notice_state IN ('pending', 'failed')`, []any{enrollmentID, now}
	case NoticeFailed:
		q, args = `UPDATE public.authn_authenticator_enrollments SET notice_state = 'failed'
			WHERE id = $1::uuid AND object_guid IS NOT NULL AND state = 'active' AND notice_state = 'pending'`, []any{enrollmentID}
	case NoticeAbandoned:
		q, args = `UPDATE public.authn_authenticator_enrollments SET notice_state = 'abandoned'
			WHERE id = $1::uuid AND object_guid IS NOT NULL AND state = 'active' AND notice_state IN ('pending', 'failed')`, []any{enrollmentID}
	default:
		return ErrInvalidInput
	}
	tag, err := tx.Exec(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("authn: record notice: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrNoticeTransition
	}
	return nil
}
