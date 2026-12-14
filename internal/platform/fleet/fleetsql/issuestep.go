package fleetsql

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ErrAlreadyIssued means the component or token id was used before: the plaintext of that earlier
// issue was returned once and cannot be shown again.
var ErrAlreadyIssued = errors.New("fleetsql: this token was already issued")

// PrepareToken draws a token for tid and returns it with the SHA-256 that IssueStep stores. The
// caller of a Store Action holds the plaintext in memory, so it never enters the Action's input,
// plan, outcome or audit.
func PrepareToken(tid tenant.ID) (Token, [32]byte, error) { return newToken(tid) }

// IssueIDs names the rows IssueStep inserts. The caller derives them from its request key, so a retry
// hits ErrAlreadyIssued instead of leaving a second live token.
type IssueIDs struct{ ComponentID, TokenID string }

// IssueStep is the Step-taking writer of Issue: the pending component and its token in the
// transaction of a Store Action. The runner has authorised PermissionIssue, checked step-up and writes
// the audit event; tokenHash comes from PrepareToken. issued_by is the Step's requester.
func IssueStep(ctx context.Context, s step.Step, n NewComponent, ids IssueIDs, tokenHash [32]byte) (Issued, error) {
	if err := s.Valid(); err != nil {
		return Issued{}, err
	}
	ttl, err := n.validate()
	if err != nil {
		return Issued{}, err
	}
	if ids.ComponentID == "" || ids.TokenID == "" || tokenHash == ([32]byte{}) {
		return Issued{}, fmt.Errorf("%w: ids and token hash", ErrInvalid)
	}
	var out Issued
	out.ComponentID, out.TokenID, out.ExpiresAt, err = insertPending(ctx, s.Tx(), ids.ComponentID, ids.TokenID, n, tokenHash,
		string(s.Actor().Requester.ID), ttl)
	if err != nil {
		return Issued{}, err
	}
	return out, nil
}

// insertPending writes the pending component and its token. An empty id is drawn by the database.
func insertPending(ctx context.Context, tx store.Tx, componentID, tokenID string, n NewComponent, h [32]byte, issuedBy string,
	ttl time.Duration) (cid, tid string, expires time.Time, _ error) {
	err := tx.QueryRow(ctx, `INSERT INTO public.components (tenant_id, id, kind, name)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, COALESCE(NULLIF($1, '')::uuid, gen_random_uuid()), $2, $3)
		ON CONFLICT DO NOTHING RETURNING id::text`,
		componentID, string(n.Kind), strings.TrimSpace(n.Name)).Scan(&cid)
	if store.IsNoRows(err) {
		return "", "", expires, ErrAlreadyIssued
	}
	if err != nil {
		return "", "", expires, fmt.Errorf("fleetsql: create component: %w", err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO public.enrollment_tokens (tenant_id, id, component_id, token_hash, issued_by, expires_at)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, COALESCE(NULLIF($1, '')::uuid, gen_random_uuid()), $2::uuid, $3, $4,
			now() + make_interval(secs => $5::float8))
		RETURNING id::text, expires_at`,
		tokenID, cid, h[:], issuedBy, ttl.Seconds()).Scan(&tid, &expires); err != nil {
		return "", "", expires, fmt.Errorf("fleetsql: store token: %w", err)
	}
	return cid, tid, expires, nil
}

// PendingAmong returns the components named that have not enrolled: those RetirePending would remove.
// It is a read for a plan's diff.
func PendingAmong(ctx context.Context, tx store.Tx, componentIDs []string) (pending []string, _ error) {
	for _, id := range componentIDs {
		var is bool
		if err := tx.QueryRow(ctx, `SELECT state = 'pending' FROM public.components WHERE id = $1::uuid`, id).Scan(&is); err != nil {
			return nil, fmt.Errorf("fleetsql: component state: %w", err)
		}
		if is {
			pending = append(pending, id)
		}
	}
	return pending, nil
}

// RetirePending removes, among the components named, each one that has not enrolled, so its unused
// token can no longer be redeemed, and returns every named component that is now removed or revoked.
// An enrolled or active component is left alone. It only narrows, in the caller's Step transaction.
func RetirePending(ctx context.Context, s step.Step, componentIDs []string) (gone []string, _ error) {
	if err := s.Valid(); err != nil {
		return nil, err
	}
	for _, id := range componentIDs {
		if _, err := s.Tx().Exec(ctx, `UPDATE public.components SET state = 'removed', updated_at = now()
			WHERE id = $1::uuid AND state = 'pending'`, id); err != nil {
			return nil, fmt.Errorf("fleetsql: retire pending component: %w", err)
		}
		var state string
		err := s.Tx().QueryRow(ctx, `SELECT state FROM public.components WHERE id = $1::uuid`, id).Scan(&state)
		if err != nil {
			return nil, fmt.Errorf("fleetsql: component state: %w", err)
		}
		if state == "removed" || state == "revoked" {
			gone = append(gone, id)
		}
	}
	return gone, nil
}
