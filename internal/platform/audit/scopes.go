package audit

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The two chain scopes' statements. The chain engine (scope.go) is written once; what differs between the
// tenant chain and the platform chain is only table and column names, and the sqlconst analyzer (FF-SP2)
// requires every statement to be a constant at its call site. So each statement is one method with the
// tenant text and the platform text side by side as constants; $1 is always the scope id. A change to a
// statement's meaning is made in both branches of its method.

func (sc chainScope) lockHead(ctx context.Context, tx store.Tx, args ...any) store.Row {
	if sc.platform {
		return tx.QueryRow(ctx, `SELECT seq, hash, at FROM platform_audit_head WHERE scope_id = $1::uuid FOR UPDATE`, args...)
	}
	return tx.QueryRow(ctx, `SELECT seq, hash, at FROM audit_head WHERE tenant_id = $1::uuid FOR UPDATE`, args...)
}

func (sc chainScope) readHead(ctx context.Context, tx store.Tx, args ...any) store.Row {
	if sc.platform {
		return tx.QueryRow(ctx, `SELECT seq, hash FROM platform_audit_head WHERE scope_id = $1::uuid`, args...)
	}
	return tx.QueryRow(ctx, `SELECT seq, hash FROM audit_head WHERE tenant_id = $1::uuid`, args...)
}

func (sc chainScope) eventByID(ctx context.Context, tx store.Tx, args ...any) store.Row {
	if sc.platform {
		return tx.QueryRow(ctx, `SELECT envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND event_id = $2`, args...)
	}
	return tx.QueryRow(ctx, `SELECT envelope FROM audit_event WHERE tenant_id = $1::uuid AND event_id = $2`, args...)
}

func (sc chainScope) insertEvent(ctx context.Context, tx store.Tx, args ...any) (store.CommandTag, error) {
	if sc.platform {
		return tx.Exec(ctx, `INSERT INTO platform_audit_event (scope_id, seq, at, event_id, kind, envelope, prev_hash, hash) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, args...)
	}
	return tx.Exec(ctx, `INSERT INTO audit_event (tenant_id, seq, at, event_id, kind, envelope, prev_hash, hash) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, args...)
}

func (sc chainScope) advanceHead(ctx context.Context, tx store.Tx, args ...any) (store.CommandTag, error) {
	if sc.platform {
		return tx.Exec(ctx, `UPDATE platform_audit_head SET seq = $2, hash = $3, at = $4 WHERE scope_id = $1::uuid AND seq = $5`, args...)
	}
	return tx.Exec(ctx, `UPDATE audit_head SET seq = $2, hash = $3, at = $4 WHERE tenant_id = $1::uuid AND seq = $5`, args...)
}

func (sc chainScope) eventsInRange(ctx context.Context, tx store.Tx, args ...any) (store.Rows, error) {
	if sc.platform {
		return tx.Query(ctx, `SELECT seq, envelope, prev_hash, hash FROM platform_audit_event WHERE scope_id = $1::uuid AND seq BETWEEN $2 AND $3 ORDER BY seq`, args...)
	}
	return tx.Query(ctx, `SELECT seq, envelope, prev_hash, hash FROM audit_event WHERE tenant_id = $1::uuid AND seq BETWEEN $2 AND $3 ORDER BY seq`, args...)
}

func (sc chainScope) keyEvents(ctx context.Context, tx store.Tx, args ...any) (store.Rows, error) {
	if sc.platform {
		return tx.Query(ctx, `SELECT seq, envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND kind IN ($2, $3) ORDER BY seq`, args...)
	}
	return tx.Query(ctx, `SELECT seq, envelope FROM audit_event WHERE tenant_id = $1::uuid AND kind IN ($2, $3) ORDER BY seq`, args...)
}

func (sc chainScope) purgeEvent(ctx context.Context, tx store.Tx, args ...any) store.Row {
	if sc.platform {
		return tx.QueryRow(ctx, `SELECT envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND kind = $2 ORDER BY seq DESC LIMIT 1`, args...)
	}
	return tx.QueryRow(ctx, `SELECT envelope FROM audit_event WHERE tenant_id = $1::uuid AND kind = $2 ORDER BY seq DESC LIMIT 1`, args...)
}

func (sc chainScope) insertCheckpoint(ctx context.Context, tx store.Tx, args ...any) (store.CommandTag, error) {
	if sc.platform {
		return tx.Exec(ctx, `INSERT INTO platform_audit_checkpoint (scope_id, seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, args...)
	}
	return tx.Exec(ctx, `INSERT INTO audit_checkpoint (tenant_id, seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, args...)
}

func (sc chainScope) listCheckpoints(ctx context.Context, tx store.Tx, args ...any) (store.Rows, error) {
	if sc.platform {
		return tx.Query(ctx, `SELECT seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature
		FROM platform_audit_checkpoint WHERE scope_id = $1::uuid AND seq > $2 AND ($3 = 0 OR seq <= $3)
		ORDER BY CASE WHEN $5::boolean THEN -seq ELSE seq END LIMIT $4`, args...)
	}
	return tx.Query(ctx, `SELECT seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature
		FROM audit_checkpoint WHERE tenant_id = $1::uuid AND seq > $2 AND ($3 = 0 OR seq <= $3)
		ORDER BY CASE WHEN $5::boolean THEN -seq ELSE seq END LIMIT $4`, args...)
}

// tenantScope is the chain scope of tenant id; openKey is set by the Checkpointer that signs for it.
func tenantScope(id tenant.ID) (chainScope, error) {
	u, err := chain.ParseUUID(id.String())
	if err != nil {
		return chainScope{}, err
	}
	return chainScope{id: id.String(), raw: u, noHead: ErrNoHead}, nil
}

// platformChainScope is the installation's platform chain scope (ADR-0009 section 6).
func platformChainScope() chainScope {
	return chainScope{id: PlatformScopeID, raw: platformScope(), platform: true, noHead: ErrNoPlatformHead}
}
