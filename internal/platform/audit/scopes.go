package audit

import (
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The two chain scopes' statements (see scopeSQL). They differ only in table and key-column names; the
// logic that runs them is in scope.go. A change to a statement's meaning is made in both blocks.

var tenantSQL = &scopeSQL{
	lockHead:         `SELECT seq, hash, at FROM audit_head WHERE tenant_id = $1::uuid FOR UPDATE`,
	readHead:         `SELECT seq, hash FROM audit_head WHERE tenant_id = $1::uuid`,
	eventByID:        `SELECT envelope FROM audit_event WHERE tenant_id = $1::uuid AND event_id = $2`,
	insertEvent:      `INSERT INTO audit_event (tenant_id, seq, at, event_id, kind, envelope, prev_hash, hash) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`,
	advanceHead:      `UPDATE audit_head SET seq = $2, hash = $3, at = $4 WHERE tenant_id = $1::uuid AND seq = $5`,
	eventsInRange:    `SELECT seq, envelope, prev_hash, hash FROM audit_event WHERE tenant_id = $1::uuid AND seq BETWEEN $2 AND $3 ORDER BY seq`,
	keyEvents:        `SELECT seq, envelope FROM audit_event WHERE tenant_id = $1::uuid AND kind IN ($2, $3) ORDER BY seq`,
	purgeEvent:       `SELECT envelope FROM audit_event WHERE tenant_id = $1::uuid AND kind = $2 ORDER BY seq DESC LIMIT 1`,
	insertCheckpoint: `INSERT INTO audit_checkpoint (tenant_id, seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`,
	listCheckpoints: `SELECT seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature
	FROM audit_checkpoint WHERE tenant_id = $1::uuid AND seq > $2 AND ($3 = 0 OR seq <= $3)
	ORDER BY CASE WHEN $5::boolean THEN -seq ELSE seq END LIMIT $4`,
}

var platformSQL = &scopeSQL{
	lockHead:         `SELECT seq, hash, at FROM platform_audit_head WHERE scope_id = $1::uuid FOR UPDATE`,
	readHead:         `SELECT seq, hash FROM platform_audit_head WHERE scope_id = $1::uuid`,
	eventByID:        `SELECT envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND event_id = $2`,
	insertEvent:      `INSERT INTO platform_audit_event (scope_id, seq, at, event_id, kind, envelope, prev_hash, hash) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`,
	advanceHead:      `UPDATE platform_audit_head SET seq = $2, hash = $3, at = $4 WHERE scope_id = $1::uuid AND seq = $5`,
	eventsInRange:    `SELECT seq, envelope, prev_hash, hash FROM platform_audit_event WHERE scope_id = $1::uuid AND seq BETWEEN $2 AND $3 ORDER BY seq`,
	keyEvents:        `SELECT seq, envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND kind IN ($2, $3) ORDER BY seq`,
	purgeEvent:       `SELECT envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND kind = $2 ORDER BY seq DESC LIMIT 1`,
	insertCheckpoint: `INSERT INTO platform_audit_checkpoint (scope_id, seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`,
	listCheckpoints: `SELECT seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature
	FROM platform_audit_checkpoint WHERE scope_id = $1::uuid AND seq > $2 AND ($3 = 0 OR seq <= $3)
	ORDER BY CASE WHEN $5::boolean THEN -seq ELSE seq END LIMIT $4`,
}

// tenantScope is the chain scope of tenant id; openKey is set by the Checkpointer that signs for it.
func tenantScope(id tenant.ID) (chainScope, error) {
	u, err := chain.ParseUUID(id.String())
	if err != nil {
		return chainScope{}, err
	}
	return chainScope{id: id.String(), raw: u, sql: tenantSQL, noHead: ErrNoHead}, nil
}

// platformChainScope is the installation's platform chain scope (ADR-0009 section 6).
func platformChainScope() chainScope {
	return chainScope{id: PlatformScopeID, raw: platformScope(), sql: platformSQL, noHead: ErrNoPlatformHead}
}
