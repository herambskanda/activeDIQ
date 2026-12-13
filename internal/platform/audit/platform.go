package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// PlatformScopeID is the one scope id of the installation's platform audit chain (ADR-0009 section 6). It
// stands where a tenant chain has a tenant id, so the same envelope, links and checkpoints apply and an
// export of the platform chain verifies offline with cmd/auditverify. It is also what the migration pins.
const PlatformScopeID = "a0d1f1a7-0000-4000-8000-000000000009"

// Kinds of the platform chain itself.
const (
	KindPlatformInited Kind = "audit.platform.initialised"
	// KindPlatformExported is the event an export of the platform chain records about itself.
	KindPlatformExported Kind = "audit.platform.exported"
)

// PlatformSink appends an event to the platform chain inside tx, the caller's transaction. It is the
// platform counterpart of Sink: the event commits or rolls back with the transaction, so a platform Action
// that writes a tenant record and a platform record in one transaction has both or neither.
type PlatformSink interface {
	AppendPlatform(ctx context.Context, tx store.Tx, ev Event) error
}

var _ PlatformSink = (*Chainer)(nil)

// Errors of the platform chain.
var (
	// ErrNoPlatformHead is returned at commit when the installation's platform chain was never initialised.
	ErrNoPlatformHead = errors.New("audit: the platform chain has no head (InitPlatform has not run): refusing to append")
	// ErrPlatformChanges is returned for a platform event that carries attribute values: the platform
	// chain holds digests and identifiers only (ADR-0009 PS-11).
	ErrPlatformChanges = errors.New("audit: a platform event carries no attribute values")
	// ErrExportRange is returned by ExportPlatform for a from beyond what the export's checkpoint covers.
	ErrExportRange = errors.New("audit: the export range starts after the last signed event")
	// ErrPlatformKeyLost is returned by InitPlatform when the chain has checkpoints or an introduced key
	// but no key row (a partial restore, or a database owner's edit). A new key is never put in its place.
	ErrPlatformKeyLost = errors.New("audit: the platform chain has been signed but its checkpoint key is missing: restore platform_audit_checkpoint_key from a backup")
)

// AppendPlatform requests ev on the platform chain inside tx. It refuses an invalid event and one that
// carries attribute values or snapshots.
func (c *Chainer) AppendPlatform(_ context.Context, tx store.Tx, ev Event) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	if len(ev.Changes) > 0 || len(ev.Snapshots) > 0 {
		return ErrPlatformChanges
	}
	if _, err := toEnvelope(ev); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEvent, err)
	}
	return c.slot.Update(tx, func(p *pending) error {
		p.platform = append(p.platform, ev)
		return nil
	})
}

func platformScope() [16]byte {
	u, _ := chain.ParseUUID(PlatformScopeID)
	return u
}

// chainPlatform chains a transaction's buffered platform events at commit, after the tenant's own. The
// platform chain carries no personal values, so there is nothing to enrich.
func (c *Chainer) chainPlatform(ctx context.Context, tx store.Tx, events []Event) error {
	return chainEvents(ctx, tx, platformChainScope(), events, nil)
}

// InstallationReasonDetail is the public detail of an installation-key event that names the consumer the
// key was opened for (keys.InstallationEvent.Reason). Whoever records those events on the platform chain
// writes it under this key.
const InstallationReasonDetail = "reason"

// InstallationKeySource gives the installation data key (T-0715) under which the platform checkpoint
// private key is sealed. keys.InstallationKeys implements it; the caller destroys the key.
type InstallationKeySource interface {
	DEK(ctx context.Context, tx store.Tx, version uint32, reason string) (keys.DEK, error)
}

const (
	platformKeyTable  = "platform_audit_checkpoint_key"
	platformKeyColumn = "sealed_private_key"
	platformKeyReason = "audit: platform chain checkpoint key"
)

// PlatformCheckpointer signs the platform chain's head under the installation key (ADR-0009 section 6).
type PlatformCheckpointer struct {
	chainer *Chainer
	ks      InstallationKeySource
	anchors []Anchor
}

// NewPlatformCheckpointer makes a platform checkpointer. The chainer is the one the store was opened with.
func NewPlatformCheckpointer(c *Chainer, ks InstallationKeySource, anchors ...Anchor) *PlatformCheckpointer {
	return &PlatformCheckpointer{chainer: c, ks: ks, anchors: anchors}
}

func platformTenantID() tenant.ID {
	id, _ := tenant.Parse(PlatformScopeID)
	return id
}

func platformKeyContext(keyID string, version uint32) keys.Context {
	return keys.Context{Tenant: platformTenantID(), Table: platformKeyTable, Row: keyID, Column: platformKeyColumn, Version: version}
}

// InitPlatform gives the installation's platform chain its genesis head and first checkpoint key, appends
// audit.checkpoint_key.created and audit.platform.initialised, and returns the fingerprint (key id) of the
// current checkpoint key. It runs at every boot and is safe to run again, on several nodes at once, or
// after a crash.
//
// It takes two platform transactions, in this order: the installation key's use is recorded on this chain
// by a transaction of its own (keys.InstallationAuditor), which needs the head committed. A head with no
// key is repaired only while nothing has ever been signed or introduced; otherwise ErrPlatformKeyLost.
func (c *PlatformCheckpointer) InitPlatform(ctx context.Context, db *store.DB) (keyID string, err error) {
	g := chain.Genesis(platformScope())
	if err := db.WithPlatform(ctx, "audit: create the platform chain head", func(ctx context.Context, tx store.Tx) error {
		_, e := tx.Exec(ctx, `INSERT INTO platform_audit_head (scope_id, seq, hash, at) VALUES ($1::uuid, 0, $2, now()) ON CONFLICT (scope_id) DO NOTHING`, PlatformScopeID, g[:])
		return e
	}); err != nil {
		return "", fmt.Errorf("audit: create platform chain head: %w", err)
	}
	err = db.WithPlatform(ctx, "audit: create the platform chain's first checkpoint key", func(ctx context.Context, tx store.Tx) error {
		if e := lockSigner(ctx, tx, platformChainScope()); e != nil {
			return e
		}
		e := tx.QueryRow(ctx, `SELECT key_id FROM platform_audit_checkpoint_key WHERE scope_id = $1::uuid ORDER BY ordinal DESC LIMIT 1`, PlatformScopeID).Scan(&keyID)
		if !store.IsNoRows(e) {
			return e
		}
		var used bool
		if e := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_audit_checkpoint WHERE scope_id = $1::uuid)
			OR EXISTS (SELECT 1 FROM platform_audit_event WHERE scope_id = $1::uuid AND kind = $2)`, PlatformScopeID, string(chain.KindKeyCreated)).Scan(&used); e != nil {
			return e
		}
		if used {
			return ErrPlatformKeyLost
		}
		keyID, e = c.firstKey(ctx, tx)
		return e
	})
	if err != nil {
		return "", fmt.Errorf("audit: initialise the platform chain: %w", err)
	}
	return keyID, nil
}

// firstKey creates the chain's first checkpoint key and appends the two genesis events.
func (c *PlatformCheckpointer) firstKey(ctx context.Context, tx store.Tx) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate platform checkpoint key: %w", err)
	}
	defer clear(priv)
	seed := priv.Seed()
	defer clear(seed)
	dek, err := c.ks.DEK(ctx, tx, 0, platformKeyReason)
	if err != nil {
		return "", fmt.Errorf("installation data key: %w", err)
	}
	defer dek.Destroy()
	keyID := chain.Fingerprint(pub)
	sealed, err := keys.Seal(dek, platformKeyContext(keyID, dek.Version), seed)
	if err != nil {
		return "", fmt.Errorf("seal platform checkpoint key: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO platform_audit_checkpoint_key (scope_id, key_id, public_key, sealed_private_key, key_version, ordinal)
		VALUES ($1::uuid, $2, $3, $4, $5, 1)`, PlatformScopeID, keyID, []byte(pub), sealed, int32(dek.Version)); err != nil {
		return "", fmt.Errorf("store platform checkpoint key: %w", err)
	}
	if err := c.chainer.AppendPlatform(ctx, tx, Event{ID: "audit.key.created." + keyID, Kind: chain.KindKeyCreated, At: time.Now(),
		Actor: systemActor, Component: "audit", Outcome: Success,
		Details: []chain.Detail{{Key: "key_id", Value: keyID}, {Key: "public_key", Value: hex.EncodeToString(pub)}}}); err != nil {
		return "", err
	}
	return keyID, c.chainer.AppendPlatform(ctx, tx, Event{ID: string(KindPlatformInited), Kind: KindPlatformInited, At: time.Now(),
		Actor: systemActor, Component: "audit", Outcome: Success})
}

// Sign signs the platform chain's head if anything was appended since the last checkpoint and hands the
// checkpoint to every anchor after the commit. recorded is false when there was nothing new to sign.
func (c *PlatformCheckpointer) Sign(ctx context.Context, db *store.DB) (cp chain.Checkpoint, recorded bool, err error) {
	return c.sign(ctx, db, nil)
}

// sign is Sign for a caller with no due policy. With one (the cadence job) the head is signed only when
// due, and never for this checkpointer's own unseals alone: signing opens the key, which appends an
// event, so an idle chain would otherwise be signed for ever.
func (c *PlatformCheckpointer) sign(ctx context.Context, db *store.DB, due duePolicy) (cp chain.Checkpoint, recorded bool, err error) {
	sc := c.scope()
	err = db.WithPlatform(ctx, "audit: sign the platform chain head", func(ctx context.Context, tx store.Tx) error {
		if e := lockSigner(ctx, tx, sc); e != nil {
			return e
		}
		if due != nil {
			idle, e := onlyOwnUnseals(ctx, tx, sc)
			if e != nil || idle {
				return e
			}
		}
		var e error
		cp, recorded, e = signHeadInTx(ctx, tx, sc, due)
		return e
	})
	if err != nil || !recorded {
		return cp, false, err
	}
	for _, a := range c.anchors {
		if aerr := a.Anchor(ctx, cp); aerr != nil {
			err = errors.Join(err, aerr)
		}
	}
	if err != nil {
		return cp, true, fmt.Errorf("%w: %v", ErrAnchor, err)
	}
	return cp, true, nil
}

// onlyOwnUnseals reports that the chain has been signed and everything appended since is a successful
// opening of the installation key for this checkpointer. A failed one is signed like any other event.
func onlyOwnUnseals(ctx context.Context, tx store.Tx, sc chainScope) (bool, error) {
	last, haveLast, err := latestCheckpoint(ctx, tx, sc)
	if err != nil || !haveLast {
		return false, err
	}
	var head uint64
	if err := sc.readHead(ctx, tx, sc.id).Scan(&head, new([]byte)); err != nil {
		return false, fmt.Errorf("audit: read head: %w", err)
	}
	rows, err := sc.eventsInRange(ctx, tx, sc.id, last.Seq+1, head)
	if err != nil {
		return false, fmt.Errorf("audit: read unsigned events: %w", err)
	}
	defer rows.Close()
	own := chain.Detail{Key: InstallationReasonDetail, Value: platformKeyReason}
	for rows.Next() {
		var seq uint64
		var envelope, prev, hash []byte
		if err := rows.Scan(&seq, &envelope, &prev, &hash); err != nil {
			return false, fmt.Errorf("audit: read unsigned event: %w", err)
		}
		ev, err := chain.ParseEnvelope(envelope)
		if err != nil {
			return false, fmt.Errorf("audit: read unsigned event: %w", err)
		}
		if ev.Kind != keys.ActionUnseal || ev.Outcome != string(Success) || !slices.Contains(ev.Details, own) {
			return false, nil
		}
	}
	return true, rows.Err()
}

// scope is the platform chain scope with this checkpointer's key opener. Opening the key differs from the
// tenant's only in where the sealed key lives and which data key unseals it, so that part is its own.
func (c *PlatformCheckpointer) scope() chainScope {
	sc := platformChainScope()
	sc.openKey = c.currentKey
	return sc
}

// currentKey opens the platform chain's newest checkpoint key. The caller clears the returned private key.
func (c *PlatformCheckpointer) currentKey(ctx context.Context, tx store.Tx) (string, ed25519.PrivateKey, error) {
	var keyID string
	var sealed []byte
	var version int32
	if err := tx.QueryRow(ctx, `SELECT key_id, sealed_private_key, key_version FROM platform_audit_checkpoint_key WHERE scope_id = $1::uuid ORDER BY ordinal DESC LIMIT 1`, PlatformScopeID).Scan(&keyID, &sealed, &version); err != nil {
		return "", nil, fmt.Errorf("audit: read platform checkpoint key: %w", err)
	}
	dek, err := c.ks.DEK(ctx, tx, uint32(version), platformKeyReason)
	if err != nil {
		return "", nil, fmt.Errorf("audit: installation data key: %w", err)
	}
	defer dek.Destroy()
	seed, err := keys.Open(dek, platformKeyContext(keyID, uint32(version)), sealed)
	if err != nil {
		return "", nil, fmt.Errorf("audit: open platform checkpoint key: %w", err)
	}
	defer clear(seed)
	return keyID, ed25519.NewKeyFromSeed(seed), nil
}

// ListPlatformCheckpoints reads platform checkpoints with after < seq <= upTo (upTo 0: no bound), oldest
// first, at most limit; newest first when newestFirst.
func ListPlatformCheckpoints(ctx context.Context, tx store.Tx, after, upTo uint64, limit int, newestFirst bool) ([]chain.Checkpoint, error) {
	return listCheckpointRows(ctx, tx, platformChainScope(), after, upTo, limit, newestFirst)
}

// ExportPlatform builds an adq-audit-export/1 bundle of the platform chain for from <= seq <= to (0, 0: all
// of it), and records audit.platform.exported. It signs first and ends no later than that checkpoint (to 0
// or beyond it means the checkpoint). A to below the checkpoint leaves the events after the last checkpoint at or
// below it unsigned in the bundle. Operator-only and
// step-up are the caller's gates (ADR-0009 section 6). Verify it with cmd/auditverify.
func (c *PlatformCheckpointer) ExportPlatform(ctx context.Context, db *store.DB, actor authority.Chain, from, to uint64) (chain.Bundle, error) {
	cp, _, err := c.Sign(ctx, db)
	if err != nil && !errors.Is(err, ErrAnchor) {
		return chain.Bundle{}, err
	}
	if to == 0 || to > cp.Seq {
		to = cp.Seq
	}
	if from > to {
		return chain.Bundle{}, fmt.Errorf("%w: from %d, signed up to %d", ErrExportRange, from, to)
	}
	var b chain.Bundle
	err = db.WithPlatform(ctx, "audit: export the platform chain", func(ctx context.Context, tx store.Tx) error {
		var e error
		b, from, to, e = exportRange(ctx, tx, platformChainScope(), from, to)
		if e != nil {
			return e
		}
		return c.chainer.AppendPlatform(ctx, tx, Event{ID: "audit.platform.exported." + strconv.FormatInt(time.Now().UnixNano(), 36), Kind: KindPlatformExported, At: time.Now(),
			Actor: actor, Component: "audit", Outcome: Success,
			Details: []chain.Detail{{Key: "from_seq", Value: strconv.FormatUint(from, 10)}, {Key: "rows", Value: strconv.Itoa(len(b.Events))}, {Key: "to_seq", Value: strconv.FormatUint(to, 10)}}})
	})
	return b, err
}
