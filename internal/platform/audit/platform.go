package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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

// chainPlatform chains a transaction's buffered platform events at commit, after the tenant's own.
func (c *Chainer) chainPlatform(ctx context.Context, tx store.Tx, events []Event) error {
	scope := platformScope()
	var iso string
	if err := tx.QueryRow(ctx, `SELECT current_setting('transaction_isolation')`).Scan(&iso); err != nil {
		return fmt.Errorf("audit: read isolation: %w", err)
	}
	if iso != "read committed" {
		return ErrIsolation
	}
	var seq uint64
	var hashB []byte
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT seq, hash, at FROM platform_audit_head WHERE scope_id = $1::uuid FOR UPDATE`, PlatformScopeID).Scan(&seq, &hashB, &at)
	switch {
	case store.IsNoRows(err):
		return ErrNoPlatformHead
	case err != nil:
		return fmt.Errorf("audit: lock platform chain head: %w", err)
	}
	var prev chain.Hash
	copy(prev[:], hashB)
	head := seq
	seen := map[string][]byte{}
	for _, ev := range events {
		env, _ := toEnvelope(ev)
		ident, err := env.Marshal()
		if err != nil {
			return fmt.Errorf("audit: encode platform event: %w", err)
		}
		if prior, ok := seen[ev.ID]; ok {
			if !bytes.Equal(prior, ident) {
				return fmt.Errorf("%w: %q", ErrEventIDReused, ev.ID)
			}
			continue
		}
		seen[ev.ID] = ident
		var stored []byte
		err = tx.QueryRow(ctx, `SELECT envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND event_id = $2`, PlatformScopeID, ev.ID).Scan(&stored)
		switch {
		case err == nil:
			old, perr := chain.ParseEnvelope(stored)
			if perr != nil {
				return fmt.Errorf("audit: stored platform event %q: %w", ev.ID, perr)
			}
			old.Tenant, old.Seq, old.At = [16]byte{}, 0, time.Time{}
			oldIdent, merr := old.Marshal()
			if merr != nil {
				return fmt.Errorf("audit: stored platform event %q: %w", ev.ID, merr)
			}
			if !bytes.Equal(oldIdent, ident) {
				return fmt.Errorf("%w: %q", ErrEventIDReused, ev.ID)
			}
			continue
		case !store.IsNoRows(err):
			return fmt.Errorf("audit: check platform event id: %w", err)
		}
		if err := tx.QueryRow(ctx, `SELECT greatest(clock_timestamp(), $1::timestamptz)`, at).Scan(&at); err != nil {
			return fmt.Errorf("audit: read clock: %w", err)
		}
		at = at.UTC().Truncate(time.Microsecond)
		env.Tenant, env.Seq, env.At = scope, seq+1, at
		raw, err := env.Marshal()
		if err != nil {
			return fmt.Errorf("audit: encode platform event: %w", err)
		}
		h := chain.Link(scope, env.Seq, prev, chain.BodyHash(raw))
		if _, err := tx.Exec(ctx, `INSERT INTO platform_audit_event (scope_id, seq, at, event_id, kind, envelope, prev_hash, hash)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, PlatformScopeID, env.Seq, at, ev.ID, string(ev.Kind), raw, prev[:], h[:]); err != nil {
			return fmt.Errorf("audit: insert platform event: %w", err)
		}
		prev, seq = h, env.Seq
	}
	if seq == head {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE platform_audit_head SET seq = $2, hash = $3, at = $4 WHERE scope_id = $1::uuid AND seq = $5`, PlatformScopeID, seq, prev[:], at, head)
	if err != nil {
		return fmt.Errorf("audit: advance platform chain head: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrStaleHead
	}
	return nil
}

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

// InitPlatform creates the genesis head, the first checkpoint key and appends audit.checkpoint_key.created
// and audit.platform.initialised. Idempotent: an installation that has a head is left alone. Run it in a
// platform transaction (store.DB.WithPlatform) at first-run setup.
func (c *PlatformCheckpointer) InitPlatform(ctx context.Context, tx store.Tx) error {
	g := chain.Genesis(platformScope())
	tag, err := tx.Exec(ctx, `INSERT INTO platform_audit_head (scope_id, seq, hash, at) VALUES ($1::uuid, 0, $2, now()) ON CONFLICT (scope_id) DO NOTHING`, PlatformScopeID, g[:])
	if err != nil {
		return fmt.Errorf("audit: create platform chain head: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("audit: generate platform checkpoint key: %w", err)
	}
	seed := priv.Seed()
	defer clear(seed)
	dek, err := c.ks.DEK(ctx, tx, 0, platformKeyReason)
	if err != nil {
		return fmt.Errorf("audit: installation data key: %w", err)
	}
	defer dek.Destroy()
	keyID := chain.Fingerprint(pub)
	sealed, err := keys.Seal(dek, platformKeyContext(keyID, dek.Version), seed)
	if err != nil {
		return fmt.Errorf("audit: seal platform checkpoint key: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO platform_audit_checkpoint_key (scope_id, key_id, public_key, sealed_private_key, key_version, ordinal)
		VALUES ($1::uuid, $2, $3, $4, $5, 1)`, PlatformScopeID, keyID, []byte(pub), sealed, int32(dek.Version)); err != nil {
		return fmt.Errorf("audit: store platform checkpoint key: %w", err)
	}
	if err := c.chainer.AppendPlatform(ctx, tx, Event{ID: "audit.key.created." + keyID, Kind: chain.KindKeyCreated, At: time.Now(),
		Actor: systemActor, Component: "audit", Outcome: Success,
		Details: []chain.Detail{{Key: "key_id", Value: keyID}, {Key: "public_key", Value: hex.EncodeToString(pub)}}}); err != nil {
		return err
	}
	return c.chainer.AppendPlatform(ctx, tx, Event{ID: string(KindPlatformInited), Kind: KindPlatformInited, At: time.Now(),
		Actor: systemActor, Component: "audit", Outcome: Success})
}

// Sign signs the platform chain's head if anything was appended since the last checkpoint and hands the
// checkpoint to every anchor after the commit. recorded is false when there was nothing new to sign.
func (c *PlatformCheckpointer) Sign(ctx context.Context, db *store.DB) (cp chain.Checkpoint, recorded bool, err error) {
	err = db.WithPlatform(ctx, "audit: sign the platform chain head", func(ctx context.Context, tx store.Tx) error {
		if _, e := tx.Exec(ctx, `SELECT 1 FROM platform_audit_head WHERE scope_id = $1::uuid FOR UPDATE`, PlatformScopeID); e != nil {
			return fmt.Errorf("audit: lock platform chain: %w", e)
		}
		var seq uint64
		var hash []byte
		if e := tx.QueryRow(ctx, `SELECT seq, hash FROM platform_audit_head WHERE scope_id = $1::uuid`, PlatformScopeID).Scan(&seq, &hash); e != nil {
			if store.IsNoRows(e) {
				return ErrNoPlatformHead
			}
			return fmt.Errorf("audit: read platform head: %w", e)
		}
		cps, e := ListPlatformCheckpoints(ctx, tx, 0, 0, 1, true)
		if e != nil {
			return e
		}
		var last chain.Checkpoint
		if len(cps) > 0 {
			last = cps[0]
		}
		if seq == 0 || (len(cps) > 0 && last.Seq == seq) {
			cp = last
			return nil
		}
		keyID, priv, e := c.currentKey(ctx, tx)
		if e != nil {
			return e
		}
		defer clear(priv)
		n := chain.Checkpoint{Tenant: platformScope(), Seq: seq, KeyID: keyID}
		copy(n.Hash[:], hash)
		if len(cps) > 0 {
			n.PrevSeq, n.PrevHash = last.Seq, last.Hash
		}
		if e := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&n.SignedAt); e != nil {
			return fmt.Errorf("audit: read clock: %w", e)
		}
		n.SignedAt = n.SignedAt.UTC().Truncate(time.Microsecond)
		if e := n.Sign(priv); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `INSERT INTO platform_audit_checkpoint (scope_id, seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, PlatformScopeID, n.Seq, n.Hash[:], n.SignedAt, n.KeyID, n.PrevSeq, n.PrevHash[:], n.Signature); e != nil {
			return fmt.Errorf("audit: record platform checkpoint: %w", e)
		}
		cp, recorded = n, true
		return nil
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
	rows, err := tx.Query(ctx, `SELECT seq, hash, signed_at, key_id, prev_checkpoint_seq, prev_checkpoint_hash, signature
		FROM platform_audit_checkpoint WHERE scope_id = $1::uuid AND seq > $2 AND ($3 = 0 OR seq <= $3)
		ORDER BY CASE WHEN $5::boolean THEN -seq ELSE seq END LIMIT $4`, PlatformScopeID, after, upTo, limit, newestFirst)
	if err != nil {
		return nil, fmt.Errorf("audit: list platform checkpoints: %w", err)
	}
	defer rows.Close()
	var out []chain.Checkpoint
	for rows.Next() {
		cp := chain.Checkpoint{Tenant: platformScope()}
		var h, ph []byte
		if err := rows.Scan(&cp.Seq, &h, &cp.SignedAt, &cp.KeyID, &cp.PrevSeq, &ph, &cp.Signature); err != nil {
			return nil, fmt.Errorf("audit: read platform checkpoint: %w", err)
		}
		copy(cp.Hash[:], h)
		copy(cp.PrevHash[:], ph)
		cp.SignedAt = cp.SignedAt.UTC()
		out = append(out, cp)
	}
	return out, rows.Err()
}

// ExportPlatform builds an adq-audit-export/1 bundle of the platform chain for from <= seq <= to (0, 0: all
// up to the head), ending at a fresh checkpoint, and records audit.platform.exported. Operator-only and
// step-up are the caller's gates (ADR-0009 section 6). Verify it with cmd/auditverify.
func (c *PlatformCheckpointer) ExportPlatform(ctx context.Context, db *store.DB, actor authority.Chain, from, to uint64) (chain.Bundle, error) {
	if _, _, err := c.Sign(ctx, db); err != nil && !errors.Is(err, ErrAnchor) {
		return chain.Bundle{}, err
	}
	var b chain.Bundle
	err := db.WithPlatform(ctx, "audit: export the platform chain", func(ctx context.Context, tx store.Tx) error {
		var head uint64
		if err := tx.QueryRow(ctx, `SELECT seq FROM platform_audit_head WHERE scope_id = $1::uuid`, PlatformScopeID).Scan(&head); err != nil {
			if store.IsNoRows(err) {
				return ErrNoPlatformHead
			}
			return fmt.Errorf("audit: read platform head: %w", err)
		}
		if from == 0 {
			from = 1
		}
		if to == 0 || to > head {
			to = head
		}
		if from > to && head > 0 {
			return fmt.Errorf("audit: empty range %d..%d", from, to)
		}
		b = chain.Bundle{Format: chain.BundleFormat, Tenant: PlatformScopeID, FromSeq: from, ToSeq: to}
		rows, err := tx.Query(ctx, `SELECT seq, envelope, prev_hash, hash FROM platform_audit_event WHERE scope_id = $1::uuid AND seq BETWEEN $2 AND $3 ORDER BY seq`, PlatformScopeID, from, to)
		if err != nil {
			return fmt.Errorf("audit: read platform events: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var ev chain.StoredEvent
			var ph, h []byte
			if err := rows.Scan(&ev.Seq, &ev.Envelope, &ph, &h); err != nil {
				return fmt.Errorf("audit: read platform event: %w", err)
			}
			copy(ev.PrevHash[:], ph)
			copy(ev.Hash[:], h)
			b.Events = append(b.Events, ev)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("audit: read platform events: %w", err)
		}
		rows.Close()
		after := uint64(0)
		if from > 1 {
			after = from - 2
		}
		cps, err := ListPlatformCheckpoints(ctx, tx, after, to, 1<<20, false)
		if err != nil {
			return err
		}
		b.Checkpoints = cps
		if from > 1 && (len(cps) == 0 || cps[0].Seq != from-1) {
			return ErrNoBoundary
		}
		krows, err := tx.Query(ctx, `SELECT seq, envelope FROM platform_audit_event WHERE scope_id = $1::uuid AND kind IN ($2, $3) ORDER BY seq`, PlatformScopeID, chain.KindKeyCreated, chain.KindKeyRetired)
		if err != nil {
			return fmt.Errorf("audit: read platform key events: %w", err)
		}
		defer krows.Close()
		idx := map[string]int{}
		for krows.Next() {
			var seq uint64
			var raw []byte
			if err := krows.Scan(&seq, &raw); err != nil {
				return fmt.Errorf("audit: read platform key event: %w", err)
			}
			env, err := chain.ParseEnvelope(raw)
			if err != nil {
				return fmt.Errorf("audit: platform key event %d: %w", seq, err)
			}
			keyID, _ := env.Detail("key_id")
			switch env.Kind {
			case chain.KindKeyCreated:
				pub, _ := env.Detail("public_key")
				pb, err := hex.DecodeString(pub)
				if err != nil {
					return fmt.Errorf("audit: platform key event %d: %w", seq, err)
				}
				idx[keyID] = len(b.Keys)
				b.Keys = append(b.Keys, chain.KeyInfo{KeyID: keyID, PublicKey: pb, CreatedSeq: seq})
			case chain.KindKeyRetired:
				if i, ok := idx[keyID]; ok {
					b.Keys[i].RetiredSeq = seq
				}
			}
		}
		if err := krows.Err(); err != nil {
			return err
		}
		return c.chainer.AppendPlatform(ctx, tx, Event{ID: "audit.platform.exported." + strconv.FormatInt(time.Now().UnixNano(), 36), Kind: KindPlatformExported, At: time.Now(),
			Actor: actor, Component: "audit", Outcome: Success,
			Details: []chain.Detail{{Key: "from_seq", Value: strconv.FormatUint(from, 10)}, {Key: "rows", Value: strconv.Itoa(len(b.Events))}, {Key: "to_seq", Value: strconv.FormatUint(to, 10)}}})
	})
	return b, err
}
