package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// A chain scope is one hash chain: a tenant's (ADR-0005 rule 11) or the installation's platform chain
// (ADR-0009 section 6). Both have one shape (head, events, checkpoints, keys), so the chaining, checkpoint
// signing and export logic below is written once and takes the scope. What differs is only the table names,
// which the sqlconst analyzer (FF-SP2) requires to be part of constant statement text: so each scope
// supplies its statements as constants (scopeSQL, declared next to the scope) and no code is shared by
// copying. Every statement binds the scope id as $1::uuid.
type scopeSQL struct {
	lockHead         string // SELECT seq, hash, at ... FOR UPDATE
	readHead         string // SELECT seq, hash
	eventByID        string // SELECT envelope WHERE event_id = $2
	insertEvent      string // (scope, seq, at, event_id, kind, envelope, prev_hash, hash)
	advanceHead      string // SET seq=$2, hash=$3, at=$4 WHERE seq=$5
	eventsInRange    string // seq, envelope, prev_hash, hash WHERE seq BETWEEN $2 AND $3
	keyEvents        string // seq, envelope WHERE kind IN ($2, $3)
	purgeEvent       string // newest envelope of kind $2
	insertCheckpoint string
	listCheckpoints  string
}

type chainScope struct {
	id      string
	raw     [16]byte
	sql     *scopeSQL
	noHead  error
	openKey func(ctx context.Context, tx store.Tx) (keyID string, priv ed25519.PrivateKey, err error)
}

// chainEvents chains events onto the scope's head inside tx (ADR-0005 rule 11, steps 1 to 4). enrich, when
// set, fills the envelope from the personal side store before it is hashed (tenant chain only).
func chainEvents(ctx context.Context, tx store.Tx, sc chainScope, events []Event, enrich func(Event, *chain.Envelope) error) error {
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
	err := tx.QueryRow(ctx, sc.sql.lockHead, sc.id).Scan(&seq, &hashB, &at)
	switch {
	case store.IsNoRows(err):
		return sc.noHead
	case err != nil:
		return fmt.Errorf("audit: lock chain head: %w", err)
	}
	var prev chain.Hash
	copy(prev[:], hashB)
	head := seq

	seen := map[string][]byte{}
	for _, ev := range events {
		// The event's identity is its content without the fields the chain assigns (tenant, seq, at).
		env, _ := toEnvelope(ev) // refs are minted per attempt (random value IDs), so identity excludes them
		ident, err := env.Marshal()
		if err != nil {
			return fmt.Errorf("audit: encode event: %w", err)
		}
		if prior, ok := seen[ev.ID]; ok {
			if !bytes.Equal(prior, ident) {
				return fmt.Errorf("%w: %q", ErrEventIDReused, ev.ID)
			}
			continue
		}
		seen[ev.ID] = ident
		var stored []byte
		err = tx.QueryRow(ctx, sc.sql.eventByID, sc.id, ev.ID).Scan(&stored)
		switch {
		case err == nil:
			// A retried append after an ambiguous COMMIT is the same event; anything else under this
			// ID would be silently lost, so it fails the transaction.
			old, perr := chain.ParseEnvelope(stored)
			if perr != nil {
				return fmt.Errorf("audit: stored event %q: %w", ev.ID, perr)
			}
			old.Tenant, old.Seq, old.At = [16]byte{}, 0, time.Time{}
			old.Snapshots = nil
			for i := range old.Changes {
				old.Changes[i].Before, old.Changes[i].After = nil, nil
			}
			oldIdent, merr := old.Marshal()
			if merr != nil {
				return fmt.Errorf("audit: stored event %q: %w", ev.ID, merr)
			}
			if !bytes.Equal(oldIdent, ident) {
				return fmt.Errorf("%w: %q", ErrEventIDReused, ev.ID)
			}
			continue
		case !store.IsNoRows(err):
			return fmt.Errorf("audit: check event id: %w", err)
		}
		if err := tx.QueryRow(ctx, `SELECT greatest(clock_timestamp(), $1::timestamptz)`, at).Scan(&at); err != nil {
			return fmt.Errorf("audit: read clock: %w", err)
		}
		at = at.UTC().Truncate(time.Microsecond)
		if enrich != nil {
			if err := enrich(ev, &env); err != nil {
				return err
			}
		}
		env.Tenant, env.Seq, env.At = sc.raw, seq+1, at
		raw, err := env.Marshal()
		if err != nil {
			return fmt.Errorf("audit: encode event: %w", err)
		}
		h := chain.Link(sc.raw, env.Seq, prev, chain.BodyHash(raw))
		if _, err := tx.Exec(ctx, sc.sql.insertEvent, sc.id, env.Seq, at, ev.ID, string(ev.Kind), raw, prev[:], h[:]); err != nil {
			return fmt.Errorf("audit: insert event: %w", err)
		}
		prev, seq = h, env.Seq
	}
	if seq == head {
		return nil
	}
	tag, err := tx.Exec(ctx, sc.sql.advanceHead, sc.id, seq, prev[:], at, head)
	if err != nil {
		return fmt.Errorf("audit: advance chain head: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrStaleHead
	}
	return nil
}

// listCheckpointRows reads the scope's checkpoints with after < seq <= upTo (upTo 0: no upper bound),
// oldest first, at most limit; newest first when newestFirst.
func listCheckpointRows(ctx context.Context, tx store.Tx, sc chainScope, after, upTo uint64, limit int, newestFirst bool) ([]chain.Checkpoint, error) {
	rows, err := tx.Query(ctx, sc.sql.listCheckpoints, sc.id, after, upTo, limit, newestFirst)
	if err != nil {
		return nil, fmt.Errorf("audit: list checkpoints: %w", err)
	}
	defer rows.Close()
	var out []chain.Checkpoint
	for rows.Next() {
		cp := chain.Checkpoint{Tenant: sc.raw}
		var h, ph []byte
		if err := rows.Scan(&cp.Seq, &h, &cp.SignedAt, &cp.KeyID, &cp.PrevSeq, &ph, &cp.Signature); err != nil {
			return nil, fmt.Errorf("audit: read checkpoint: %w", err)
		}
		copy(cp.Hash[:], h)
		copy(cp.PrevHash[:], ph)
		cp.SignedAt = cp.SignedAt.UTC()
		out = append(out, cp)
	}
	return out, rows.Err()
}

func latestCheckpoint(ctx context.Context, tx store.Tx, sc chainScope) (chain.Checkpoint, bool, error) {
	cps, err := listCheckpointRows(ctx, tx, sc, 0, 0, 1, true)
	if err != nil || len(cps) == 0 {
		return chain.Checkpoint{}, false, err
	}
	return cps[0], true, nil
}

// signHeadInTx signs the head if anything was appended since the latest checkpoint (and due, when set,
// agrees); otherwise it returns that checkpoint with ok false.
func signHeadInTx(ctx context.Context, tx store.Tx, sc chainScope, due duePolicy) (cp chain.Checkpoint, ok bool, err error) {
	var head struct {
		seq  uint64
		hash []byte
	}
	if err := tx.QueryRow(ctx, sc.sql.readHead, sc.id).Scan(&head.seq, &head.hash); err != nil {
		if store.IsNoRows(err) {
			return chain.Checkpoint{}, false, sc.noHead
		}
		return chain.Checkpoint{}, false, fmt.Errorf("audit: read head: %w", err)
	}
	last, haveLast, err := latestCheckpoint(ctx, tx, sc)
	if err != nil {
		return chain.Checkpoint{}, false, err
	}
	if head.seq == 0 || (haveLast && last.Seq == head.seq) {
		return last, false, nil
	}
	if due != nil && haveLast {
		var secs float64
		if err := tx.QueryRow(ctx, `SELECT extract(epoch FROM clock_timestamp() - $1::timestamptz)`, last.SignedAt).Scan(&secs); err != nil {
			return chain.Checkpoint{}, false, fmt.Errorf("audit: read clock: %w", err)
		}
		if !due(head.seq-last.Seq, time.Duration(secs*float64(time.Second))) {
			return last, false, nil
		}
	}
	cp, err = signAt(ctx, tx, sc, head.seq, head.hash, last, haveLast)
	return cp, err == nil, err
}

// signAt signs the event (seq, hash), chained to the latest checkpoint, and records it.
func signAt(ctx context.Context, tx store.Tx, sc chainScope, seq uint64, hash []byte, last chain.Checkpoint, haveLast bool) (chain.Checkpoint, error) {
	keyID, priv, err := sc.openKey(ctx, tx)
	if err != nil {
		return chain.Checkpoint{}, err
	}
	defer clear(priv)
	cp := chain.Checkpoint{Tenant: sc.raw, Seq: seq, KeyID: keyID}
	copy(cp.Hash[:], hash)
	if haveLast {
		cp.PrevSeq, cp.PrevHash = last.Seq, last.Hash
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&cp.SignedAt); err != nil {
		return chain.Checkpoint{}, fmt.Errorf("audit: read clock: %w", err)
	}
	cp.SignedAt = cp.SignedAt.UTC().Truncate(time.Microsecond)
	if err := cp.Sign(priv); err != nil {
		return chain.Checkpoint{}, err
	}
	if _, err := tx.Exec(ctx, sc.sql.insertCheckpoint, sc.id, cp.Seq, cp.Hash[:], cp.SignedAt, cp.KeyID, cp.PrevSeq, cp.PrevHash[:], cp.Signature); err != nil {
		return chain.Checkpoint{}, fmt.Errorf("audit: record checkpoint: %w", err)
	}
	return cp, nil
}

// lockSigner allows one signer per scope at a time, whatever the lease says: the checkpoint chain is a
// list (each names its predecessor), so two signers that read the same predecessor would fork it. The lock
// is held to the commit, so the head and the predecessor read afterwards are the ones this checkpoint
// extends. A worker whose lease lapsed mid-run therefore cannot leave a gap or a fork (T-0304).
func lockSigner(ctx context.Context, tx store.Tx, sc chainScope) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit.checkpoint/' || $1::text, 0))`, sc.id); err != nil {
		return fmt.Errorf("audit: serialise checkpoint signers: %w", err)
	}
	return nil
}

// exportRange reads the events, checkpoints and key manifest of from..to (0, 0: the whole chain) into a
// bundle. It is the read half of an export; the caller appends its own audit.*exported event.
func exportRange(ctx context.Context, tx store.Tx, sc chainScope, from, to uint64) (b chain.Bundle, f, t uint64, err error) {
	var head uint64
	if err := tx.QueryRow(ctx, sc.sql.readHead, sc.id).Scan(&head, new([]byte)); err != nil {
		if store.IsNoRows(err) {
			return b, 0, 0, sc.noHead
		}
		return b, 0, 0, fmt.Errorf("audit: read head: %w", err)
	}
	if from == 0 {
		from = 1
	}
	if to == 0 || to > head {
		to = head
	}
	if from > to && head > 0 {
		return b, 0, 0, fmt.Errorf("audit: empty range %d..%d", from, to)
	}
	b = chain.Bundle{Format: chain.BundleFormat, Tenant: sc.id, FromSeq: from, ToSeq: to}
	rows, err := tx.Query(ctx, sc.sql.eventsInRange, sc.id, from, to)
	if err != nil {
		return b, 0, 0, fmt.Errorf("audit: read events: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ev chain.StoredEvent
		var ph, h []byte
		if err := rows.Scan(&ev.Seq, &ev.Envelope, &ph, &h); err != nil {
			return b, 0, 0, fmt.Errorf("audit: read event: %w", err)
		}
		copy(ev.PrevHash[:], ph)
		copy(ev.Hash[:], h)
		b.Events = append(b.Events, ev)
	}
	if err := rows.Err(); err != nil {
		return b, 0, 0, fmt.Errorf("audit: read events: %w", err)
	}
	rows.Close()
	lo := from - 1 // the checkpoint just below the range is where verification starts
	after := uint64(0)
	if lo > 0 {
		after = lo - 1
	}
	cps, err := listCheckpointRows(ctx, tx, sc, after, to, 1<<20, false)
	if err != nil {
		return b, 0, 0, err
	}
	b.Checkpoints = cps
	if from > 1 && (len(cps) == 0 || cps[0].Seq != lo) {
		return b, 0, 0, ErrNoBoundary
	}
	b.Keys, err = keyManifest(ctx, tx, sc)
	return b, from, to, err
}
