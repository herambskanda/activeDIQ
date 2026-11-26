// cycles.go is DM-26 SyncCycle and its DcObservation: the per-cycle record of the sync, and the only writer of
// public.sync_cycles and public.dc_observations (migration 0101). It feeds the freshness cause and the Health
// tab's 30-day timeline; it holds identifiers, counts and codes, never a name, a DN or an error text.

package sync

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var (
	_ = tablekind.Declare(tablekind.Table{Name: "public.sync_cycles", Entity: "DM-26", Kind: tablekind.Tenant, AppendOnly: true})
	_ = tablekind.Declare(tablekind.Table{Name: "public.dc_observations", Entity: "DM-26", Kind: tablekind.Tenant, AppendOnly: true})
)

// CycleKind is what a cycle did (DM-26): the first full read of a partition, a change-feed read, or a full
// read that repeats an earlier one (a resync).
type CycleKind string

// The cycle kinds.
const (
	CycleInitial     CycleKind = "initial"
	CycleIncremental CycleKind = "incremental"
	CycleFull        CycleKind = "full"
)

// CycleResult is how a cycle ended. It is the result of one cycle, never a lifecycle state (X5).
type CycleResult string

// The results. Only a complete cycle has a data_as_of; a partial or failed one never moves it (DM-26.I2).
const (
	ResultComplete CycleResult = "complete"
	ResultPartial  CycleResult = "partial"
	ResultFailed   CycleResult = "failed"
)

// Cause is a registered cause code of forest-connection spec §8.3, H1 to H14. The registry is closed: the
// database refuses anything else, and so does Valid.
type Cause string

// The registered causes (spec §8.3). Only the ones a sync cycle can observe are used by the engine today
// (see CauseOf); the rest are the names the Health tab and the other writers use.
const (
	CauseOneDCUnreachable    Cause = "H1"
	CauseAllDCsUnreachable   Cause = "H2"
	CauseDCChanged           Cause = "H3"
	CauseInvocationIDChanged Cause = "H4"
	CauseUSNRollback         Cause = "H5"
	CauseCookieRejected      Cause = "H6"
	CauseAuthRejected        Cause = "H7"
	CauseTLSUntrusted        Cause = "H8"
	CauseClockSkew           Cause = "H9"
	CauseRightsOverPrivilege Cause = "H10"
	CauseRightsReadLost      Cause = "H11"
	CauseDomainRemoved       Cause = "H12"
	CauseSchemaChanged       Cause = "H13"
	CauseDeletionSettings    Cause = "H14"
)

// Valid reports whether c is a registered cause.
func (c Cause) Valid() bool {
	switch c {
	case CauseOneDCUnreachable, CauseAllDCsUnreachable, CauseDCChanged, CauseInvocationIDChanged, CauseUSNRollback,
		CauseCookieRejected, CauseAuthRejected, CauseTLSUntrusted, CauseClockSkew, CauseRightsOverPrivilege,
		CauseRightsReadLost, CauseDomainRemoved, CauseSchemaChanged, CauseDeletionSettings:
		return true
	}
	return false
}

// DcObservation is what one cycle saw of one DC (DM-26). ClockSkewMS and InvocationIDChanged are pointers
// because nil means "this cycle did not check", which the Health tab shows greyed and never as passing.
type DcObservation struct {
	// DSA is the DC's DSA objectGUID, canonical lower-case text.
	DSA        string
	ObservedAt time.Time
	Reachable  bool
	// ClockSkewMS is the DC's clock minus ours, in milliseconds.
	ClockSkewMS         *int64
	InvocationIDChanged *bool
	// Error is the registered cause of an unreachable DC; empty exactly when Reachable.
	Error Cause
}

// CycleRecord is one cycle to record.
type CycleRecord struct {
	Key  Key
	Kind CycleKind
	// StartedAt and CompletedAt bracket the cycle by the engine's clock.
	StartedAt, CompletedAt time.Time
	// ObjectsRead is how many entries the cycle read and ObjectsChanged how many of them changed a row.
	ObjectsRead, ObjectsChanged int
	// DC is the DSA GUID of the DC the cycle used; empty when none answered or for Entra.
	DC     string
	Result CycleResult
	// Cause is required for a partial or failed cycle and refused for a complete one.
	Cause Cause
	// FailedPartition is the partition that failed, required for a partial cycle and refused otherwise.
	FailedPartition Partition
	// Observations are the per-DC checks of the cycle (AD only).
	Observations []DcObservation
}

// Recorded is what an insert returned.
type Recorded struct {
	ID string
	// DataAsOf is the commit time of a complete cycle (the transaction's time), the zero time otherwise.
	DataAsOf time.Time
}

// ErrBadCycle is a malformed record. Nothing was written.
var ErrBadCycle = errors.New("sync: invalid cycle record")

// Cycles is the only writer of sync_cycles and dc_observations. It holds no state: every method runs in the
// caller's tenant transaction, which the caller opened and which commits or rolls back with what the
// record describes. A complete cycle is recorded in the transaction of its last inventory batch (DM-26.I1),
// so its data_as_of is the time of that commit; a partial or failed one is recorded in a transaction of
// its own, so that a rollback of the cycle's work cannot take the record with it.
type Cycles struct{}

func (r CycleRecord) validate() error {
	if err := r.Key.validate(); err != nil {
		return err
	}
	bad := func(why string) error { return fmt.Errorf("%w: %s", ErrBadCycle, why) }
	switch r.Kind {
	case CycleInitial, CycleIncremental, CycleFull:
	default:
		return bad("kind")
	}
	switch r.Result {
	case ResultComplete:
		if r.Cause != "" {
			return bad("a complete cycle has no cause")
		}
	case ResultPartial, ResultFailed:
		if !r.Cause.Valid() {
			return bad("a partial or failed cycle needs a registered cause")
		}
	default:
		return bad("result")
	}
	if (r.Result == ResultPartial) != (r.FailedPartition != "") || (r.FailedPartition != "" && !r.FailedPartition.valid()) {
		return bad("failed partition")
	}
	if r.StartedAt.IsZero() || r.CompletedAt.IsZero() || r.CompletedAt.Before(r.StartedAt) {
		return bad("times")
	}
	if r.ObjectsRead < 0 || r.ObjectsChanged < 0 || r.ObjectsChanged > r.ObjectsRead {
		return bad("counts")
	}
	if _, err := optGUID(r.DC); err != nil {
		return bad("dc")
	}
	for _, o := range r.Observations {
		if _, err := optGUID(o.DSA); err != nil || o.DSA == "" || o.ObservedAt.IsZero() {
			return bad("observation")
		}
		if o.Reachable != (o.Error == "") || (o.Error != "" && !o.Error.Valid()) {
			return bad("observation error")
		}
	}
	return nil
}

// Record inserts the cycle and its DC observations into the caller's tenant transaction.
//
// For a complete cycle data_as_of is the transaction's time and last_change_at is that time when the cycle
// changed anything, and otherwise the previous complete cycle's value for the partition (a quiet directory
// has a fresh data_as_of and an old last change, spec §8.1 rule 1). A partial or failed cycle has no
// data_as_of, so it moves nothing the freshness reads.
func (Cycles) Record(ctx context.Context, tx store.Tx, rec CycleRecord) (Recorded, error) {
	if err := rec.validate(); err != nil {
		return Recorded{}, err
	}
	if err := requireTenant(ctx, tx); err != nil {
		return Recorded{}, err
	}
	var failedPartition, dc *string
	if rec.FailedPartition != "" {
		p := string(rec.FailedPartition)
		failedPartition = &p
	}
	if rec.DC != "" {
		dc = &rec.DC
	}
	var cause *string
	if rec.Cause != "" {
		c := string(rec.Cause)
		cause = &c
	}
	var (
		out Recorded
		as  *time.Time
	)
	err := tx.QueryRow(ctx, `INSERT INTO public.sync_cycles AS c (tenant_id, connection_id, partition, kind, started_at, completed_at,
		data_as_of, last_change_at, objects_read, objects_changed, dc_dsa_guid, result, cause, failed_partition)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, $3, $4, $5,
		  CASE WHEN $6 = 'complete' THEN now() END,
		  CASE WHEN $6 <> 'complete' THEN NULL WHEN $8::int > 0 THEN now() ELSE
		    (SELECT max(p.last_change_at) FROM public.sync_cycles p
		      WHERE p.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND p.connection_id = $1::uuid AND p.partition = $2) END,
		  $7, $8, $9::uuid, $6, $10, $11)
		RETURNING c.id::text, c.data_as_of`,
		string(rec.Key.Connection), string(rec.Key.Partition), string(rec.Kind), rec.StartedAt.UTC(), rec.CompletedAt.UTC(),
		string(rec.Result), rec.ObjectsRead, rec.ObjectsChanged, dc, cause, failedPartition).Scan(&out.ID, &as)
	if err != nil {
		return Recorded{}, writeErr("record cycle", err)
	}
	if as != nil {
		out.DataAsOf = as.UTC()
	}
	for _, o := range rec.Observations {
		var errCode *string
		if o.Error != "" {
			e := string(o.Error)
			errCode = &e
		}
		// Two cycles that saw the same DC at the same instant keep one observation: the key is the DM-26 one.
		if _, err := tx.Exec(ctx, `INSERT INTO public.dc_observations (tenant_id, connection_id, dsa_guid, observed_at, cycle_id,
			reachable, clock_skew_ms, invocation_id_changed, error_code)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7, $8)
			ON CONFLICT DO NOTHING`,
			string(rec.Key.Connection), o.DSA, o.ObservedAt.UTC(), out.ID, o.Reachable, o.ClockSkewMS, o.InvocationIDChanged, errCode); err != nil {
			return Recorded{}, writeErr("record dc observation", err)
		}
	}
	return out, nil
}

// Retain deletes the tenant's cycles older than 30 days, except the newest complete cycle of each partition,
// and their DC observations (DM-26.I4). It returns how many cycles it deleted. The database function is the
// only deletion path and the window is fixed in it; nothing here can shorten it.
func (Cycles) Retain(ctx context.Context, tx store.Tx) (int64, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return 0, err
	}
	var n int64
	if err := tx.QueryRow(ctx, `SELECT public.sync_cycles_retain()`).Scan(&n); err != nil {
		return 0, writeErr("retain cycles", err)
	}
	return n, nil
}
