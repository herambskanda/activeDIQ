package sync

import (
	"context"
	"errors"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// CauseOf is the registered cause (spec §8.3) of a failed read, from the typed error alone, and false when
// no registered cause fits. It decides by the connector contract's ErrorCode and nothing else: an error text
// is never read, and a bare gRPC Unavailable (which may be the tunnel to the connector, not a DC) fits none.
// A failure that no cause fits (a stream cut off, a store error, a protocol breach) is not given the
// nearest-looking one, because the Health timeline would then state a cause nobody observed.
//
// UNREACHABLE_DC fits none, deliberately. H2 ("all DCs unreachable") is a fact about the whole DC set that a
// reader bound to one DC can never observe, and H1 needs the DC named and proved down. The connector emits
// the code for a genuine network or LDAP failure, for a cancelled or timed-out call, for a DSA pin mismatch
// (the DC answered) and for a bound DC whose identity is unavailable; the code alone cannot tell them
// apart. It maps again when the contract carries those distinctions (T-1307, T-1308).
func CauseOf(err error) (Cause, bool) {
	var ce *ConnectorError
	if !errors.As(err, &ce) {
		return "", false
	}
	switch ce.Reason {
	case connectorv1.ErrorCode_ERROR_CODE_BIND_FAILED:
		return CauseAuthRejected, true
	case connectorv1.ErrorCode_ERROR_CODE_TRANSPORT_SECURITY:
		return CauseTLSUntrusted, true
	case connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS:
		return CauseRightsReadLost, true
	}
	return "", false
}

// observationsOf is the DM-26 DcObservation of the DC a read was served by: reachable, and the clock skew
// the connector measured (the DC's rootDSE time minus ours). invocation_id_changed stays unset: a cycle that
// reads by scoped search does not compare invocation ids, so it does not claim to have checked.
func observationsOf(dsa string, o *connectorv1.Observation) []DcObservation {
	if dsa == "" || o == nil || o.GetReceivedAt() == nil {
		return nil
	}
	obs := DcObservation{DSA: dsa, ObservedAt: o.GetReceivedAt().AsTime(), Reachable: true}
	if o.GetDcTime() != nil {
		ms := o.GetDcTime().AsTime().Sub(obs.ObservedAt).Milliseconds()
		obs.ClockSkewMS = &ms
	}
	return []DcObservation{obs}
}

// recordFailure writes the failed DM-26 row of a domain whose cycle failed, in a transaction of its own (the
// cycle's work is not that transaction, DM-26.I1), when the failure has a registered cause. It moves no
// data_as_of and no cursor. Its own failure never replaces the cycle's error: it is logged by class, and
// the report counts a failure that was not recorded.
func (e *Engine) recordFailure(ctx context.Context, tid tenant.ID, key Key, kind CycleKind, started time.Time, d *DomainReport, dsa string, cause error) {
	c, ok := CauseOf(cause)
	if !ok {
		d.FailureUnrecorded = true
		return
	}
	err := e.Tenants.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		_, err := e.Cycles.Record(ctx, tx, CycleRecord{Key: key, Kind: kind, StartedAt: started, CompletedAt: e.utc(),
			ObjectsRead: d.Entries, ObjectsChanged: d.Inserted + d.Updated, DC: dsa, Result: ResultFailed, Cause: c})
		return err
	})
	if err != nil {
		d.FailureUnrecorded = true
		phase, class := errClass(err)
		e.log().Warn("sync: could not record a failed cycle", "nc", string(d.NC), "cause", string(c), "error_phase", phase, "error_class", class)
		return
	}
	d.FailureCause = c
}
