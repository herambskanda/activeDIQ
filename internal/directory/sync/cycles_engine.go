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
// UNREACHABLE_DC maps to H1 only when the connector named the DC that failed (T-1307 split the code from
// cancelled calls, pin mismatches and unavailable identities, which have codes of their own). It never maps
// to H2: that is a fact about the whole DC set, which a reader bound to one DC cannot observe. An
// UNREACHABLE_DC that names no DC fits none.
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
	case connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC:
		if ce.DC != "" {
			return CauseOneDCUnreachable, true
		}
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
	var obs []DcObservation
	if c == CauseOneDCUnreachable {
		// The DC the connector named is the one that failed. A read pinned to another DC would be a
		// contradiction, not an observation: record nothing rather than blame the wrong DC.
		var ce *ConnectorError
		errors.As(cause, &ce)
		if dsa != "" && ce.DC != dsa {
			d.FailureUnrecorded = true
			return
		}
		obs = []DcObservation{{DSA: ce.DC, ObservedAt: e.utc(), Reachable: false, Error: CauseOneDCUnreachable}}
	}
	err := e.Tenants.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		_, err := e.Cycles.Record(ctx, tx, CycleRecord{Key: key, Kind: kind, StartedAt: started, CompletedAt: e.utc(),
			ObjectsRead: d.Entries, ObjectsChanged: d.Inserted + d.Updated, DC: dsa, Result: ResultFailed, Cause: c, Observations: obs})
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
