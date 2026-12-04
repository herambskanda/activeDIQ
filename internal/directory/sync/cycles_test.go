package sync_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// cyclesForest is two domains of 60 and 40 objects: enough for a cycle of each, quick on two Postgres versions.
func cyclesForest() *forest {
	f := newForest()
	f.build(ncA, 1, 60, 10)
	f.build(ncB, 2, 40, 5)
	return f
}

type cycleRow struct {
	Kind, Result, Partition string
	Cause, DC               *string
	DataAsOf, LastChange    *time.Time
	Read, Changed           int
	Started, Completed      time.Time
	Xmin                    string
}

func (e *env) cycles(t *testing.T, nc uint64) []cycleRow {
	t.Helper()
	var out []cycleRow
	err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, result, partition, cause, dc_dsa_guid::text, data_as_of, last_change_at, objects_read, objects_changed,
			started_at, completed_at, xmin::text FROM public.sync_cycles WHERE connection_id = $1::uuid AND partition = $2 ORDER BY completed_at, xmin::text::bigint`, string(e.conn), gtext(nc))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c cycleRow
			if err := rows.Scan(&c.Kind, &c.Result, &c.Partition, &c.Cause, &c.DC, &c.DataAsOf, &c.LastChange, &c.Read, &c.Changed, &c.Started, &c.Completed, &c.Xmin); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) text(t *testing.T, q string, args ...any) string {
	t.Helper()
	var s string
	if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error { return tx.QueryRow(ctx, q, args...).Scan(&s) }); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return s
}

// afterRecord writes the real row and then fails, so the transaction that holds the last batch rolls back
// with the record in it.
type afterRecord struct{ inner dsync.Cycles }

func (a afterRecord) Record(ctx context.Context, tx store.Tx, rec dsync.CycleRecord) (dsync.Recorded, error) {
	r, err := a.inner.Record(ctx, tx, rec)
	if err != nil {
		return r, err
	}
	return r, errors.New("injected: the commit does not happen")
}

// TestCompleteCycleRowIsInTheTransactionOfTheLastBatch is acceptance 1: one complete row per completed
// domain, in the very transaction that stored the pass and the cursor, with data_as_of that transaction's
// time; and a cycle whose last transaction rolls back leaves no complete row, no pass and no cursor move.
func TestCompleteCycleRowIsInTheTransactionOfTheLastBatch(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		r := e.rig(t, newFake(cyclesForest().doms...), ncA, ncB)
		r.fake.skew = 2500 * time.Millisecond
		if _, err := r.run(context.Background()); err != nil {
			t.Fatalf("FullCycle: %v", err)
		}
		for _, nc := range []uint64{ncA, ncB} {
			rows := e.cycles(t, nc)
			if len(rows) != 1 {
				t.Fatalf("%s: %d cycle rows, want exactly 1", gtext(nc), len(rows))
			}
			c := rows[0]
			if c.Result != "complete" || c.Kind != "initial" || c.Cause != nil || c.DataAsOf == nil {
				t.Fatalf("row = %+v", c)
			}
			if c.Read != c.Changed || c.Read == 0 || c.LastChange == nil || !c.LastChange.Equal(*c.DataAsOf) {
				t.Fatalf("counts or last change: %+v", c)
			}
			if c.DC == nil || *c.DC != gtext(0xd5a) {
				t.Fatalf("dc = %v", c.DC)
			}
			// The same transaction as the pass and the cursor: one xmin, and data_as_of is its time.
			cur := e.text(t, `SELECT xmin::text || '|' || updated_at::text FROM public.sync_cursors WHERE connection_id = $1::uuid AND partition = $2`, string(e.conn), gtext(nc))
			pass := e.text(t, `SELECT xmin::text || '|' || state_changed_at::text FROM public.nc_sync_passes WHERE connection_id = $1::uuid AND nc_guid = $2::uuid`, string(e.conn), gtext(nc))
			own := e.text(t, `SELECT xmin::text || '|' || data_as_of::text FROM public.sync_cycles WHERE connection_id = $1::uuid AND partition = $2`, string(e.conn), gtext(nc))
			if cur != own || pass != own {
				t.Fatalf("cursor %q, pass %q, cycle %q: not one transaction and one time", cur, pass, own)
			}
			obs := e.text(t, `SELECT reachable::text || '|' || clock_skew_ms::text || '|' || COALESCE(invocation_id_changed::text, 'unchecked') FROM public.dc_observations WHERE cycle_id = (SELECT id FROM public.sync_cycles WHERE connection_id = $1::uuid AND partition = $2)`, string(e.conn), gtext(nc))
			if obs != "true|2500|unchecked" {
				t.Fatalf("dc observation = %q", obs)
			}
		}
	})

	each(t, func(t *testing.T, e *env) {
		r := e.rig(t, newFake(cyclesForest().doms...), ncA)
		r.eng.Cycles = afterRecord{}
		if _, err := r.run(context.Background()); err == nil {
			t.Fatal("a rolled-back last batch was a success")
		}
		if n := e.count(t, `SELECT count(*) FROM public.sync_cycles WHERE result = 'complete'`); n != 0 {
			t.Fatalf("%d complete rows after a rollback", n)
		}
		if n := e.count(t, `SELECT count(*) FROM public.dc_observations`); n != 0 {
			t.Fatalf("%d observations after a rollback", n)
		}
		if n := e.count(t, `SELECT count(*) FROM public.nc_sync_passes WHERE last_pass_at IS NOT NULL`); n != 0 {
			t.Fatalf("a pass was recorded")
		}
		if s := e.text(t, `SELECT state FROM public.sync_cursors WHERE connection_id = $1::uuid`, string(e.conn)); s != "initial_sync" {
			t.Fatalf("cursor state = %s", s)
		}
	})
}

// TestFailedCycleRowIsItsOwnAndMovesNothing is acceptance 2: a domain whose read failed with a registered
// cause has a failed row, written apart from the cycle's work, with no data_as_of; the other domain's
// complete row stands; the failed domain's pass and cursor did not move; the row holds codes only. A later
// good run adds the complete row.
func TestFailedCycleRowIsItsOwnAndMovesNothing(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		f := newFake(cyclesForest().doms...)
		f.typedErr[gtext(ncB)] = connectorv1.ErrorCode_ERROR_CODE_BIND_FAILED
		f.typedAfter = 15
		r := e.rig(t, f, ncA, ncB)
		rep, err := r.run(context.Background())
		if !errors.Is(err, dsync.ErrConnector) {
			t.Fatalf("err = %v", err)
		}
		if strings.Contains(err.Error(), leakSentinel) {
			t.Fatalf("error carries a directory value: %v", err)
		}
		if rep.Domains[1].FailureCause != dsync.CauseAuthRejected || rep.Domains[1].FailureUnrecorded {
			t.Fatalf("report = %+v", rep.Domains[1])
		}
		if a := e.cycles(t, ncA); len(a) != 1 || a[0].Result != "complete" {
			t.Fatalf("domain A rows = %+v", a)
		}
		b := e.cycles(t, ncB)
		if len(b) != 1 {
			t.Fatalf("domain B rows = %+v", b)
		}
		c := b[0]
		if c.Result != "failed" || c.Cause == nil || *c.Cause != "H7" || c.DataAsOf != nil || c.LastChange != nil || c.Kind != "initial" {
			t.Fatalf("failed row = %+v", c)
		}
		if c.DC == nil || c.Read != 15 || c.Changed != 0 {
			t.Fatalf("failed row lost its identifiers and counts: %+v", c)
		}
		// Own transaction: not the one that wrote domain A's pass and cycle.
		if a := e.cycles(t, ncA)[0]; a.Xmin == c.Xmin {
			t.Fatal("the failed row shares a transaction with another domain's complete row")
		}
		// data_as_of of the failed partition did not move: no pass, cursor still initial.
		if n := e.count(t, `SELECT count(*) FROM public.nc_sync_passes WHERE nc_guid = $1::uuid AND last_pass_at IS NOT NULL`, gtext(ncB)); n != 0 {
			t.Fatal("the failed domain has a pass")
		}
		if s := e.text(t, `SELECT state FROM public.sync_cursors WHERE connection_id = $1::uuid AND partition = $2`, string(e.conn), gtext(ncB)); s != "initial_sync" {
			t.Fatalf("cursor B = %s", s)
		}
		if n := e.count(t, `SELECT count(*) FROM public.dc_observations WHERE cycle_id = (SELECT id FROM public.sync_cycles WHERE result = 'failed')`); n != 0 {
			t.Fatal("a failed cycle claims an observation of a DC it did not finish with")
		}
		// Identifiers, counts and codes only: every column has a closed shape, and the whole row, as the
		// database prints it, holds no directory value.
		shapes := e.text(t, `SELECT string_agg(column_name || ':' || data_type, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_name = 'sync_cycles'`)
		want := "cause:text,completed_at:timestamp with time zone,connection_id:uuid,data_as_of:timestamp with time zone,dc_dsa_guid:uuid,failed_partition:text,id:uuid,kind:text,last_change_at:timestamp with time zone,objects_changed:integer,objects_read:integer,partition:text,result:text,started_at:timestamp with time zone,tenant_id:uuid"
		if shapes != want {
			t.Fatalf("columns = %s", shapes)
		}
		all := e.text(t, `SELECT string_agg(to_jsonb(c)::text, ' ') FROM public.sync_cycles c`)
		for _, bad := range []string{"SENTINEL", "CN=", "DC=", "OU="} {
			if strings.Contains(all, bad) {
				t.Fatalf("a cycle row holds %q", bad)
			}
		}

		// The next run, with the DC back, reads domain B and adds the complete row beside the failed one.
		delete(f.typedErr, gtext(ncB))
		if _, err := r.run(context.Background()); err != nil {
			t.Fatalf("second run: %v", err)
		}
		b = e.cycles(t, ncB)
		if len(b) != 2 || b[0].Result != "failed" || b[1].Result != "complete" || b[1].DataAsOf == nil {
			t.Fatalf("domain B rows after the second run = %+v", b)
		}
		if a := e.cycles(t, ncA); len(a) != 1 {
			t.Fatalf("an incremental domain was re-recorded: %+v", a)
		}
	})
}

// TestUnreachableDCNamingTheBoundDCWritesH1 is acceptance 1: a genuinely unreachable bound DC (the code the
// read package emits for a failed session, naming the DC) fails the cycle with a failed H1 row, never H2, and
// a reachable=false observation of that DC, tagged H1.
func TestUnreachableDCNamingTheBoundDCWritesH1(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		f := newFake(cyclesForest().doms...)
		f.typedErr[gtext(ncB)] = connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC
		f.typedDC = 0xd5a
		f.typedAfter = 15
		r := e.rig(t, f, ncB)
		rep, err := r.run(context.Background())
		if !errors.Is(err, dsync.ErrConnector) {
			t.Fatalf("err = %v", err)
		}
		if rep.Domains[0].FailureCause != dsync.CauseOneDCUnreachable || rep.Domains[0].FailureUnrecorded {
			t.Fatalf("report = %+v", rep.Domains[0])
		}
		b := e.cycles(t, ncB)
		if len(b) != 1 || b[0].Result != "failed" || b[0].Cause == nil || *b[0].Cause != "H1" || b[0].DataAsOf != nil {
			t.Fatalf("rows = %+v", b)
		}
		obs := e.text(t, `SELECT dsa_guid::text || '|' || reachable::text || '|' || error_code FROM public.dc_observations`)
		if obs != gtext(0xd5a)+"|false|H1" {
			t.Fatalf("observation = %q", obs)
		}
		if n := e.count(t, `SELECT count(*) FROM public.dc_observations`); n != 1 {
			t.Fatalf("%d observations", n)
		}
	})
}

// TestNotAGenuineUnreachableDCWritesNoCauseRow is acceptance 2: a cancelled call, a DSA pin mismatch, a bound
// DC with no identity, an UNREACHABLE_DC that names no DC and one that names a DC other than the bound one
// write no H1/H2 row and no unreachable DcObservation; the report says the failure is unrecorded.
func TestNotAGenuineUnreachableDCWritesNoCauseRow(t *testing.T) {
	for name, c := range map[string]struct {
		code connectorv1.ErrorCode
		dc   uint64
	}{
		"cancelled":           {connectorv1.ErrorCode_ERROR_CODE_CANCELLED, 0xd5a},
		"pin mismatch":        {connectorv1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH, 0xd5b},
		"identity":            {connectorv1.ErrorCode_ERROR_CODE_DC_IDENTITY_UNAVAILABLE, 0},
		"unnamed unreachable": {connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, 0},
		"other DC named":      {connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, 0xd5b},
	} {
		t.Run(name, func(t *testing.T) {
			each(t, func(t *testing.T, e *env) {
				f := newFake(cyclesForest().doms...)
				f.typedErr[gtext(ncB)] = c.code
				f.typedDC = c.dc
				f.typedAfter = 15
				r := e.rig(t, f, ncB)
				rep, err := r.run(context.Background())
				if !errors.Is(err, dsync.ErrConnector) {
					t.Fatalf("err = %v", err)
				}
				if !rep.Domains[0].FailureUnrecorded || rep.Domains[0].FailureCause != "" {
					t.Fatalf("report = %+v", rep.Domains[0])
				}
				if n := e.count(t, `SELECT count(*) FROM public.sync_cycles`); n != 0 {
					t.Fatalf("%d cycle rows", n)
				}
				if n := e.count(t, `SELECT count(*) FROM public.dc_observations`); n != 0 {
					t.Fatalf("%d DC observations", n)
				}
			})
		})
	}
}

// TestFailureWithoutRegisteredCauseWritesNoRow: a cut-off stream fits no registered cause, so no row claims
// one; the report says so. A Describe failure fails every domain it was to read.
func TestFailureWithoutRegisteredCauseWritesNoRow(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		f := newFake(cyclesForest().doms...)
		f.cutAfter[gtext(ncB)] = 10
		r := e.rig(t, f, ncB)
		rep, err := r.run(context.Background())
		if !errors.Is(err, dsync.ErrIncomplete) {
			t.Fatalf("err = %v", err)
		}
		if !rep.Domains[0].FailureUnrecorded || rep.Domains[0].FailureCause != "" {
			t.Fatalf("report = %+v", rep.Domains[0])
		}
		if n := e.count(t, `SELECT count(*) FROM public.sync_cycles`); n != 0 {
			t.Fatalf("%d rows for a failure with no registered cause", n)
		}
	})
	each(t, func(t *testing.T, e *env) {
		f := newFake(cyclesForest().doms...)
		f.describeErr = connectorv1.ErrorCode_ERROR_CODE_BIND_FAILED
		r := e.rig(t, f, ncA, ncB)
		if _, err := r.run(context.Background()); !errors.Is(err, dsync.ErrConnector) {
			t.Fatalf("err = %v", err)
		}
		for _, nc := range []uint64{ncA, ncB} {
			rows := e.cycles(t, nc)
			if len(rows) != 1 || rows[0].Result != "failed" || *rows[0].Cause != "H7" || rows[0].DC != nil || rows[0].Read != 0 {
				t.Fatalf("%s rows = %+v", gtext(nc), rows)
			}
		}
	})
}

// TestCauseOf pins the mapping from the connector's ErrorCode to the registry, and that nothing else maps.
func TestCauseOf(t *testing.T) {
	for _, c := range []struct {
		reason connectorv1.ErrorCode
		want   dsync.Cause
	}{
		{connectorv1.ErrorCode_ERROR_CODE_BIND_FAILED, dsync.CauseAuthRejected},
		{connectorv1.ErrorCode_ERROR_CODE_TRANSPORT_SECURITY, dsync.CauseTLSUntrusted},
		{connectorv1.ErrorCode_ERROR_CODE_INSUFFICIENT_RIGHTS, dsync.CauseRightsReadLost},
		{connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC, dsync.CauseOneDCUnreachable},
	} {
		got, ok := dsync.CauseOf(&dsync.DomainError{Err: &dsync.ConnectorError{Reason: c.reason, DC: gtext(0xd5a)}})
		if !ok || got != c.want || !got.Valid() {
			t.Fatalf("%v -> %q %v, want %q", c.reason, got, ok, c.want)
		}
	}
	for _, err := range []error{dsync.ErrIncomplete, dsync.ErrProtocol, dsync.ErrFenced, errors.New("dc unreachable"),
		&dsync.ConnectorError{Reason: connectorv1.ErrorCode_ERROR_CODE_THROTTLED},
		// Never H1/H2 without a named DC, and the split codes never.
		&dsync.ConnectorError{Reason: connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC},
		&dsync.DomainError{Err: &dsync.ConnectorError{Reason: connectorv1.ErrorCode_ERROR_CODE_UNREACHABLE_DC}},
		&dsync.ConnectorError{Reason: connectorv1.ErrorCode_ERROR_CODE_CANCELLED, DC: gtext(1)},
		&dsync.ConnectorError{Reason: connectorv1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH, DC: gtext(1)},
		&dsync.ConnectorError{Reason: connectorv1.ErrorCode_ERROR_CODE_DC_IDENTITY_UNAVAILABLE, DC: gtext(1)},
		&dsync.ConnectorError{Code: 14}} {
		if c, ok := dsync.CauseOf(err); ok {
			t.Fatalf("%v mapped to %q", err, c)
		}
	}
	if dsync.Cause("H15").Valid() || dsync.Cause("H0").Valid() || dsync.Cause("").Valid() {
		t.Fatal("the registry is not closed")
	}
}

// TestRecordRefusesMalformedRecords and keeps last_change_at honest: a quiet cycle carries the last change
// forward, a failed one has none.
func TestRecordRefusesMalformedRecords(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		k := e.key(t, gtext(ncA))
		now := time.Now().UTC().Truncate(time.Second)
		ok := dsync.CycleRecord{Key: k, Kind: dsync.CycleIncremental, StartedAt: now.Add(-time.Minute), CompletedAt: now, ObjectsRead: 10, ObjectsChanged: 3, Result: dsync.ResultComplete}
		bad := map[string]func(r *dsync.CycleRecord){
			"complete with cause":    func(r *dsync.CycleRecord) { r.Cause = dsync.CauseDCChanged },
			"failed without cause":   func(r *dsync.CycleRecord) { r.Result = dsync.ResultFailed },
			"unregistered cause":     func(r *dsync.CycleRecord) { r.Result, r.Cause = dsync.ResultFailed, "H15" },
			"partial without domain": func(r *dsync.CycleRecord) { r.Result, r.Cause = dsync.ResultPartial, dsync.CauseOneDCUnreachable },
			"domain on a complete":   func(r *dsync.CycleRecord) { r.FailedPartition = k.Partition },
			"changed over read":      func(r *dsync.CycleRecord) { r.ObjectsChanged = 11 },
			"negative count":         func(r *dsync.CycleRecord) { r.ObjectsRead = -1 },
			"ends before it starts":  func(r *dsync.CycleRecord) { r.CompletedAt = r.StartedAt.Add(-time.Second) },
			"unknown kind":           func(r *dsync.CycleRecord) { r.Kind = "poll" },
			"bad dc":                 func(r *dsync.CycleRecord) { r.DC = "not-a-guid" },
			"reachable with an error": func(r *dsync.CycleRecord) {
				r.Observations = []dsync.DcObservation{{DSA: gtext(1), ObservedAt: now, Reachable: true, Error: dsync.CauseClockSkew}}
			},
			"unreachable no error": func(r *dsync.CycleRecord) { r.Observations = []dsync.DcObservation{{DSA: gtext(1), ObservedAt: now}} },
		}
		for name, mut := range bad {
			rec := ok
			mut(&rec)
			err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
				_, err := (dsync.Cycles{}).Record(ctx, tx, rec)
				return err
			})
			if !errors.Is(err, dsync.ErrBadCycle) {
				t.Fatalf("%s: err = %v", name, err)
			}
		}
		if n := e.count(t, `SELECT count(*) FROM public.sync_cycles`); n != 0 {
			t.Fatalf("%d rows written by refused records", n)
		}

		put := func(rec dsync.CycleRecord) {
			t.Helper()
			if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
				_, err := (dsync.Cycles{}).Record(ctx, tx, rec)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		put(ok) // saw 3 changes
		quiet := ok
		quiet.ObjectsChanged = 0
		put(quiet)
		failed := ok
		failed.Result, failed.Cause = dsync.ResultFailed, dsync.CauseAuthRejected
		put(failed)
		rows := e.cycles(t, ncA)
		if len(rows) != 3 || rows[0].LastChange == nil || rows[1].LastChange == nil || !rows[1].LastChange.Equal(*rows[0].LastChange) ||
			!rows[1].DataAsOf.After(*rows[0].DataAsOf) || rows[2].LastChange != nil || rows[2].DataAsOf != nil {
			t.Fatalf("rows = %+v", rows)
		}
		// The database holds the same line when a writer is not this package.
		for name, q := range map[string]string{
			"complete with a cause":    `INSERT INTO public.sync_cycles (tenant_id, connection_id, partition, kind, started_at, completed_at, data_as_of, result, cause) VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, 'full', now(), now(), now(), 'complete', 'H1')`,
			"failed with a data_as_of": `INSERT INTO public.sync_cycles (tenant_id, connection_id, partition, kind, started_at, completed_at, data_as_of, result, cause) VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, 'full', now(), now(), now(), 'failed', 'H1')`,
			"unregistered cause":       `INSERT INTO public.sync_cycles (tenant_id, connection_id, partition, kind, started_at, completed_at, result, cause) VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, 'full', now(), now(), 'failed', 'H99')`,
		} {
			err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, q, string(e.conn), gtext(ncA))
				return err
			})
			if err == nil {
				t.Fatalf("%s: the database accepted it", name)
			}
		}
	})
}

// TestRowsAreNeverUpdatedOrDeletedByTheRuntime: the runtime role has neither UPDATE nor DELETE (X5), and
// a row of another tenant is out of sight of the retention function.
func TestRowsAreNeverUpdatedOrDeletedByTheRuntime(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		seedCycle(t, e, e.conn, gtext(ncA), "complete", time.Now().Add(-60*24*time.Hour))
		for _, q := range []string{`UPDATE public.sync_cycles SET objects_read = 9`, `DELETE FROM public.sync_cycles`,
			`UPDATE public.dc_observations SET reachable = false`, `DELETE FROM public.dc_observations`} {
			if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error { _, err := tx.Exec(ctx, q); return err }); err == nil {
				t.Fatalf("%s: the runtime role was allowed", q)
			}
		}
	})
}

const seedCycleSQL = `INSERT INTO public.sync_cycles (tenant_id, id, connection_id, partition, kind, started_at, completed_at, data_as_of, objects_read, result, cause)
	VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, gen_random_uuid(), $1::uuid, $2, 'incremental', $3::timestamptz - interval '1 minute', $3,
	  CASE WHEN $4 = 'complete' THEN $3::timestamptz END, 1, $4, CASE WHEN $4 = 'complete' THEN NULL ELSE 'H2' END)`

const seedObsSQL = `INSERT INTO public.dc_observations (tenant_id, connection_id, dsa_guid, observed_at, cycle_id, reachable)
	SELECT tenant_id, connection_id, $3::uuid, completed_at, id, true FROM public.sync_cycles WHERE connection_id = $1::uuid AND partition = $2 AND completed_at = $4::timestamptz`

// seedCycle inserts a cycle that finished at the given time, with one DC observation, as an old system would
// have left it. The Cycles writer cannot back-date, by design.
func seedCycle(t *testing.T, e *env, conn inventory.ConnectionID, part, result string, at time.Time) {
	t.Helper()
	at = at.UTC().Truncate(time.Second)
	run := func(ctx context.Context, tx store.Tx) error {
		if _, err := tx.Exec(ctx, seedCycleSQL, string(conn), part, at, result); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, seedObsSQL, string(conn), part, gtext(0xd5a), at)
		return err
	}
	var err error
	if conn == e.connB {
		err = e.tx(e.b, run)
	} else {
		err = e.tx(e.a, run)
	}
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
}

// TestRetentionKeepsTheNewestCompleteRowOfEachPartition is acceptance 3: a connection suspended for 45 days
// has only old rows; the retention job deletes what is older than 30 days except the newest complete row of
// each partition, with its observations, and never touches another tenant.
func TestRetentionKeepsTheNewestCompleteRowOfEachPartition(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		day := 24 * time.Hour
		now := time.Now()
		p1, p2, p3 := gtext(ncA), gtext(ncB), gtext(0xC001)
		// p1: suspended 45 days: nothing newer than that. p2: active. p3: only a failure, which is old.
		for _, d := range []struct {
			p, res string
			age    time.Duration
		}{
			{p1, "complete", 60 * day}, {p1, "complete", 45 * day}, {p1, "failed", 44 * day},
			{p2, "complete", 40 * day}, {p2, "complete", 35 * day}, {p2, "failed", 31 * day}, {p2, "failed", 29 * day}, {p2, "complete", 2 * day},
			{p3, "failed", 33 * day},
		} {
			seedCycle(t, e, e.conn, d.p, d.res, now.Add(-d.age))
		}
		seedCycle(t, e, e.connB, p1, "complete", now.Add(-90*day)) // another tenant's old row
		if n := e.count(t, `SELECT count(*) FROM public.dc_observations`); n != 9 {
			t.Fatalf("seeded %d observations", n)
		}

		var deleted int64
		if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) (err error) {
			deleted, err = (dsync.Cycles{}).Retain(ctx, tx)
			return
		}); err != nil {
			t.Fatal(err)
		}
		if deleted != 6 {
			t.Fatalf("deleted %d, want 6", deleted)
		}
		left := e.text(t, `SELECT string_agg(left(partition, 12) || ' ' || result || ' ' || round(extract(epoch FROM now() - completed_at) / 86400)::int, '; ' ORDER BY partition, completed_at) FROM public.sync_cycles`)
		if n := e.count(t, `SELECT count(*) FROM public.sync_cycles`); n != 3 {
			t.Fatalf("left %d rows: %s", n, left)
		}
		// p1's newest complete (45 days) survives alone; p2 keeps its 29-day failure and its fresh complete row.
		for _, w := range []struct {
			p      string
			result string
			n      int
		}{{p1, "complete", 1}, {p1, "failed", 0}, {p2, "complete", 1}, {p2, "failed", 1}, {p3, "failed", 0}} {
			if n := e.count(t, `SELECT count(*) FROM public.sync_cycles WHERE partition = $1 AND result = $2`, w.p, w.result); n != w.n {
				t.Fatalf("%s %s: %d rows, want %d (%s)", w.p, w.result, n, w.n, left)
			}
		}
		if age := e.count(t, `SELECT round(extract(epoch FROM now() - completed_at) / 86400)::int FROM public.sync_cycles WHERE partition = $1 AND result = 'complete'`, p1); age != 45 {
			t.Fatalf("p1 kept the %d-day row", age)
		}
		if n := e.count(t, `SELECT count(*) FROM public.dc_observations`); n != 3 {
			t.Fatalf("%d observations left, want 3", n)
		}
		if n := e.text(t, `SELECT count(*)::text FROM public.sync_cycles WHERE completed_at < now() - interval '30 days' AND result = 'failed'`); n != "0" {
			t.Fatalf("an old failure survived: %s", n)
		}
		// The other tenant's 90-day row is still there, and a second run deletes nothing.
		var other int
		if err := e.tx(e.b, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.sync_cycles`).Scan(&other)
		}); err != nil || other != 1 {
			t.Fatalf("tenant B rows = %d, %v", other, err)
		}
		if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) (err error) {
			deleted, err = (dsync.Cycles{}).Retain(ctx, tx)
			return
		}); err != nil || deleted != 0 {
			t.Fatalf("second run deleted %d, %v", deleted, err)
		}
	})
}
