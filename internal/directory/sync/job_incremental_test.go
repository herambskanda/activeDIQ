package sync_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	gosync "sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// claimingCycler stands in for the engine's feed cycle: it takes the partition's lease the way the engine
// does (the LeaseFunc of the job) and then writes the cursor through the fenced store with it. Whatever the
// engine would write is fenced the same way, so this is what the fencing assertions need.
type claimingCycler struct {
	e *env
	// between runs after the claim and before the cycle returns.
	between func(nc inventory.GUID)
	err     error

	mu    gosync.Mutex
	calls []inventory.GUID
}

func (c *claimingCycler) IncrementalCycle(ctx context.Context, tid tenant.ID, id connection.ID, nc inventory.GUID, lease dsync.LeaseFunc) (dsync.IncrementalReport, error) {
	rep := dsync.IncrementalReport{NC: nc}
	part, err := dsync.NCPartition(string(nc))
	if err != nil {
		return rep, err
	}
	k := dsync.Key{Connection: inventory.ConnectionID(id), Partition: part}
	name, err := dsync.LeaseName(k)
	if err != nil {
		return rep, err
	}
	l, err := lease(ctx, name)
	if err != nil {
		return rep, errors.Join(dsync.ErrSource, err)
	}
	c.mu.Lock()
	c.calls = append(c.calls, nc)
	c.mu.Unlock()
	if err := c.e.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		_, err := dsync.Store{}.Claim(ctx, tx, k, l)
		return err
	}); err != nil {
		return rep, err
	}
	if c.between != nil {
		c.between(nc)
	}
	if c.err != nil {
		return rep, c.err
	}
	rep.Completed = true
	return rep, nil
}

func (c *claimingCycler) called() []inventory.GUID {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]inventory.GUID(nil), c.calls...)
}

func (e *env) jobIncRig(t *testing.T, cyc dsync.IncrementalCycler, holder string, ttl time.Duration, ncs ...uint64) *jrig {
	t.Helper()
	r := e.rig(t, newFake(), ncs...)
	logs := &bytes.Buffer{}
	reg := jobs.NewRegistry()
	j, err := dsync.RegisterJobs(reg, dsync.JobConfig{DB: e.db, Cycle: r.eng, Passes: inventory.Writer{}, Incremental: cyc, Domains: r.list,
		Holder: holder, LeaseTTL: ttl, Log: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	if err != nil {
		t.Fatalf("RegisterJobs: %v", err)
	}
	return &jrig{e: e, reg: reg, jobs: j, logs: logs}
}

func (j *jrig) enqueueInc(t *testing.T) jobs.Enqueued {
	t.Helper()
	var out jobs.Enqueued
	err := j.e.tx(j.e.a, func(ctx context.Context, tx store.Tx) error {
		var err error
		out, err = j.jobs.EnqueueIncremental(ctx, tx, j.e.a, connection.ID(j.e.conn))
		return err
	})
	if err != nil {
		t.Fatalf("EnqueueIncremental: %v", err)
	}
	return out
}

// TestIncrementalJobLoopsNCsUnderOwnLeases: every managed domain gets its cycle, the leases are given up, and
// a second enqueue while one is queued is a duplicate.
func TestIncrementalJobLoopsNCsUnderOwnLeases(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		cyc := &claimingCycler{e: e}
		j := e.jobIncRig(t, cyc, "node-1", time.Minute, ncA, ncB)
		if j.enqueueInc(t).Duplicate || !j.enqueueInc(t).Duplicate {
			t.Fatal("the second enqueue must be the duplicate")
		}
		if res, err := j.exec(t); err != nil || res != jobs.Completed {
			t.Fatalf("exec: %v %v\n%s", res, err, j.logs)
		}
		got := cyc.called()
		if len(got) != 2 || got[0] != inventory.GUID(gtext(ncA)) || got[1] != inventory.GUID(gtext(ncB)) {
			t.Fatalf("cycles ran for %v, want each managed NC once, in order", got)
		}
		if live, err := jobstest.ActiveLeaseNames(e.query, "sync.cursor.%"); err != nil || len(live) != 0 {
			t.Fatalf("leases still held: %v %v", live, err)
		}
	})
}

// TestIncrementalTwoNodesOneReader is acceptance 2: with both nodes firing sync.incremental, each NC has one
// holder at a time; the other exits as lease held.
func TestIncrementalTwoNodesOneReader(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		started, release := make(chan struct{}), make(chan struct{})
		var once gosync.Once
		ca := &claimingCycler{e: e, between: func(inventory.GUID) {
			once.Do(func() { close(started) })
			<-release
		}}
		a := e.jobIncRig(t, ca, "node-a", time.Minute, ncA)
		cb := &claimingCycler{e: e}
		b := e.jobIncRig(t, cb, "node-b", time.Minute, ncA)

		a.enqueueInc(t)
		jobstest.MakeDueUnderKey(t, e.d.ExecOwner, dsync.JobIncremental, "node-a")
		done := make(chan error, 1)
		go func() { _, err := a.exec(t); done <- err }()
		<-started

		b.enqueueInc(t)
		if res, err := b.exec(t); err != nil || res != jobs.Completed {
			t.Fatalf("B exec: %v %v\n%s", res, err, b.logs)
		}
		if n := len(cb.called()); n != 0 {
			t.Fatalf("node B read the NC while A held it (%d cycles)", n)
		}
		if !bytes.Contains(b.logs.Bytes(), []byte("lease held by another node")) {
			t.Fatalf("B did not log the held lease:\n%s", b.logs)
		}
		holders, err := jobstest.ActiveLeaseHolders(e.query, "sync.cursor.%")
		if err != nil || len(holders) != 1 || holders[0] != "node-a" {
			t.Fatalf("lease holders = %v (%v), want only node-a", holders, err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("A exec: %v", err)
		}
	})
}

// TestIncrementalTakeoverFencesTheDeadHolder: a holder killed without releasing blocks the NC only until its
// lease expires; the replacement writes under a higher token, and the dead holder's late write is fenced.
func TestIncrementalTakeoverFencesTheDeadHolder(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		cyc := &claimingCycler{e: e}
		b := e.jobIncRig(t, cyc, "node-b", 2*time.Second, ncA)
		k := e.key(t, gtext(ncA))
		dead := e.leaseFor(t, k, "node-dead", 600*time.Millisecond)

		b.enqueueInc(t)
		if res, err := b.exec(t); err != nil || res != jobs.Completed {
			t.Fatalf("exec while the dead holder's lease is live: %v %v", res, err)
		}
		if n := len(cyc.called()); n != 0 {
			t.Fatalf("read while the lease was held: %d cycles", n)
		}
		time.Sleep(700 * time.Millisecond)
		b.enqueueInc(t)
		if res, err := b.exec(t); err != nil || res != jobs.Completed {
			t.Fatalf("exec after expiry: %v %v\n%s", res, err, b.logs)
		}
		if n := len(cyc.called()); n != 1 {
			t.Fatalf("the replacement ran %d cycles, want 1", n)
		}
		var cur dsync.Cursor
		if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
			var err error
			cur, err = e.store.Get(ctx, tx, k)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if cur.FencingToken <= dead.Token {
			t.Fatalf("cursor token %d did not rise above the dead holder's %d", cur.FencingToken, dead.Token)
		}
		// The dead holder wakes and writes with its old token: refused, and the cursor is as it was.
		err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := dsync.Store{}.Claim(ctx, tx, k, dead)
			return err
		})
		if !errors.Is(err, dsync.ErrFenced) {
			t.Fatalf("the old token's write = %v, want ErrFenced", err)
		}
	})
}

// TestIncrementalFailureCodes: what the cycle returns decides the job's fixed code and whether it retries.
func TestIncrementalFailureCodes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
		res  jobs.Result
	}{
		{"refused", &dsync.Refusal{Reason: dsync.RefusedNotActive}, dsync.CodeRefused, jobs.Discarded},
		{"paused", dsync.ErrPaused, dsync.CodePaused, jobs.Discarded},
		{"retryable", &dsync.RetryableError{Err: errors.New("dc down")}, dsync.CodeUnreachable, jobs.Retried},
		{"fenced", dsync.ErrFenced, dsync.CodeLeaseLost, jobs.Retried},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			each(t, func(t *testing.T, e *env) {
				j := e.jobIncRig(t, &claimingCycler{e: e, err: tc.err}, "node-1", time.Minute, ncA)
				j.enqueueInc(t)
				res, err := j.exec(t)
				if err != nil || res != tc.res {
					t.Fatalf("result = %v %v, want %v", res, err, tc.res)
				}
			})
		})
	}
}

func TestIncrementalNeedsDomains(t *testing.T) {
	_, err := dsync.RegisterJobs(jobs.NewRegistry(), dsync.JobConfig{DB: &store.DB{}, Cycle: nilCycler{}, Passes: inventory.Writer{}, Holder: "h", Incremental: &claimingCycler{}})
	if !errors.Is(err, dsync.ErrNotConfigured) {
		t.Fatalf("incremental without domains: %v", err)
	}
}

type nilCycler struct{}

func (nilCycler) FullCycle(context.Context, tenant.ID, connection.ID, dsync.LeaseFunc) (dsync.Report, error) {
	return dsync.Report{}, nil
}
