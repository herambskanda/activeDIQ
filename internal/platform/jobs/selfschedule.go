package jobs

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

// A self-scheduling loop is the interval job of spec e2-10 N4, for pollers whose interval is below the
// one-hour floor of a DM-44 Schedule (MinInterval, unchanged). It is one tenant ModeDefault kind with one
// loop per (tenant, owner): a run enqueues its successor in the transaction that records its own
// completion, under a unique key, so a restart or a second server cannot start a second loop. The job is
// never the system of record (DM-43 I1): the owners are, and the sweeper re-creates a missing loop.

// Delay bounds of a loop. StopLoop, returned by Run, ends the loop.
const (
	MinLoopDelay = time.Second
	MaxLoopDelay = 24 * time.Hour
	StopLoop     = time.Duration(-1)
)

const (
	// maxLoopKind leaves room for the sweeper's lease name, which carries the kind.
	maxLoopKind   = 64
	maxLoopJitter = 0.5
	// codeOwnerNotActive discards a run whose owner the tenant does not (or no longer) list.
	codeOwnerNotActive = "loop_owner_not_active"
)

var ownerPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// SelfScheduling declares a loop kind.
type SelfScheduling struct {
	// Kind and Timeout are those of the registered job kind.
	Kind    string
	Timeout time.Duration
	// Jitter spreads each delay by ± that fraction (0 to 0.5).
	Jitter float64
	// Owners lists, in a transaction of one tenant, the ids (lower-case UUIDs) that should have a loop
	// now. It is the authority both for the sweeper and for a run: a run whose owner is not listed (it is
	// disabled, gone, or another tenant's, which row-level security hides) is discarded.
	Owners func(ctx context.Context, tx store.Tx) ([]string, error)
	// Run does one run of owner's loop and returns the delay to the next, or StopLoop. It runs in the
	// wrapper's one transaction while holding the (tenant, owner) lease. An error is retried with the
	// queue's backoff; a poller that wants its own backoff records it and returns the delay.
	Run func(ctx context.Context, tx store.Tx, c Claimed, owner string) (time.Duration, error)
}

// Loop is a registered SelfScheduling kind.
type Loop struct {
	s      SelfScheduling
	reg    *Registry
	db     *store.DB
	holder string
	rand   func() float64
}

type loopArgs struct {
	OwnerID string `json:"owner_id"`
}

// Register validates s and registers its kind in reg.
func (s SelfScheduling) Register(reg *Registry, db *store.DB) (*Loop, error) {
	switch {
	case s.Owners == nil || s.Run == nil:
		return nil, invalid("a self-scheduling kind needs Owners and Run")
	case db == nil:
		return nil, invalid("a self-scheduling kind needs the database")
	case len(s.Kind) > maxLoopKind:
		return nil, invalid("a self-scheduling kind name is at most %d characters", maxLoopKind)
	case s.Jitter < 0 || s.Jitter > maxLoopJitter:
		return nil, invalid("jitter %v is outside 0..%v", s.Jitter, maxLoopJitter)
	}
	var b [8]byte
	if _, err := crand.Read(b[:]); err != nil {
		return nil, err
	}
	l := &Loop{s: s, reg: reg, db: db, holder: "sweeper-" + hex.EncodeToString(b[:]), rand: rand.Float64}
	err := reg.Register(Kind{Name: s.Kind, Timeout: s.Timeout, Mode: ModeDefault, Run: l.run, ValidateArgs: validateLoopArgs})
	if err != nil {
		return nil, err
	}
	return l, nil
}

// validateLoopArgs holds the payload to (tenant_id, owner id).
func validateLoopArgs(args jsontext.Value) error {
	var a struct {
		TenantID string `json:"tenant_id"`
		OwnerID  string `json:"owner_id"`
	}
	if err := json.Unmarshal(args, &a, json.RejectUnknownMembers(true)); err != nil || !ownerPattern.MatchString(a.OwnerID) {
		return errors.New("a loop job names its tenant and one owner id")
	}
	return nil
}

func loopKey(t tenant.ID, owner string) string { return "loop:" + t.String() + ":" + owner }

func loopLock(kind string, t tenant.ID, owner string) string {
	return "jobs.loop:" + kind + ":" + t.String() + ":" + owner
}

// loopDelay clamps next to the loop bounds after spreading it by ±jitter; r is in [0, 1].
func loopDelay(next time.Duration, jitter, r float64) time.Duration {
	next = min(max(next, MinLoopDelay), MaxLoopDelay)
	next += time.Duration(float64(next) * jitter * (2*r - 1))
	return min(max(next, MinLoopDelay), MaxLoopDelay)
}

// liveLoop reads, without waiting, whether the loop has a queued or running job. jobs is a global table, so
// the transaction's tenant is part of the predicate: another tenant's loop is never reported.
const liveLoop = `SELECT EXISTS (SELECT 1 FROM public.jobs
WHERE tenant_id = $1::uuid AND tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
  AND kind = $2 AND unique_key = $3 AND state IN ('available', 'running'))`

// Ensure starts owner's loop in tx, to run now, unless one is queued or running. created says it did.
// tid must be the transaction's tenant (ErrCrossTenant otherwise).
//
// It reads first and does not wait for a run in progress: that run holds an uncommitted update of the job
// row, and an INSERT on the same key would wait for its whole transaction. A run that is just ending its
// loop (StopLoop, or an owner it did not see) is still read as live; the sweeper then re-creates the loop.
func (l *Loop) Ensure(ctx context.Context, tx store.Tx, tid tenant.ID, owner string) (created bool, err error) {
	var live bool
	if err := tx.QueryRow(ctx, liveLoop, tid.String(), l.s.Kind, loopKey(tid, owner)).Scan(&live); err != nil {
		return false, mapErr("find the loop job", err)
	}
	if live {
		return false, nil
	}
	return l.enqueue(ctx, tx, tid, owner, time.Time{})
}

func (l *Loop) enqueue(ctx context.Context, tx store.Tx, tid tenant.ID, owner string, runAt time.Time) (bool, error) {
	res, err := l.reg.Enqueue(ctx, tx, Job{Kind: l.s.Kind, Tenant: tid, Args: loopArgs{owner}, UniqueKey: loopKey(tid, owner), RunAt: runAt})
	if err != nil {
		return false, err
	}
	return !res.Duplicate, nil
}

// The lease of one run: a transaction-scoped lock on (kind, tenant, owner). It is held exactly until the
// run's completion commits, ends by itself when a server dies, and needs no second connection or expiry.
const tryLoopLock = `SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))`

func lockLoop(ctx context.Context, tx store.Tx, name string) (bool, error) {
	var ok bool
	if err := tx.QueryRow(ctx, tryLoopLock, name).Scan(&ok); err != nil {
		return false, mapErr("lock loop", err)
	}
	return ok, nil
}

// releaseKey frees the running job's unique key, in the transaction that enqueues its successor and
// completes it: no other transaction ever sees the loop without a holder of the key.
// The predicate is the queue's fence (job, attempt, running, the transaction's tenant), written out here
// because a statement is one literal (FF-SP3 cannot see that a constant of another file is static).
const releaseKey = `UPDATE public.jobs SET unique_key = NULL, updated_at = now()
WHERE id = $1 AND attempt = $2 AND state = 'running'
  AND tenant_id IS NOT DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '')::uuid`

// after is the database time delayMS from now (not from the start of the run's transaction).
const after = `SELECT clock_timestamp() + $1 * interval '1 millisecond'`

func (l *Loop) run(ctx context.Context, tx store.Tx, c Claimed) error {
	var a loopArgs
	if err := json.Unmarshal(c.Args, &a); err != nil {
		return &Failure{Code: codeOwnerNotActive, Permanent: true, Err: err}
	}
	held, err := lockLoop(ctx, tx, loopLock(l.s.Kind, c.Tenant, a.OwnerID))
	if err != nil {
		return err
	}
	next := l.s.Timeout // another run of this loop is in progress: try again after it must have ended
	if held {
		owners, err := l.s.Owners(ctx, tx)
		if err != nil {
			return fmt.Errorf("jobs: list loop owners: %w", err)
		}
		if !slices.Contains(owners, a.OwnerID) {
			return &Failure{Code: codeOwnerNotActive, Permanent: true}
		}
		if next, err = l.s.Run(ctx, tx, c, a.OwnerID); err != nil {
			return err
		}
		if next < 0 {
			return nil
		}
	}
	tag, err := tx.Exec(ctx, releaseKey, c.ID, c.Attempt)
	if err := one("release loop key", tag.RowsAffected, err); err != nil {
		return err
	}
	var at time.Time
	if err := tx.QueryRow(ctx, after, loopDelay(next, l.s.Jitter, l.rand()).Milliseconds()).Scan(&at); err != nil {
		return mapErr("schedule the next run", err)
	}
	_, err = l.enqueue(ctx, tx, c.Tenant, a.OwnerID, at)
	return err
}

// Sweep re-creates every missing loop, tenant by tenant through the platform tenant iterator, each in
// that tenant's own transaction; one tenant's failure does not stop the others. It returns how many loops
// it created.
func (l *Loop) Sweep(ctx context.Context) (int, error) {
	var tenants []tenant.ID
	err := provision.EachTenant(ctx, l.db, func(_ context.Context, _ store.Tx, id tenant.ID) error {
		tenants = append(tenants, id)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("jobs: sweep: list tenants: %w", err)
	}
	total := 0
	var errs []error
	for _, tid := range tenants {
		n := 0
		err := l.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
			n = 0
			owners, err := l.s.Owners(ctx, tx)
			if err != nil {
				return err
			}
			for _, o := range owners {
				created, err := l.Ensure(ctx, tx, tid, o)
				if err != nil {
					return err
				}
				if created {
					n++
				}
			}
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %s: %w", tid, err))
			continue
		}
		total += n
	}
	if len(errs) > 0 {
		return total, fmt.Errorf("jobs: sweep %s: %w", l.s.Kind, errors.Join(errs...))
	}
	return total, nil
}

// RunSweeper sweeps every period until ctx ends, one server at a time (a platform lease). The first sweep
// is after one period; a caller that wants loops at start-up calls Sweep first. A nil clock is the real one.
func (l *Loop) RunSweeper(ctx context.Context, clock Clock, period time.Duration) {
	if clock == nil {
		clock = realClock{}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-clock.After(period):
		}
		var n int
		_, err := withLease(ctx, l.db, "jobs.sweep."+l.s.Kind, l.holder, func(ctx context.Context) error {
			var e error
			n, e = l.Sweep(ctx)
			return e
		})
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Error("jobs: loop sweep failed", "kind", l.s.Kind, "err", err)
		case n > 0:
			slog.Info("jobs: re-created missing loops", "kind", l.s.Kind, "created", n)
		}
	}
}

// TokenCache holds one access token per (tenant, owner), in memory only. A token is returned only for the
// credential version it was issued under and before its expiry, so a rotated or revoked secret drops it
// on the next read (FR-07). The zero value is ready to use.
type TokenCache[T any] struct {
	mu sync.Mutex
	m  map[tokenKey]cachedToken[T]
}

type tokenKey struct {
	tenant tenant.ID
	owner  string
}

type cachedToken[T any] struct {
	version int64
	value   T
	expires time.Time
}

// Put stores the token issued under version.
func (c *TokenCache[T]) Put(t tenant.ID, owner string, version int64, value T, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[tokenKey]cachedToken[T]{}
	}
	c.m[tokenKey{t, owner}] = cachedToken[T]{version, value, expires}
}

// Get returns the token for version that has not expired at now; anything else is removed.
func (c *TokenCache[T]) Get(t tenant.ID, owner string, version int64, now time.Time) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := tokenKey{t, owner}
	e, ok := c.m[k]
	if ok && e.version == version && now.Before(e.expires) {
		return e.value, true
	}
	delete(c.m, k)
	var zero T
	return zero, false
}

// Drop removes the owner's token.
func (c *TokenCache[T]) Drop(t tenant.ID, owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, tokenKey{t, owner})
}
