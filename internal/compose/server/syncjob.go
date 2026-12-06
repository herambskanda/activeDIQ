package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// syncKernel is what buildSync wires: the sync.full job kind and the supervisor that queues it.
type syncKernel struct {
	Jobs       *dsync.Jobs
	Supervisor *syncSupervisor
}

// buildSync registers sync.full (T-1192) over the engine of T-1191 and returns the supervisor that queues
// one job per active AD connection. The engine reads through csrc, the same connector source the other
// directory paths use, so a lab build's in-process connector and a production tunnel are both served.
// holder names this node on the platform leases the job takes (one reader per naming context). The
// activation hook it returns is handed to the connection service, so a connection that becomes active has
// its first read queued in the activation's own transaction.
func buildSync(db *store.DB, conns *connection.Registry, csrc client.ConnectorSource, jreg *jobs.Registry, holder string, interval time.Duration, leaseTTL time.Duration) (*syncKernel, error) {
	rsrc, err := client.NewReaderSource(csrc)
	if err != nil {
		return nil, fmt.Errorf("server: sync job: %w", err)
	}
	doms := connectionDomains{conns: conns}
	eng := &dsync.Engine{Tenants: db, Conns: conns, DCs: conns, Domains: doms, Source: rsrc,
		Ingester: dsync.NewIngester(), Cursors: dsync.Store{}, Reconciler: dsync.NewIngester(), FeedCursors: dsync.Store{},
		Passes: inventory.Writer{}, Cycles: dsync.Cycles{}, Policies: inventory.PolicyWriter{}, Log: slog.Default()}
	feed, err := client.NewChangeFeedReader(conns, csrc, doms)
	if err != nil {
		return nil, fmt.Errorf("server: sync job: %w", err)
	}
	eng.Feed = feed
	j, err := dsync.RegisterJobs(jreg, dsync.JobConfig{DB: db, Cycle: eng, Passes: inventory.Writer{}, Incremental: feedCycler{eng: eng},
		Domains: doms, Holder: holder, LeaseTTL: leaseTTL, Log: slog.Default()})
	if err != nil {
		return nil, fmt.Errorf("server: sync job: %w", err)
	}
	sup, err := newSyncSupervisor(db, conns, j, interval)
	if err != nil {
		return nil, err
	}
	sup.doms = doms
	return &syncKernel{Jobs: j, Supervisor: sup}, nil
}

// feedCycler runs the engine's feed cycle for one naming context: the change mapper is bound to the context,
// so each cycle gets an applier of its own over a copy of the shared engine (which holds no per-run state).
type feedCycler struct{ eng *dsync.Engine }

func (f feedCycler) IncrementalCycle(ctx context.Context, tid tenant.ID, id connection.ID, nc inventory.GUID, lease dsync.LeaseFunc) (dsync.IncrementalReport, error) {
	cm, err := dsync.NewChangeMapper(dsync.Config{NC: nc})
	if err != nil {
		return dsync.IncrementalReport{NC: nc}, err
	}
	e := *f.eng
	e.Applier = &dsync.Applier{Mapper: cm, Writer: dsync.NewIngester()}
	return e.IncrementalCycle(ctx, tid, id, nc, lease)
}

// Managed implements client.ManagedPartitions: a naming context is managed when it is one of the connection's
// managed domains.
func (d connectionDomains) Managed(ctx context.Context, tid tenant.ID, id connection.ID, nc string) (bool, error) {
	all, err := d.ManagedDomains(ctx, tid, id)
	if err != nil {
		return false, err
	}
	for _, m := range all {
		if string(m.NC) == strings.ToLower(nc) {
			return true, nil
		}
	}
	return false, nil
}

// connectionDomains is the dsync.Domains of a connection until the managed-domain set (DM-14, FR-24) is
// stored: the one domain naming context every forest has, the forest root's, which is the connection's
// directory identity. A child domain is not read until an admin's selection exists to name it.
type connectionDomains struct{ conns *connection.Registry }

func (d connectionDomains) ManagedDomains(ctx context.Context, tid tenant.ID, id connection.ID) ([]dsync.Domain, error) {
	c, err := d.conns.Get(ctx, tid, id)
	if err != nil {
		return nil, err
	}
	if c.Kind != connection.KindADForest || c.DirectoryIdentity == "" {
		return nil, nil
	}
	return []dsync.Domain{{NC: inventory.GUID(strings.ToLower(string(c.DirectoryIdentity))), Kind: dsync.NCDomain}}, nil
}

// syncSupervisor queues sync.full for every ACTIVE AD connection of the install tenant: at boot, after an
// activation (the connection service's hook does that one) and every interval. It starts nothing itself:
// the job runs on the worker, under the platform lease. A duplicate is harmless: the job is de-duplicated
// on the connection while one is queued or running, and the lease allows one reader per partition.
type syncSupervisor struct {
	db       *store.DB
	conns    *connection.Registry
	jobs     *dsync.Jobs
	interval time.Duration

	// doms names the naming contexts a suspended connection's feed pass is marked paused on.
	doms dsync.Domains
	// cadence is the incremental interval of the tenant, read again before every wait so a changed setting
	// takes effect without a restart. Nil reads the tenant's sync_settings (T-1199); a test sets it.
	cadence func(ctx context.Context, tid tenant.ID) (time.Duration, error)
}

func newSyncSupervisor(db *store.DB, conns *connection.Registry, j *dsync.Jobs, interval time.Duration) (*syncSupervisor, error) {
	if interval < config.MinSyncInterval || interval > config.MaxSyncInterval {
		return nil, fmt.Errorf("server: sync interval must be between %s and %s", config.MinSyncInterval, config.MaxSyncInterval)
	}
	return &syncSupervisor{db: db, conns: conns, jobs: j, interval: interval}, nil
}

// enqueueActive queues a full read of each active, unretired AD connection of the tenant. It returns how
// many jobs it queued (a duplicate is not counted). Draft, verifying and suspended connections get none; a
// tenant with no connection is a no-op.
func (s *syncSupervisor) enqueueActive(ctx context.Context, tid tenant.ID) (int, error) {
	all, err := s.conns.List(ctx, tid, false)
	if err != nil {
		return 0, fmt.Errorf("server: sync supervisor: list connections: %w", err)
	}
	queued := 0
	for _, c := range all {
		if c.Kind != connection.KindADForest || c.State != connection.StateActive || c.RetiredAt != nil {
			continue
		}
		var dup bool
		if err := s.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
			e, err := s.jobs.Enqueue(ctx, tx, tid, c.ID)
			dup = e.Duplicate
			return err
		}); err != nil {
			return queued, fmt.Errorf("server: sync supervisor: enqueue: %w", err)
		}
		if !dup {
			queued++
		}
	}
	return queued, nil
}

// tenantCadence is the tenant's stored incremental interval, or the default.
func (s *syncSupervisor) tenantCadence(ctx context.Context, tid tenant.ID) (time.Duration, error) {
	if s.cadence != nil {
		return s.cadence(ctx, tid)
	}
	var st dsync.Settings
	err := s.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		var err error
		st, err = dsync.SettingsStore{}.Get(ctx, tx)
		return err
	})
	if err != nil {
		return 0, err
	}
	return st.IncrementalInterval, nil
}

// enqueueIncremental queues one feed pass for each active, unretired AD connection (a duplicate is not
// counted) and, for a suspended one, queues nothing and marks its cursors and passes paused, so the first
// cycle after the connection is active again is a resync (DM-19: a cookie is not trusted across a pause).
func (s *syncSupervisor) enqueueIncremental(ctx context.Context, tid tenant.ID) (int, error) {
	all, err := s.conns.List(ctx, tid, false)
	if err != nil {
		return 0, fmt.Errorf("server: sync supervisor: list connections: %w", err)
	}
	queued := 0
	var errs []error
	for _, c := range all {
		if c.Kind != connection.KindADForest || c.RetiredAt != nil {
			continue
		}
		switch c.State {
		case connection.StateActive:
			var dup bool
			if err := s.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
				e, err := s.jobs.EnqueueIncremental(ctx, tx, tid, c.ID)
				dup = e.Duplicate
				return err
			}); err != nil {
				errs = append(errs, fmt.Errorf("server: sync supervisor: enqueue incremental: %w", err))
				continue
			}
			if !dup {
				queued++
			}
		case connection.StateSuspended:
			if err := s.pause(ctx, tid, c.ID); err != nil {
				errs = append(errs, fmt.Errorf("server: sync supervisor: pause: %w", err))
			}
		}
	}
	return queued, errors.Join(errs...)
}

// pause marks a suspended connection's cursors paused and its naming contexts' passes paused, in one
// transaction. It is idempotent: a cursor already paused is left as it is.
func (s *syncSupervisor) pause(ctx context.Context, tid tenant.ID, id connection.ID) error {
	var ncs []dsync.Domain
	if s.doms != nil {
		var err error
		if ncs, err = s.doms.ManagedDomains(ctx, tid, id); err != nil {
			return err
		}
	}
	return s.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		if _, err := (dsync.Store{}).PauseConnection(ctx, tx, inventory.ConnectionID(id)); err != nil {
			return err
		}
		for _, d := range ncs {
			if err := (inventory.Writer{}).MarkNC(ctx, tx, inventory.ConnectionID(id), d.NC, inventory.PassPaused); err != nil {
				return err
			}
		}
		return nil
	})
}

// runIncremental queues a feed pass now and then after every cadence interval until ctx ends. A failed pass
// is logged and retried at the next tick; a cadence that cannot be read falls back to the default.
func (s *syncSupervisor) runIncremental(ctx context.Context, tid tenant.ID) {
	for {
		n, err := s.enqueueIncremental(ctx, tid)
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Warn("server: queueing the incremental sync failed; will retry", "tenant_id", tid.String(), "err", err)
		case err == nil && n > 0:
			slog.Debug("server: incremental sync queued", "tenant_id", tid.String(), "connections", n)
		}
		every, err := s.tenantCadence(ctx, tid)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("server: reading the sync cadence failed; using the default", "tenant_id", tid.String(), "err", err)
			}
			every = dsync.DefaultCadence
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// run queues once now (boot) and then every interval until ctx ends. A failed pass is logged and the next
// tick tries again: the supervisor never stops the server.
func (s *syncSupervisor) run(ctx context.Context, tid tenant.ID) {
	pass := func() {
		n, err := s.enqueueActive(ctx, tid)
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Warn("server: queueing the directory sync failed; will retry", "tenant_id", tid.String(), "err", err)
		case err == nil && n > 0:
			slog.Info("server: directory sync queued", "tenant_id", tid.String(), "connections", n)
		}
	}
	pass()
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// nodeHolder is the lease holder of a node that was given no ACTIVEDIQ_INSTANCE_ID: unique per process.
func nodeHolder() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("server: no randomness for the node id") // the process cannot make a safe lease holder either
	}
	return "node-" + hex.EncodeToString(b[:])
}
