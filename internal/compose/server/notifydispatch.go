package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// notifyRenderers are the Renderers by Delivery purpose. No delivery purpose exists yet (the first,
// reports.schedule.delivery, arrives with T-0965), so the map is empty: a Delivery of any purpose is
// given up with delivery.CodeNoRenderer, never retried. A purpose adds its Renderer here.
func notifyRenderers() map[string]delivery.Renderer { return map[string]delivery.Renderer{} }

// buildNotifyDispatch registers notify.dispatch (T-1875). The SMTP sender dials only through eg, the
// install's egress client, so the relay is subject to the same egress policy as every connector and
// nothing in the sender can reach a host by a direct net.Dial. The seam takes eg and the renderers so a
// test can put a relay behind a test egress client.
func buildNotifyDispatch(db *store.DB, sink audit.Sink, jreg *jobs.Registry, eg *egress.Client,
	renderers map[string]delivery.Renderer, cfg dispatchjob.Config) (*dispatchjob.Jobs, error) {
	if eg == nil {
		return nil, fmt.Errorf("server: notify dispatch needs an egress client")
	}
	dl, err := delivery.New(sink)
	if err != nil {
		return nil, fmt.Errorf("server: notify deliveries: %w", err)
	}
	disp := &delivery.Dispatcher{DB: db, Deliveries: dl, Sender: &mail.Sender{Dialer: eg}, Renderers: renderers}
	j, err := dispatchjob.Register(jreg, disp, cfg)
	if err != nil {
		return nil, fmt.Errorf("server: notify dispatch job: %w", err)
	}
	return j, nil
}

// startNotifyDispatch seeds the install tenant's dispatch cadence, like the throttle purge: idempotent
// per interval bucket, so every boot and every node leaves one cadence.
func startNotifyDispatch(ctx context.Context, db *store.DB, j *dispatchjob.Jobs, tid tenant.ID) error {
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := db.WithTenant(sctx, tid, func(ctx context.Context, tx store.Tx) error {
		return j.Schedule(ctx, tx, tid)
	}); err != nil {
		return fmt.Errorf("server: schedule notify dispatch: %w", err)
	}
	return nil
}

// warnNoBlobDir logs, once at start-up, that report exports are off while no blob directory is set, and which
// setting turns them on. Without it the first sign is a 503 on the first export (M2a-F5 S2).
func warnNoBlobDir(l *slog.Logger, blobDir string) {
	if blobDir != "" {
		return
	}
	l.Warn("server: report exports are off: no blob directory is configured; set " + config.EnvBlobDir + " to an absolute directory the server can write")
}
