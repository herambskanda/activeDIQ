package server

import (
	"context"
	"fmt"
	"log/slog"
	"maps"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn/alertjob"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation/opalert"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

// egressConfig is the operator's egress policy: the allow-list and the extra CA, the same for every client.
func egressConfig(c config.Config) egress.Config {
	return egress.Config{Allow: c.EgressAllow, RootCAs: c.EgressRootCAs}
}

// notifyRenderers are the Renderers by Delivery purpose; a Delivery of any other purpose is given up with
// delivery.CodeNoRenderer, never retried. A module contributes its purposes through Registrar.Mail; the
// kernel's own AN-8 owner alert and operation security alert are added here.
func notifyRenderers(modules map[string]delivery.Renderer, an8, alerts delivery.Renderer) map[string]delivery.Renderer {
	m := map[string]delivery.Renderer{}
	maps.Copy(m, modules)
	if an8 != nil {
		m[alertjob.Purpose] = an8
	}
	if alerts != nil {
		m[opalert.Purpose] = alerts
	}
	return m
}

// buildNotify composes everything that sends mail for the install tenant: the AN-8 alert drain (which
// makes the alert's Renderer), the fan-out of the operation security alerts of every tenant, then the
// dispatcher over every Renderer. modules are the Renderers the
// booted modules contributed; origin is the configured public origin and may be empty.
func buildNotify(ctx context.Context, db *store.DB, sink audit.Sink, jreg *jobs.Registry, eg *egress.Client,
	modules map[string]delivery.Renderer, origin string, tid tenant.ID, dek settings.DEKSource, cfg dispatchjob.Config) (*dispatchjob.Jobs, error) {
	// The AN-8 owner alert is drained to the tenant-owners on a cadence (T-1544, RULING AN8-A1).
	_, an8, err := startAN8Alert(ctx, db, jreg, sink, tid)
	if err != nil {
		return nil, err
	}
	if err := startOperationAlerts(ctx, db, jreg, sink); err != nil {
		return nil, err
	}
	if origin == "" {
		slog.Warn("server: scheduled report e-mail is off: no public URL is configured; set "+config.EnvPublicURL, "tenant_id", tid)
	}
	return buildNotifyDispatch(db, sink, jreg, eg, notifyRenderers(modules, an8, opalert.Renderer{Origin: origin}), dek, cfg)
}

// buildNotifyDispatch registers notify.dispatch (T-1875). The SMTP sender dials only through eg, the
// install's egress client, so the relay is subject to the same egress policy as every connector and
// nothing in the sender can reach a host by a direct net.Dial. The seam takes eg and the renderers so a
// test can put a relay behind a test egress client. dek opens the relay's sealed login password.
func buildNotifyDispatch(db *store.DB, sink audit.Sink, jreg *jobs.Registry, eg *egress.Client,
	renderers map[string]delivery.Renderer, dek settings.DEKSource, cfg dispatchjob.Config) (*dispatchjob.Jobs, error) {
	if eg == nil {
		return nil, fmt.Errorf("server: notify dispatch needs an egress client")
	}
	dl, err := delivery.New(sink)
	if err != nil {
		return nil, fmt.Errorf("server: notify deliveries: %w", err)
	}
	disp := &delivery.Dispatcher{DB: db, Deliveries: dl, Sender: &mail.Sender{Dialer: eg},
		Accounts: accountMail{}, Renderers: renderers, Keys: dek}
	j, err := dispatchjob.Register(jreg, disp, cfg)
	if err != nil {
		return nil, fmt.Errorf("server: notify dispatch job: %w", err)
	}
	return j, nil
}

// startOperationAlerts registers the fan-out of the operation security alerts (M2b S2) and its watch, and
// schedules both for every tenant the database holds.
func startOperationAlerts(ctx context.Context, db *store.DB, jreg *jobs.Registry, sink audit.Sink) error {
	dl, err := delivery.New(sink)
	if err != nil {
		return fmt.Errorf("server: security alert deliveries: %w", err)
	}
	j, err := opalert.Register(jreg, &opalert.FanOut{DB: db, Deliveries: dl, Owners: rbac.Owners{}, Audit: sink})
	if err != nil {
		return fmt.Errorf("server: security alert jobs: %w", err)
	}
	if err := provision.EachTenant(ctx, db, j.Schedule); err != nil {
		return fmt.Errorf("server: schedule security alerts: %w", err)
	}
	return nil
}

// tenantMailJobs are the initialisers that start the mail cadences of a tenant made by the offline
// command. names is that command's registry: it only validates the enqueue, no worker runs from it.
func tenantMailJobs(names *jobs.Registry) ([]provision.Initialiser, error) {
	alerts, err := opalert.Register(names, &opalert.FanOut{})
	if err != nil {
		return nil, fmt.Errorf("server: security alert job names: %w", err)
	}
	dispatch, err := dispatchjob.Register(names, &delivery.Dispatcher{}, dispatchjob.Config{})
	if err != nil {
		return nil, fmt.Errorf("server: notify dispatch job name: %w", err)
	}
	return []provision.Initialiser{alerts.Schedule, dispatch.Schedule}, nil
}

// warnNoBlobDir logs, once at start-up, that report exports are off while no blob directory is set, and which
// setting turns them on. Without it the first sign is a 503 on the first export (M2a-F5 S2).
func warnNoBlobDir(l *slog.Logger, blobDir string) {
	if blobDir != "" {
		return
	}
	l.Warn("server: report exports are off: no blob directory is configured; point the named setting at an absolute directory the server can write",
		"setting", config.EnvBlobDir)
}
