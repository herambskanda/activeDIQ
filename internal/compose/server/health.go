package server

import (
	"context"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/health"
	healthapi "github.com/skenzeriq/activediq/internal/platform/health/api"
	"github.com/skenzeriq/activediq/internal/platform/httpx/healthhttp"
)

// pinger is what the readiness probe asks of the store: does the database answer.
type pinger interface {
	Ping(ctx context.Context) error
}

// buildHealth mounts the anonymous platform probes (AN-1, tag platform.health): /health/live and
// /health/ready, which load balancers, the container healthcheck and the Windows service check probe.
// Readiness is the database answering; the health package bounds each check, shares one probe round
// between concurrent callers and reuses a finished round for a short time, so an anonymous caller cannot
// drive the database. A failed check reaches the log only, never the response.
func buildHealth(db pinger, log *slog.Logger) apihost.TagHandlers {
	return healthapi.Bind(newHealth(db, log))
}

// newHealth is the one set of probe handlers. The operations and the root routes (healthProbes) share
// it, so a caller of either shares the same probe round.
func newHealth(db pinger, log *slog.Logger) *health.Handlers {
	return health.New(log, []health.NamedCheck{
		{Name: "store", Check: db.Ping},
	})
}

// healthProbes mounts GET /healthz and GET /readyz (AN-1, nonApiRoutes) over h: they answer as
// /api/v1/health/live and /ready do.
func healthProbes(h *health.Handlers, log *slog.Logger) []apihost.Option {
	return healthhttp.Options(h, log)
}
