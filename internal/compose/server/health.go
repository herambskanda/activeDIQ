package server

import (
	"context"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/health"
	"github.com/skenzeriq/activediq/internal/platform/httpx/healthhttp"
)

// pinger is what the readiness probe asks of the store: does the database answer.
type pinger interface {
	Ping(ctx context.Context) error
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
