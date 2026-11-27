// Package healthhttp is the HTTP binding of AN-1's non-API form: GET /healthz and GET /readyz, the
// probes load balancers and orchestrators call at the root. They are nonApiRoutes rows in policy.yaml
// and answer exactly as the operations getLiveness and getReadiness do (GET /api/v1/health/live and
// /ready): the same health.Handlers, so one shared probe round and the same detail-free 503
// /problems/not-ready. apihost writes the response (A11).
package healthhttp

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/health"
	healthapi "github.com/skenzeriq/activediq/internal/platform/health/api"
)

// Routes.
const (
	LivePath  = "/healthz"
	ReadyPath = "/readyz"
)

const okBody = `{"status":"ok"}`

// Options returns the apihost options that mount both probes over h.
func Options(h *health.Handlers, log *slog.Logger) []apihost.Option {
	return []apihost.Option{
		apihost.WithNonAPI(http.MethodGet, LivePath, apihost.ServeNonAPI(log, func(r *http.Request) apihost.NonAPIResult {
			if _, err := h.GetLiveness(r.Context(), healthapi.GetLivenessInput{}); err != nil {
				return apihost.NonAPIResult{Problem: apitypes.Internal("")}
			}
			return apihost.NonAPIResult{JSON: okBody}
		})),
		apihost.WithNonAPI(http.MethodGet, ReadyPath, apihost.ServeNonAPI(log, func(r *http.Request) apihost.NonAPIResult {
			if _, err := h.GetReadiness(r.Context(), healthapi.GetReadinessInput{}); err != nil {
				var p *apitypes.Problem
				if errors.As(err, &p) {
					return apihost.NonAPIResult{Problem: p}
				}
				return apihost.NonAPIResult{Problem: apitypes.Internal("")}
			}
			return apihost.NonAPIResult{JSON: okBody}
		})),
	}
}
