package connections

import (
	"context"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// GetConnectionSummary implements api.Handlers (T-1842 contract, T-1923). Any signed-in administrator may
// call it: the route's x-permission is "authenticated", so apihost has already refused an anonymous caller
// (401) and there is no connections.read check here by design. The answer is the whole tenant's count,
// not trimmed to the caller's grant, and carries nothing that identifies a connection; the detail is
// listConnectionHealth, which needs connections.read. The tenant is the authenticated principal's, never
// a request value.
func (h *AttestHandlers) GetConnectionSummary(ctx context.Context, _ api.GetConnectionSummaryInput) (api.GetConnectionSummaryOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok {
		return nil, apitypes.Unauthenticated("")
	}
	t, err := tenantref.TenantFromText(p.Tenant)
	if err != nil || h.DB == nil {
		h.log().Error("connection summary: no tenant or store", "error_class", "internal")
		return nil, apitypes.Internal("")
	}
	var n int64
	err = h.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		n, err = connection.Store{}.Count(ctx, tx)
		return err
	})
	if err != nil {
		h.log().Error("connection summary failed", "error_class", "internal")
		return nil, apitypes.Internal("")
	}
	return api.GetConnectionSummary200{Body: api.ConnectionSummary{ConnectionCount: n}}, nil
}
