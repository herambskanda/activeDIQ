package directory_test

import (
	"context"
	"net/http"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
)

const tenantText = "00000000-0000-4000-8000-000000000001"

// ports is the allow-everything session host the handler tests run behind.
type ports struct{}

func (ports) Authenticate(*http.Request) (apihost.Principal, error) {
	return apihost.Principal{ID: "admin", Tenant: tenantText, Kind: apihost.KindSession, SessionID: "s"}, nil
}
func (ports) CheckCSRF(*http.Request, apihost.Principal) error { return nil }
func (ports) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return true, nil
}
func (ports) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (ports) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (ports) Fresh(context.Context, apihost.Principal) (bool, error) { return true, nil }

// tokenPorts authenticates as an API token, which universal search refuses.
type tokenPorts struct{ ports }

func (tokenPorts) Authenticate(*http.Request) (apihost.Principal, error) {
	return apihost.Principal{ID: "admin", Tenant: tenantText, Kind: apihost.KindToken}, nil
}

// wholeDomain is a read scope over one naming context, for tests that need an open scope.
func wholeDomain() authz.ReadScope {
	return authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 2}}}})
}
