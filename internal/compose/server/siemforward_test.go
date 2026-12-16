package server

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Dropping the resolver here ends every forwarding cadence without an error.
func TestAuditJobsCarryTheSIEMSinks(t *testing.T) {
	asked := false
	f := &siemForward{sinks: func(tenant.ID, string) (audit.ForwardSink, bool) { asked = true; return nil, false }}
	c := auditJobsConfig(nil, nil, nil, "h", f)
	if c.Sinks == nil {
		t.Fatal("audit.forward has no sinks")
	}
	if c.Sinks(tenant.ID{}, "s"); !asked {
		t.Fatal("audit.forward does not resolve through the forwarder")
	}
}
