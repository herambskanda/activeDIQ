package server

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// siemForward joins the syslog destinations to audit.forward (EP-9). The destination store is built
// before the audit jobs are registered, so bootstrapTenant fills jobs; nothing serves in between.
type siemForward struct {
	sinks audit.SinkResolver
	jobs  *audit.Jobs
}

// schedule is the destination store's syslog.ScheduleFunc.
func (f *siemForward) schedule(ctx context.Context, tx store.Tx, id tenant.ID, sink string) error {
	if f.jobs == nil {
		return errors.New("server: the audit jobs are not registered yet")
	}
	return f.jobs.ScheduleForward(ctx, tx, id, sink)
}
