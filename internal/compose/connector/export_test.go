package connector

import (
	"context"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/connector/ad"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
	"github.com/skenzeriq/activediq/internal/platform/fleet/tunnelclient"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Test seams for the external tests: the real Run with substituted dial-out and AD session.
type Backend = backend

func NewBackend(svc *service.Service, closeFn func()) *Backend {
	return &backend{server: svc.Server(), close: closeFn}
}

func RunWith(ctx context.Context, cfg config.Config,
	load func(string) (*dial.State, error),
	open func(context.Context, Local, *slog.Logger) (*Backend, error),
	serve func(context.Context, tunnelclient.Config)) error {
	return run(ctx, cfg, env{ensureDir: func(string) error { return nil }, load: load, open: open, serve: serve})
}

// RunWithEnsure is RunWith with the state-directory check substituted.
func RunWithEnsure(ctx context.Context, cfg config.Config, ensure func(string) error,
	load func(string) (*dial.State, error),
	open func(context.Context, Local, *slog.Logger) (*Backend, error),
	serve func(context.Context, tunnelclient.Config)) error {
	return run(ctx, cfg, env{ensureDir: ensure, load: load, open: open, serve: serve})
}

// RunReal is Run with only the dial-out and the AD session substituted: the real ownerfile check runs.
func RunReal(ctx context.Context, cfg config.Config,
	load func(string) (*dial.State, error),
	open func(context.Context, Local, *slog.Logger) (*Backend, error),
	serve func(context.Context, tunnelclient.Config)) error {
	return run(ctx, cfg, env{ensureDir: createStateDir, load: load, open: open, serve: serve})
}

// OpenBackend is the real AD-session assembly, for the lab-tagged end-to-end test.
func OpenBackend(ctx context.Context, loc Local, log *slog.Logger) (*Backend, error) {
	return openBackend(ctx, loc, log)
}

// Server exposes the served side of a backend to external tests.
func (b *Backend) Server() connectorv1.ConnectorServer { return b.server }

func (b *Backend) Close() { b.close() }

// Wiring seams: the process-lifetime half of the production backend.
type Build struct{ *build }

func NewBuild(loc Local, log *slog.Logger) (Build, error) {
	b, err := newBuild(loc, log)
	return Build{b}, err
}

func (b Build) Serve(ctx context.Context, open func(context.Context) (service.Backend, error)) (*Backend, error) {
	return b.serve(ctx, open)
}

// Open is the production per-session opener.
func (b Build) Open(ctx context.Context) (service.Backend, error) { return b.open(ctx) }

// OpenDC is the production per-DC opener; the session's own identity is that of loc.
func (b Build) OpenDC(ctx context.Context, loc Local, host string) (*ad.Session, error) {
	return b.openDC(ctx, loc.Kerberos, host)
}

func (b Build) Latched() bool                 { l, _ := b.guard.Latched(); return l }
func (b Build) SetClock(now func() time.Time) { b.guard.now = now }
func (b Build) Reload() (Local, error)        { return b.reload() }

var AdConfig = adConfig

// Provider is the provider assemble builds over a session.
func (b Build) Provider(ident *connectorv1.DirectoryIdentity, loc Local) *adprov.ADProvider {
	return b.provider(nil, ident, dn.ObjectRef{}, loc.Kerberos)
}
