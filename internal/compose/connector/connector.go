// Package connector is the composition-root role package of cmd/connector (blueprint §1, §2 rule 7). It wires
// this role's adapters and imports only what that binary may link: the directory connector, the tunnel
// dial-out and the local configuration. The connector opens no listener: the server reaches it only
// through the tunnel the connector dialled out (TB6, TM-TB6-T10).
package connector

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/connectorbind"
	"github.com/skenzeriq/activediq/internal/compose/tunnelbind"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
	"github.com/skenzeriq/activediq/internal/platform/fleet/tunnelclient"
	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
)

// Errors the caller can tell apart: a missing configuration or enrolment is an operator action, not a
// crash loop.
var (
	ErrNoConfig    = errors.New("connector: " + config.EnvConnectorConfig + " is not set")
	ErrNotEnrolled = errors.New("connector: not enrolled; enrol this connector first")
	// ErrStateDirUnsafe: the state directory (or its parent) could not be created or verified as
	// restricted to the service identity. The connector refuses to start: it reads and writes the
	// shrink baseline, ratchet and records there (T-0577, T-0596).
	ErrStateDirUnsafe = errors.New("connector: state directory is not safe")
)

// env holds the seams Run is built from; the tests replace them, Run never does.
type env struct {
	// ensureDir creates or verifies a state directory (createStateDir in Run).
	ensureDir func(dir string) error
	load      func(dir string) (*dial.State, error)
	open      func(ctx context.Context, loc Local, log *slog.Logger) (*backend, error)
	serve     func(ctx context.Context, c tunnelclient.Config)
}

// Run runs the connector role until ctx is done: configuration, the enrolled mTLS leaf, the AD session
// bound to the configured connection, the durable baseline, then the tunnel.
func Run(ctx context.Context, cfg config.Config) error {
	return run(ctx, cfg, env{ensureDir: createStateDir, load: dial.Load, open: openBackend, serve: tunnelclient.Run})
}

func run(ctx context.Context, cfg config.Config, e env) error {
	loc, err := LoadLocal(cfg.ConnectorConfigPath)
	if err != nil {
		return err
	}
	// Before anything is read from or written to DataDir, and before the tunnel is dialled.
	if err := ensureStateDir(loc.DataDir, e.ensureDir); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	st, err := e.load(loc.EnrollmentDir)
	if err != nil || len(st.Leaf.Certificate) == 0 {
		return ErrNotEnrolled
	}
	leaf, err := x509.ParseCertificate(st.Leaf.Certificate[0])
	if err != nil {
		return ErrNotEnrolled
	}
	id, err := fleet.IdentityOf(leaf)
	if err != nil || id.Kind != fleet.KindConnector {
		return ErrNotEnrolled
	}
	be, err := e.open(ctx, loc, log)
	if err != nil {
		return err
	}
	defer be.close()
	binding, err := connectorbind.TunnelBinding(be.svc.Server())
	if err != nil {
		return err
	}
	e.serve(ctx, tunnelclient.Config{State: st, Identity: id, Binding: binding, Log: log, Open: tunnelbind.Open})
	return nil
}

// ensureStateDir creates or verifies the state directory with ensure (ownerfile.CreateDir). The
// ownerfile check also verifies the directory's parent on open handles: it must exist (the installer
// creates it), must not be a link and must not be writable or deletable-from by an unprivileged
// principal, so a squatted ProgramData-style parent cannot swap the directory (T-1339, which
// supersedes the T-0596 parent-then-directory EnsureDir pair). Any failure refuses the start, naming
// the directory; the cause is kept for errors.Is.
func ensureStateDir(dataDir string, ensure func(string) error) error {
	if filepath.Dir(dataDir) == dataDir {
		return fmt.Errorf("%w: %q has no parent directory of its own", ErrStateDirUnsafe, dataDir)
	}
	if err := ensure(dataDir); err != nil {
		return fmt.Errorf("%w: %q: %w; refusing to start", ErrStateDirUnsafe, dataDir, err)
	}
	return nil
}

// createStateDir is the production ensure: CreateDir, then release the handle.
func createStateDir(dir string) error {
	d, err := ownerfile.CreateDir(dir)
	if err != nil {
		return err
	}
	return d.Close()
}
