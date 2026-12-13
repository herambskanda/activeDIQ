package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/profile"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

// TenantProvisionUsage is the usage line of `activediq-server tenant provision`.
const TenantProvisionUsage = "usage: activediq-server tenant provision --name NAME --key KEY   (needs the tenant-provisioning capability: ACTIVEDIQ_PROFILE=saas)"

// capabilities resolves the configured profile to the capabilities this process has. An empty profile has
// none; an unknown name is an error rather than a silent empty set, so a typo cannot turn a capability off.
func capabilities(cfg config.Config) (capability.Set, error) {
	if cfg.Profile == "" {
		return capability.NewSet(), nil
	}
	m, ok := profile.ByName(cfg.Profile)
	if !ok {
		return nil, fmt.Errorf("server: %s: unknown profile %q", config.EnvProfile, cfg.Profile)
	}
	return capability.NewSet(m.Capabilities...), nil
}

// TenantProvision is `activediq-server tenant provision` (T-1490): the entry point of the
// tenant-provisioning capability. It makes one tenant for --key (a repeat of the key answers the same
// tenant), with the tenant's first data key and its audit genesis head and checkpoint key, and prints the
// tenant ID. It is an operator action on the host with the server's database and key settings, not a
// network route, and it refuses before opening anything unless the profile enables the capability.
func TenantProvision(ctx context.Context, args []string, getenv func(string) string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tenant provision", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var name, key string
	fs.StringVar(&name, "name", "", "")
	fs.StringVar(&key, "key", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || strings.TrimSpace(name) == "" || strings.TrimSpace(key) == "" {
		return errors.New(TenantProvisionUsage)
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	caps, err := capabilities(cfg)
	if err != nil {
		return err
	}
	if !caps.Enabled(capability.TenantProvisioning) {
		return fmt.Errorf("server: %w", provision.ErrCapabilityDisabled)
	}
	if cfg.DatabaseDSN == "" {
		return ErrNoDatabase
	}
	kc, err := LoadKEKConfig(getenv)
	if err != nil {
		return err
	}
	kekp, err := platformKeyProvider(kc)
	if err != nil {
		return fmt.Errorf("server: key provider: %w", err)
	}
	db, err := store.Open(ctx, store.Config{DSN: cfg.DatabaseDSN})
	if err != nil {
		return fmt.Errorf("server: open store: %w", err)
	}
	defer db.Close()
	res, err := provisionTenant(ctx, caps, db, kekp, name, key)
	if err != nil {
		return fmt.Errorf("server: provision tenant: %w", err)
	}
	verb := "exists"
	if res.Created {
		verb = "created"
	}
	fmt.Fprintf(stdout, "tenant %s %s\n", res.Tenant, verb)
	return nil
}

// provisionTenant makes the tenant for key with everything a tenant needs before it is used: its first
// data key, its audit genesis head and checkpoint key (the data key first: the checkpoint key is sealed
// under it) and the built-in roles. The checkpoint cadence is started by the server that serves the
// tenant, not by the command (no job registry here).
func provisionTenant(ctx context.Context, caps capability.Set, db *store.DB, kekp keys.Provider, name, key string) (provision.Result, error) {
	ks := keys.NewStore(kekp)
	cp := audit.NewCheckpointer(audit.NewChainer(db), ks.KeySource())
	// The offline command has no Runner and no job worker; the names-only registry only validates the seeds.
	names := jobs.NewRegistry()
	if err := operation.RegisterKindNames(names); err != nil {
		return provision.Result{}, err
	}
	mailJobs, err := tenantMailJobs(names)
	if err != nil {
		return provision.Result{}, err
	}
	inits := append([]provision.Initialiser{ks.Provision, cp.InitTenant, rbac.SeedBuiltIns, seedOperationSweep(names, operation.DefaultSweepEvery)}, mailJobs...)
	return provision.NewTenant(ctx, caps, db, name, key, inits...)
}
