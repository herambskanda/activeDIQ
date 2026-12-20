package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// firstRunTenantName names the single tenant of a self-hosted install when FirstRun creates it.
const firstRunTenantName = "activeDIQ"

// ErrNoVerifySource is returned at boot when the verify path would be half wired: a connection could
// then never leave draft, or worse be verified against nothing.
var ErrNoVerifySource = errors.New("server: no connector source for the VerifyConnection transport: refusing to start")

// registryScope is the client.VerifyScopeSource over the server's own registry (contract §8.4: "the
// server's registry is the only source"). An AD forest is told the two read families and every write
// family a write of this build needs (writechange.WriteFamilies; R9 restore is just-in-time and left
// out). The families decide which rights are expected, so which can be found missing. They do not
// decide what is excess: a right beyond the threat model §6.3 mask is reported whatever is asked, and
// a right within it is not. The managed roots travel on the VerifyRequest. The managed domain is the
// connection's directory identity (V5, the forest root NC head), known once a run has recorded it;
// before that a run is told no domain and V8 has nothing to compare (follow-up: the connector defaults
// to its bound root).
type registryScope struct{}

func (registryScope) VerifyScope(_ context.Context, c connection.Connection) (client.VerifyScope, error) {
	sc := client.VerifyScope{}
	switch c.Kind {
	case connection.KindADForest:
		sc.EnabledFamilies = []connectorv1.RightsFamily{
			connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY,
			connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R2_CHANGE_TRACKING,
		}
		sc.EnabledFamilies = append(sc.EnabledFamilies, writechange.WriteFamilies()...)
		if c.DirectoryIdentity != "" {
			sc.ManagedDomains = []string{string(c.DirectoryIdentity)}
		}
	case connection.KindEntraTenant:
		sc.EnabledFamilies = []connectorv1.RightsFamily{
			connectorv1.RightsFamily_RIGHTS_FAMILY_ENTRA_TENANT_READ,
			connectorv1.RightsFamily_RIGHTS_FAMILY_ENTRA_SKU_READ,
		}
	default:
		return client.VerifyScope{}, fmt.Errorf("server: verify scope: unknown connection kind")
	}
	return sc, nil
}

// verifyOptions wires the VerifyConnection half of the directory client: the gRPC transport over the
// connector source (the same one reads use, which routes under the tenant of the call's context; the
// connection service puts the tenant there) and the registry scope. Without a source it refuses.
func verifyOptions(src client.ConnectorSource) ([]client.Option, error) {
	if src == nil {
		return nil, ErrNoVerifySource
	}
	vt, err := client.NewGRPCVerifyTransport(src)
	if err != nil {
		return nil, fmt.Errorf("server: verify transport: %w", err)
	}
	return []client.Option{client.WithVerifyTransport(vt), client.WithVerifyScope(registryScope{})}, nil
}

// bootstrapTenant makes sure the install has its tenant, that tenant's first data key and its audit
// genesis head and checkpoint key (ADR-0005 rule 11), that the installation's platform audit chain has its
// head and checkpoint key (ADR-0009 section 6), and registers the audit jobs with the checkpoint cadence
// started by the initialiser. It runs on every start; every step is idempotent.
// Nothing here is fabricated: keys come from the unlocked KEK provider, and a failure stops boot.
func bootstrapTenant(ctx context.Context, cfg config.Config, db *store.DB, ch *audit.Chainer, kekp keys.Provider, jreg *jobs.Registry, siem *siemForward) (tid tenant.ID, _ error) {
	ks := keys.NewStore(kekp)
	cp := audit.NewCheckpointer(ch, ks.KeySource())
	holder := cfg.InstanceID
	if holder == "" {
		holder = "server"
	}
	pc, err := newPlatformCheckpointer(db, ch, kekp)
	if err != nil {
		return tid, err
	}
	jcfg := auditJobsConfig(db, cp, jreg, holder, siem)
	jcfg.Platform = pc
	aj, err := audit.RegisterJobs(jcfg)
	if err != nil {
		return tid, fmt.Errorf("server: audit jobs: %w", err)
	}
	if siem != nil {
		siem.jobs = aj
	}
	cp.StartCadenceOnInit(aj.ScheduleCheckpoint)
	ictx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	// The tenant data key first: the checkpoint key is sealed under it.
	res, err := provision.FirstRun(ictx, db, firstRunTenantName, ks.Provision, cp.InitTenant)
	if err != nil {
		return tid, fmt.Errorf("server: first-run tenant: %w", err)
	}
	fingerprint, err := pc.InitPlatform(ictx, db)
	if err != nil {
		return tid, fmt.Errorf("server: platform audit chain: %w", err)
	}
	// Public: an export verifies against a copy of this held off the server (cmd/auditverify -pin).
	slog.Info("server: platform audit chain ready", "checkpoint_key_fingerprint", fingerprint)
	// Seeded for the install tenant only; the chain is the installation's.
	if err := db.WithTenant(ictx, res.Tenant, func(ctx context.Context, tx store.Tx) error {
		return aj.SchedulePlatformCheckpoint(ctx, tx, res.Tenant)
	}); err != nil {
		return tid, fmt.Errorf("server: schedule platform checkpoint: %w", err)
	}
	// Built-in roles and permissions for every tenant, each in its own tenant context: a fresh install
	// is usable before anyone claims it, and an upgrade delivers permissions added since (T-2556).
	if err := provision.EachTenant(ictx, db, rbac.SeedBuiltIns); err != nil {
		return tid, fmt.Errorf("server: seed built-in roles: %w", err)
	}
	return res.Tenant, nil
}
