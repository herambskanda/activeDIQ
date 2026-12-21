package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/opalert"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/securityalerts"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

// ErrNoMinter is returned at boot when the operation package does not hold the step minter: a write
// step could then be minted elsewhere, or by no one (ADR-0005 rule 2). The server does not start.
var ErrNoMinter = errors.New("server: operation does not hold the step minter (ADR-0005 rule 2): refusing to start")

// ErrNoFacts is returned at boot when the runner would have no live facts reader.
var ErrNoFacts = errors.New("server: no live facts reader wired for the operation runner: refusing to start")

// ErrNoJobs is returned at boot when the operation runner would have no job registry: nothing would
// drive a plan, an apply or the sweep. The server does not start.
var ErrNoJobs = errors.New("server: no job registry wired for the operation runner: refusing to start")

// ErrNoKeys is returned at boot when the operation runner would have no tenant data key source: a secret
// input could not be sealed and an idempotent submit could not be fingerprinted. The server does not start.
var ErrNoKeys = errors.New("server: no data key source wired for the operation runner: refusing to start")

// operationKernel is what buildOperation wires: the commit-time audit chainer and the runner that
// appends to it.
type operationKernel struct {
	Chainer  *audit.Chainer
	Runner   *operation.Runner
	standing *approvalStanding
}

// bindGate installs the booted modules' approval gate and the reader of its requests' approvers.
func (k *operationKernel) bindGate(g operation.Gate) {
	k.Runner.BindGate(g)
	if d, ok := g.(operation.RequestDeciders); ok {
		k.standing.deciders = d.ApproveDeciders
	}
}

// buildOperation wires the operation runner to the audit chain (ADR-0005 rules 2, 7 and 11). It
// asserts the minter first, installs the chainer's commit hook on db (once, as the store opens), and
// hands the runner the chainer as its audit.Sink, the directory client as its LiveFacts and the
// authorizer, the DC pinner (nil: an AD-target plan then fails closed, no DC is pinned), the job registry
// that carries the persisted path (plan, apply, verify, reconcile, sweep) and the tenant data key source
// that seals transient secrets. Any missing piece fails boot.
func buildOperation(holdsMinter func() bool, db *store.DB, facts operation.LiveFacts, authzr operation.Authorizer, reg *operation.Registry, pinner operation.Pinner, creds operation.CredentialSource,
	jreg *jobs.Registry, keys operation.DEKSource) (*operationKernel, error) {
	if !holdsMinter() {
		return nil, ErrNoMinter
	}
	if facts == nil {
		return nil, ErrNoFacts
	}
	if jreg == nil {
		return nil, ErrNoJobs
	}
	if keys == nil {
		return nil, ErrNoKeys
	}
	ch := audit.NewChainer(db)
	cfg := operationConfig(db, ch, facts, authzr, reg, pinner, creds, jreg, keys)
	r, err := operation.NewRunner(cfg)
	if err != nil {
		return nil, fmt.Errorf("server: operation runner: %w", err)
	}
	return &operationKernel{Chainer: ch, Runner: r, standing: cfg.Standing.(*approvalStanding)}, nil
}

// operationConfig is the runner's configuration. Every port the server wires is set here.
func operationConfig(db *store.DB, ch *audit.Chainer, facts operation.LiveFacts, authzr operation.Authorizer, reg *operation.Registry,
	pinner operation.Pinner, creds operation.CredentialSource, jreg *jobs.Registry, keys operation.DEKSource) operation.Config {
	cfg := operation.Config{SecretAttr: secretattr.IsStatic, DB: db, Audit: ch, Authz: authzr, Registry: reg, Facts: facts, Pinner: pinner, Credentials: creds, Jobs: jreg, Keys: keys, Scope: inventoryScope{}, Component: "server", OnApplied: recordOperationEffect,
		PlatformAudit: ch, Alerts: opalert.Writer{}} // the chainer also chains the installation-scope platform chain (ADR-0009 section 6); Consent stays nil: self-hosted
	cfg.Standing = &approvalStanding{status: accountOwnerStatus{}}
	cfg.Provenance = newProvenance(db)              // rule 8: the second-account check (M2d; slot agreed with M2b)
	if sh, ok := authzr.(operation.SiteHints); ok { // the rbac authorizer reads the assignments' site preferences (ADM-133)
		cfg.Sites = sh
	}
	if ta, ok := authzr.(operation.TemplateAuthz); ok { // *rbac.Authorizer: the ADM-132 Template gate (ADR-0015 D1)
		cfg.TemplateAuthz = ta
	}
	return cfg
}

// bindActions registers the booted modules' Actions on the runner's registry.
func bindActions(reg *operation.Registry, c *module.Contributions) error {
	// The kernel's own store Action: a tenant owner acknowledging a security alert (M2b S3).
	ack, err := securityalerts.Acknowledge()
	if err != nil {
		return fmt.Errorf("server: security alert action: %w", err)
	}
	if err := reg.Bind(append(c.Actions(), ack)...); err != nil {
		return fmt.Errorf("server: module actions: %w", err)
	}
	return nil
}

// directoryReads builds the connector read adapter (client.ConnectorReads) over the connection
// registry, so a read resolves its connection under the context's tenant. The Tier-0 verdict is not a
// separate source: it arrives in the Read header from the connector (T-0433), and a response without
// it is an error. A nil src returns nil reads, which directoryFacts turns into fail-closed ErrNoReads;
// the server always supplies the tunnel source, so only a test passes nil.
func directoryReads(conns client.ConnectionSource, src client.ConnectorSource) (client.Reads, error) {
	if src == nil {
		return nil, nil
	}
	tr, err := client.NewGRPCReadTransport(src)
	if err != nil {
		return nil, fmt.Errorf("server: read transport: %w", err)
	}
	r, err := client.NewConnectorReads(conns, tr)
	if err != nil {
		return nil, fmt.Errorf("server: connector reads: %w", err)
	}
	return r, nil
}

// directoryFacts is the live facts reader: the directory client's read half over the connector-backed
// facts reader (client.ConnectorFacts). reads is the connector's read adapter (directoryReads); with a
// nil reads a directory target fails closed with client.ErrNoReads, while a tier0_scope target or a
// store target is answered without a read.
func directoryFacts(reads client.Reads, opts ...client.Option) *client.Client {
	return client.New(append([]client.Option{client.WithFacts(client.NewConnectorFacts(reads))}, opts...)...)
}

// rbacAuthorizer is the operation Authorizer: RBAC persistence read through authz.Evaluator, with the
// TM-D19 rule 5 backing-object guard wired to the account and correlation stores and a live root
// resolver over facts, and the TM-D18 group-membership guard over inventory's group edges. Without a
// guard its permissions are refused.
func rbacAuthorizer(db *store.DB, facts rbac.FactsReader) (*rbac.Authorizer, error) {
	src, err := rbac.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("server: rbac store: %w", err)
	}
	idx, err := authn.NewAccountIndex(db)
	if err != nil {
		return nil, fmt.Errorf("server: account index: %w", err)
	}
	backing, err := rbac.NewBacking(accountAdapter{idx}, peerAdapter{inventory.NewReader(db, nil)})
	if err != nil {
		return nil, fmt.Errorf("server: rbac backing: %w", err)
	}
	roots, err := rbac.NewRootResolver(facts, rbac.WithRootNCs(inventoryRootNCs{db: db}))
	if err != nil {
		return nil, fmt.Errorf("server: rbac root resolver: %w", err)
	}
	az, err := rbac.New(src, rbac.WithBackingGuard(backing, roots), rbac.WithGroupGuard(inventory.NewReach(inventory.NewGroups(db))),
		rbac.WithAccountStatus(accountState{db}))
	if err != nil {
		return nil, fmt.Errorf("server: rbac authorizer: %w", err)
	}
	return az, nil
}

// connectionCredentials is the operation CredentialSource over the connection registry: the DM-11
// credential ID the connection is bound to. It reads the ID only, never the credential.
type connectionCredentials struct{ conns client.ConnectionSource }

func (c connectionCredentials) CredentialOf(ctx context.Context, t tenant.ID, id string) (string, error) {
	cn, err := c.conns.Get(ctx, t, connection.ID(id))
	if err != nil {
		return "", err
	}
	return string(cn.CredentialID), nil
}

var _ operation.SiteHints = (*rbac.Authorizer)(nil)

// The rbac authorizer is the Runner's TemplateAuthz; buildOperation binds it by this assertion.
var _ operation.TemplateAuthz = (*rbac.Authorizer)(nil)

// seedOperationSweep is the provision.Initialiser that starts a tenant's operation.sweep chain and its
// hourly restart schedule. The same function runs when a tenant is created (the offline command, with the
// names-only registry of operation.RegisterKindNames) and for every tenant row at server boot.
func seedOperationSweep(reg *jobs.Registry, every time.Duration) provision.Initialiser {
	return func(ctx context.Context, tx store.Tx, id tenant.ID) error {
		return operation.SeedSweep(ctx, reg, tx, id, time.Now(), every)
	}
}
