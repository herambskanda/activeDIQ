// Package server is the composition-root role package of cmd/server (blueprint §1, §2 rule 7). It wires
// this role's adapters and imports only what that binary may link. It boots the (still empty)
// generated module list, opens the store and runs the job worker until the process is told to stop.
package server

import (
	"context"
	"errors"
	"fmt"
	auditread "github.com/skenzeriq/activediq/internal/platform/audit/read"
	"github.com/skenzeriq/activediq/internal/platform/egress"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/dispatchjob"
	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
	"github.com/skenzeriq/activediq/internal/platform/notify/syslog"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/connector/credential/sealed"
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apitls"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	healthapi "github.com/skenzeriq/activediq/internal/platform/health/api"
	"github.com/skenzeriq/activediq/internal/webui"

	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/limiter"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/module/jobcontrib"
	"github.com/skenzeriq/activediq/internal/platform/module/mailcontrib"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/securityalerts"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

// ErrNoDatabase is returned by Run when no database DSN is configured. The server has nothing to do
// without its database, and it must say so rather than idle.
var ErrNoDatabase = errors.New("server: no database configured (" + config.EnvDatabaseDSN + ")")

// Run runs the server role until ctx is done: it boots the modules, opens the store and runs the job
// worker. getenv (os.Getenv in the binary) reads the KEK settings, which are named and validated only
// in this package (LoadKEKConfig). When ctx ends the worker stops claiming and drains; Run returns jobs.ErrDrainTimeout (wrapped)
// if running bodies ignored the forced cancellation, which the binary turns into a non-zero exit.
func Run(ctx context.Context, cfg config.Config, getenv func(string) string) error {
	if cfg.DatabaseDSN == "" {
		return ErrNoDatabase
	}
	caps, err := capabilities(cfg)
	if err != nil {
		return err
	}
	// The identity is settled before anything is opened too: a non-loopback bind without a TLS
	// directory, or an unwritable one, fails startup here.
	kc, err := LoadKEKConfig(getenv)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	id, kekp, err := apiIdentityProvider(cfg, kc, time.Now())
	if err != nil {
		return err
	}
	// The rate-limit store is settled before the database is opened too: more than one node with the
	// in-memory store fails startup here, never later (TM-TB2-T7).
	if err := cfg.ValidatePrincipalStore(); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	db, err := store.Open(ctx, store.Config{DSN: cfg.DatabaseDSN})
	if err != nil {
		return fmt.Errorf("server: open store: %w", err)
	}
	defer db.Close()
	// The per-principal rate store and the limiter over it, mounted as the API's Limits port. A bad
	// store/node combination, budget or contract fails startup here, before the listener opens.
	ps, err := principalStore(cfg, db)
	if err != nil {
		return err
	}
	lim, err := limiter.New(limiter.Config{Principals: ps})
	if err != nil {
		return fmt.Errorf("server: rate limiter: %w", err)
	}
	// The operation runner, its audit chainer and live facts. The registry starts empty and is bound to
	// the modules' Actions after they boot (their services take the runner); boot still asserts the
	// minter and the wiring.
	reg, err := operation.NewRegistry()
	if err != nil {
		return fmt.Errorf("server: operation registry: %w", err)
	}
	// The connector endpoint source: a connection resolves, under the context's tenant, to its active
	// component binding's tunnel on the fleet hub (mutual TLS, established by the component). The Tier-0
	// verdict arrives in the Read header from the connector, so no separate verdict source exists.
	// The hub is made once: the tunnel dependencies built below attach components to it, and the source
	// reaches them through it (T-1119).
	conns := connection.NewRegistry(db)
	hub := gateway.NewHub()
	src, err := client.NewTunnelSource(conns, conns, hub)
	if err != nil {
		return fmt.Errorf("server: connector source: %w", err)
	}
	// Lab builds only (T-0684): an env-configured lab seeds an active connection served by an in-process
	// connector; the production build's labBootstrap returns src unchanged.
	csrc, labSeed, labClose, err := labBootstrap(ctx, getenv, src)
	if err != nil {
		return err
	}
	defer labClose()
	reads, err := directoryReads(conns, csrc)
	if err != nil {
		return err
	}
	// A change of managed roots checks each candidate root with a live read; a missing probe fails startup.
	rootProbe, err := client.NewRootProbe(reads)
	if err != nil {
		return fmt.Errorf("server: root probe: %w", err)
	}
	// The Tier0Context builder every write Plan and Apply carries; a missing source fails startup.
	t0, err := buildTier0(db, reads)
	if err != nil {
		return err
	}
	vopts, err := verifyOptions(csrc)
	if err != nil {
		return err
	}
	dirClient := directoryFacts(reads, append(vopts, client.WithTier0Builder(t0))...)
	authzr, err := rbacAuthorizer(db, dirClient)
	if err != nil {
		return err
	}
	dcs, err := client.NewDCDirectory(conns, csrc)
	if err != nil {
		return fmt.Errorf("server: DC directory: %w", err)
	}
	pinner, err := newDCPinner(dcs)
	if err != nil {
		return err
	}
	jreg := jobs.NewRegistry() // one registry for the kernel's jobs and every module's
	ok, err := buildOperation(operation.HoldsMinter, db, dirClient, authzr, reg, pinner, connectionCredentials{conns}, jreg, keys.NewStore(kekp).KeySource())
	if err != nil {
		return err
	}
	// The console authentication stack: sessions, the cookie Authenticator and the step-up check. The
	// tenant-owner writer shares its session store (it ends a changed owner's sessions).
	console, err := buildConsole(db, ok.Chainer, keys.NewStore(kekp).KeySource(), slog.Default(), withPublicURL(cfg.PublicURL))
	if err != nil {
		return err
	}
	attest, err := attestationConfig(cfg) // zero without ACTIVEDIQ_ATTEST_CLIENT_ID: no attestation route mounts (ADR-0013)
	if err != nil {
		return err
	}
	// Boot the modules. Capabilities come from the deployment profile config selects; no module
	// requires one yet. Modules build their services from these kernel ports in Register (ADR-0013); the
	// read-scope producer is made from what they contribute, so it is bound after Boot.
	deliveries, err := delivery.New(ok.Chainer)
	if err != nil {
		return err
	}
	mailEgress, err := egress.New(egressConfig(cfg))
	if err != nil {
		return fmt.Errorf("server: egress: %w", err)
	}
	warnNoBlobDir(slog.Default(), cfg.BlobDir)
	lateScopes := &rbac.LateReadScopes{}
	deps := platform.Deps{DB: db, Jobs: jreg, Audit: ok.Chainer, Authz: authzr, ReadScopes: lateScopes, BlobDir: cfg.BlobDir, PublicOrigin: cfg.PublicURL,
		StepUp: console.StepUp, Attestation: attest,
		Facts: dirClient, Keys: keys.NewStore(kekp).KeySource(), Throttle: ps, Mail: &mail.Sender{Dialer: mailEgress},
		Runner: ok.Runner, OwnerStatus: accountOwnerStatus{}, Deliveries: deliveries, Accounts: accountMail{}}
	dirSvc := directoryServices(db)
	// The connection routes: the credential binding now, the lifecycle service once the sync kernel exists.
	dirSvc.Lifecycle = &connection.LateService{}
	dirSvc.Credentials = sealed.NewConnectionRefs()
	dirSvc.Source, dirSvc.Reads = csrc, reads // the connector transport the directory module's user search reads over
	dirSvc.Roots = rootProbe
	perDCTr, err := client.NewGRPCPerDCTransport(csrc)
	if err != nil {
		return fmt.Errorf("server: per-DC transport: %w", err)
	}
	if dirSvc.PerDC, err = client.NewConnectorPerDC(conns, perDCTr, client.PerDCConfig{Describe: csrc}); err != nil {
		return fmt.Errorf("server: per-DC reader: %w", err)
	}
	contrib, _, err := bootModules(ctx, deps, caps, dirSvc, owners.Lookup)
	if err != nil {
		return fmt.Errorf("server: boot modules: %w", err)
	}
	ok.bindGate(contrib.ApprovalGate())
	if err := bindActions(reg, contrib); err != nil {
		return err
	}
	// What Fleet.Tunnel needs, around the same hub the connector source reads through. With no fleet
	// listener configured no component can attach and a directory target fails closed at the tunnel
	// (ErrNoEndpoint / UNAVAILABLE), never as empty facts. Building the deps here means a bad
	// composition stops startup, not the first dial.
	tunnelDeps, err := buildTunnelDeps(hub, db, ok.Chainer)
	if err != nil {
		return err
	}
	ownerWriter, err := buildOwnerAssignments(db, ok.Chainer, console.Sessions)
	if err != nil {
		return err
	}
	firstOwner, err := newFirstOwners(db, ok.Chainer, ownerWriter)
	if err != nil {
		return err
	}
	var tags []apihost.TagHandlers
	// The SIEM destination routes (siem.destination.manage). The audit chainer is the store's sink.
	forwarder, err := syslog.NewForwarder(db, mailEgress)
	if err != nil {
		return err
	}
	forward := &siemForward{sinks: forwarder.Resolve}
	siem, err := syslog.NewStore(db, ok.Chainer, forward.schedule)
	if err != nil {
		return err
	}
	tags = append(tags, syslog.Handlers{Store: siem}.Bind())
	// The admin audit read (audit.read, T-2300): a typed search of the chain that records itself.
	tags = append(tags, auditread.Handlers{DB: db, Sink: ok.Chainer}.Bind())
	// The tenant owners' security alerts (M2b S3).
	tags = append(tags, securityalerts.Handlers{DB: db, Runner: ok.Runner, StepUp: console.StepUp}.Bind())
	// The anonymous liveness and readiness probes (AN-1). Readiness is the store answering.
	healthH := newHealth(db, slog.Default())
	tags = append(tags, healthapi.Bind(healthH))
	// First-run setup (TM-TB16-T7, AN-4): an unclaimed install holds a one-time secret the installing
	// administrator reads from the setup directory; the claim route consumes it. Needs the TLS directory.
	setupTags, err := buildSetup(cfg, time.Now, firstOwner)
	if err != nil {
		return err
	}
	tags = append(tags, setupTags...)
	// directory.users.search: the connection registry for the active connection and its service-account
	// gate, the connector source for the ScopedSearch RPC (over the tunnel the connector dialled).
	// The read-scope producer search and reports share (T-0916): rbac.ReadScopes over the authorizer and
	// the EP-6 evaluators the booted modules contributed.
	readScopes, err := buildReadScopes(authzr, contrib)
	if err != nil {
		return err
	}
	if err := lateScopes.Bind(readScopes); err != nil {
		return err
	}
	// The job kinds the modules contributed (EP-5) run on this registry; their seeds follow the tenant.
	cjobs, err := jobcontrib.All(contrib)
	if err != nil {
		return err
	}
	for _, j := range cjobs {
		if err := jreg.Register(j.Kind); err != nil {
			return fmt.Errorf("server: module job kind %s: %w", j.Kind.Name, err)
		}
	}
	// The sign-in plane: AN-8 for a local account, then AN-10 (TOTP, and WebAuthn when the public URL is
	// set), which is the only way a console session is created.
	tags = append(tags, console.Tags())
	cat := permissionCatalogue(contrib)
	// Routes modules registered through Registrar.API are mounted alongside the hand-built ones
	// until each builder moves into its module (ADR-0013 decision 3).
	tags = append(tags, contrib.API()...)
	if err := checkCatalogue(cat); err != nil {
		return err
	}
	// The policy signer and the keyset maintenance kind, over the tenant DEK source the console uses.
	// The Addc service (T-0600) is handed these.
	fleet, err := buildAgentFleet(db, ok.Chainer, keys.NewStore(kekp).KeySource(), jreg)
	if err != nil {
		return err
	}
	_ = fleet // handed to the Addc service (T-0600)
	if err := registerScopeClasses(contrib, cat); err != nil {
		return err
	}
	api, err := buildAPIPortsExtra(cfg, cat, console.ports(lim, authzr, cat), healthProbes(healthH, slog.Default()), tags...)
	if err != nil {
		return err
	}
	// Modules and platform packages contribute job kinds to this registry (created above); the worker runs it.
	// The directory sync (T-1192): sync.full over the engine, and the supervisor that queues it. Its
	// activation hook goes to the connection service, after the activator's grant, so a newly active
	// connection is read at once and its activator can see it.
	holder := cfg.InstanceID
	if holder == "" {
		holder = nodeHolder()
	}
	syncEvery := cfg.SyncInterval
	if syncEvery == 0 {
		syncEvery = config.DefaultSyncInterval
	}
	syncKernel, err := buildSync(db, conns, csrc, jreg, holder, syncEvery, 0)
	if err != nil {
		return err
	}
	grant, err := newActivationGrant(authzr, ok.Chainer, slog.Default())
	if err != nil {
		return err
	}
	connKernel, err := buildConnections(db, ok.Chainer, dirClient, jreg,
		connection.WithActivationHook(connection.ActivationHooks{grant, syncKernel.Jobs}))
	if err != nil {
		return err
	}
	dirSvc.Lifecycle.Bind(connKernel.Service)
	// The tenant, its data key and its audit genesis exist before anything listens or the worker claims.
	tid, err := bootstrapTenant(ctx, cfg, db, ok.Chainer, kekp, jreg, forward)
	if err != nil {
		return err
	}
	// Destinations configured before this start (M2b S5): their forwarding is scheduled for every tenant.
	if err := provision.EachTenant(ctx, db, siem.ScheduleExisting); err != nil {
		return fmt.Errorf("server: schedule audit forwarding: %w", err)
	}
	// The fleet Enroller (T-0716): the console's key source, the alert queue and the install's tenant.
	// A key source that cannot serve the tenant stops startup here.
	alerter, err := newQueueAlerter(db, ok.Chainer, slog.Default())
	if err != nil {
		return err
	}
	apiPorts := console.ports(lim, authzr, cat)
	enroller, err := buildEnroller(ctx, fleetEnrollerDeps{DB: db, Audit: ok.Chainer, Keys: keys.NewStore(kekp).KeySource(),
		Authz: apiPorts.Authz, StepUp: apiPorts.StepUp, Alerts: alerter}, tid)
	if err != nil {
		return err
	}
	actx, acancel := context.WithCancel(ctx)
	defer func() { acancel(); alerter.Wait() }()
	go alerter.Run(actx)
	// The fleet listener (T-0717): off unless configured; a configuration it cannot serve stops startup.
	fleetLn, err := startFleet(actx, cfg, fleetListenerDeps{DB: db, Chainer: ok.Chainer, KEK: kekp, Enroller: enroller,
		Tunnel: tunnelDeps, Alerts: alerter})
	if err != nil {
		return err
	}
	defer fleetLn.close()
	firstOwner.SetTenant(tid) // the claim route can now create the first owner
	console.SetTenant(tid)    // and the sign-in plane knows whose accounts it checks
	// Dead AN-8 throttle rows are purged on a cadence so one-off submitted names cannot grow the table (T-0868).
	if err := startThrottlePurge(ctx, db, jreg, console.Local, tid); err != nil {
		return err
	}
	// The connection check cadence also recovers runs stranded in verifying, so it cannot wait for an activation.
	if err := startConnectionChecks(ctx, db, connKernel, tid); err != nil {
		return err
	}
	// The sync_cycles retention window (T-1304, DM-26 I4), daily for the install tenant, next to sync.full.
	if err := startSyncRetention(ctx, db, jreg, tid); err != nil {
		return err
	}
	// Mail: the AN-8 owner alert and the notify.dispatch job (T-1875). The SMTP sender dials through the
	// egress client; the alert's Renderer needs the tenant, so this comes after the tenant exists.
	notifyEgress, err := egress.New(egressConfig(cfg))
	if err != nil {
		return fmt.Errorf("server: notify egress: %w", err)
	}
	moduleMail, err := mailcontrib.All(contrib)
	if err != nil {
		return err
	}
	notifyJobs, err := buildNotify(ctx, db, ok.Chainer, jreg, notifyEgress, moduleMail, cfg.PublicURL, tid, keys.NewStore(kekp).KeySource(), dispatchjob.Config{})
	if err != nil {
		return err
	}
	// Module job seeds (such as the report retention cadence) run for the install tenant, like the throttle purge.
	if err := seedModuleJobs(ctx, db, contrib, tid); err != nil {
		return err
	}
	// The operation sweep for every tenant the database holds, not only the install tenant: a tenant made
	// by the offline command is seeded there too, this covers one made by an older build.
	if err := provision.EachTenant(ctx, db, seedOperationSweep(jreg, operation.DefaultSweepEvery)); err != nil {
		return fmt.Errorf("server: seed operation sweep: %w", err)
	}
	// notify.dispatch for every tenant: each tenant's security alerts are mailed from its own Deliveries.
	if err := provision.EachTenant(ctx, db, notifyJobs.Schedule); err != nil {
		return fmt.Errorf("server: schedule notify dispatch: %w", err)
	}
	// Lab builds only (T-0684): create and activate the lab connections through the real activation path.
	if err := labSeed(ctx, conns, connKernel.Service, tid); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.APIAddr)
	if err != nil {
		return fmt.Errorf("server: api listen: %w", err)
	}
	srv := newAPIServer(cfg.APIAddr, api, id.TLSConfig())
	serveErr := make(chan error, 1)
	// ServeTLS with the certificate held in srv.TLSConfig: the listener never speaks plaintext.
	go func() { serveErr <- srv.ServeTLS(ln, "", "") }()
	slog.Info("server: api listening (TLS)", "addr", ln.Addr().String(), "tls_cert_sha256", id.Fingerprint)

	ops, err := startOps(cfg, id.TLSConfig())
	if err != nil {
		_ = srv.Close()
		return err
	}

	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workerErr := make(chan error, 1)
	go func() {
		// The schedule tick (T-1877) fires stored DM-44 schedules for the install tenant.
		ticker := &jobs.ScheduleTick{
			Schedules: jobs.NewSchedules(jreg, nil),
			Tenants:   func(context.Context) ([]tenant.ID, error) { return []tenant.ID{tid}, nil },
		}
		workerErr <- runWorker(wctx, db, jreg, jobs.WorkerConfig{Holder: holder, ShutdownGrace: cfg.ShutdownGrace, Schedules: ticker})
	}()
	// Queue the directory sync for every active AD connection now and on the interval.
	supDone := make(chan struct{})
	go func() { defer close(supDone); syncKernel.Supervisor.run(wctx, tid) }()
	// And a feed pass every cadence interval (T-1199), the first chained after the full read.
	incDone := make(chan struct{})
	go func() { defer close(incDone); syncKernel.Supervisor.runIncremental(wctx, tid) }()

	var firstErr error
	select {
	case firstErr = <-workerErr:
		workerErr = nil
	case err := <-serveErr:
		firstErr = fmt.Errorf("server: api listener: %w", err)
		serveErr = nil
	case err := <-ops.err():
		firstErr = fmt.Errorf("server: ops listener: %w", err)
	case err := <-fleetLn.err():
		firstErr = fmt.Errorf("server: fleet listener: %w", err)
	}
	cancel()
	fleetLn.close()
	<-supDone
	<-incDone
	// The listener stops accepting and in-flight requests get the shutdown grace.
	sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownGrace)
	defer scancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
		if firstErr == nil {
			firstErr = fmt.Errorf("server: api shutdown: %w", err)
		}
	}
	if serveErr != nil {
		<-serveErr
	}
	if err := ops.shutdown(sctx); err != nil && firstErr == nil {
		firstErr = err
	}
	if workerErr != nil {
		if err := <-workerErr; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// apiIdentity validates the listen address against the TLS configuration and loads or generates the
// per-install certificate.
func apiIdentity(cfg config.Config, kc KEKConfig, now time.Time) (apitls.Identity, error) {
	id, _, err := apiIdentityProvider(cfg, kc, now)
	return id, err
}

// apiIdentityProvider is apiIdentity that also returns the unlocked KEK provider, so the keystore is opened
// (and its passphrase stretched) once per boot and the same provider serves the tenant DEK source.
func apiIdentityProvider(cfg config.Config, kc KEKConfig, now time.Time) (apitls.Identity, keys.Provider, error) {
	if err := cfg.ValidateAPIListen(); err != nil {
		return apitls.Identity{}, nil, fmt.Errorf("server: %w", err)
	}
	// The KEK provider is unlocked first and any failure (no keystore, wrong passphrase, corrupt file) stops
	// startup: there is no fallback to an unsealed key and nothing is generated here.
	if err := kc.checkPlacement(cfg.APITLSDir); err != nil {
		return apitls.Identity{}, nil, fmt.Errorf("server: %w", err)
	}
	p, err := platformKeyProvider(kc)
	if err != nil {
		return apitls.Identity{}, nil, fmt.Errorf("server: key provider: %w", err)
	}
	id, err := apitls.LoadOrGenerateSealed(cfg.APITLSDir, cfg.APIAddr, now, p)
	if err != nil {
		return apitls.Identity{}, nil, fmt.Errorf("server: api tls: %w", err)
	}
	return id, p, nil
}

// buildAPIPorts makes the API handler over the given ports: Run mounts the console stack's.
func buildAPIPorts(cfg config.Config, cat apihost.Permissions, ports apihost.Ports, tags ...apihost.TagHandlers) (http.Handler, error) {
	return buildAPIPortsExtra(cfg, cat, ports, nil, tags...)
}

// buildAPIPortsExtra is buildAPIPorts plus router options, the routes outside the document (nonApiRoutes).
func buildAPIPortsExtra(cfg config.Config, cat apihost.Permissions, ports apihost.Ports, extra []apihost.Option, tags ...apihost.TagHandlers) (http.Handler, error) {
	policy, err := apihost.LoadPolicy()
	if err != nil {
		return nil, fmt.Errorf("server: api policy: %w", err)
	}
	return buildAPIPortsWith(cfg, policy, cat, ports, extra, tags...)
}

func buildAPIPortsWith(cfg config.Config, policy apihost.Policy, cat apihost.Permissions, ports apihost.Ports, extra []apihost.Option, tags ...apihost.TagHandlers) (http.Handler, error) {
	doc, err := apihost.LoadDocument()
	if err != nil {
		return nil, fmt.Errorf("server: api contract: %w", err)
	}
	opts := append([]apihost.Option{apihost.WithBodyBudget(cfg.APIBodyBudget), apihost.WithTrustedProxies(cfg.TrustedProxies), apihost.WithConsole(webui.Console())}, extra...)
	s, err := apihost.Build(doc, tags, policy, cat, ports, opts...)
	if err != nil {
		return nil, fmt.Errorf("server: build api: %w", err)
	}
	return s, nil
}

// runWorker builds the worker and runs it until ctx ends. An invalid holder or setting fails here,
// before anything is claimed.
func runWorker(ctx context.Context, db *store.DB, reg *jobs.Registry, wcfg jobs.WorkerConfig) error {
	w, err := jobs.NewWorker(db, reg, wcfg)
	if err != nil {
		return fmt.Errorf("server: job worker: %w", err)
	}
	slog.Info("server: job worker started")
	if err := w.Run(ctx); err != nil {
		slog.Error("server: job worker did not drain; unfinished claims are left for the next process to rescue", "err", err)
		return fmt.Errorf("server: job worker: %w", err)
	}
	slog.Info("server: job worker stopped")
	return nil
}

// directoryServices builds the directory services handed to every module: the connection registry,
// the only writer of connections, backed by the store.
func directoryServices(db *store.DB) directory.Services {
	return directory.Services{Connection: connection.NewRegistry(db), Inventory: inventory.NewReader(db, nil)}
}

// inventoryOwner is the owner key of the datasets internal/directory/inventory exports (row B3).
const inventoryOwner = "inventory"

// bootReport is boot plus the EP-8 report host. The host is created first so every module receives it
// as Deps.Report, boots the modules (which checks the tables of the datasets they register), adds
// those datasets under their module's owner key and seals the host. Datasets that directory packages
// export (inventory.Datasets(), row B3) are added to the host here too, under their package's key,
// before the modules boot, and are checked by the same function.
func bootReport(ctx context.Context, enabled capability.Set, dir directory.Services, ownerOf report.TableOwners) (*module.Contributions, *report.Host, error) {
	return bootModules(ctx, platform.Deps{}, enabled, dir, ownerOf)
}

// bootModules is bootReport with the kernel ports the modules build their services from (ADR-0013).
// After the host is sealed it runs the modules' ready hooks, which need the sealed datasets (the report
// library resolves its definitions over them); a failing hook stops start-up.
func bootModules(ctx context.Context, deps platform.Deps, enabled capability.Set, dir directory.Services, ownerOf report.TableOwners) (*module.Contributions, *report.Host, error) {
	host := report.NewHost(ownerOf)
	if err := host.Add(inventoryOwner, inventory.Datasets()...); err != nil {
		return nil, nil, fmt.Errorf("server: report datasets: %w", err)
	}
	deps.Report = host
	c, err := module.Boot(ctx, generatedModules(deps, dir), enabled, module.WithTableOwners(ownerOf), module.WithKernelPermissions(kernelPermissions()))
	if err != nil {
		return nil, nil, err
	}
	for _, s := range c.Datasets() {
		if err := host.Add(s.Owner, s.Datasets...); err != nil {
			return nil, nil, fmt.Errorf("server: report datasets: %w", err)
		}
	}
	host.Seal()
	if err := c.Ready(ctx); err != nil {
		return nil, nil, err
	}
	return c, host, nil
}

// attestationConfig turns the install's attestation settings into the kernel value modules read. With no
// app registration it is zero and the connections module mounts no attestation route; with one, the public
// URL must be a valid origin (the redirect URI is built on it).
func attestationConfig(cfg config.Config) (platform.Attestation, error) {
	if cfg.AttestClientID == "" {
		return platform.Attestation{}, nil
	}
	po, err := config.ParsePublicURL(cfg.PublicURL)
	if err != nil {
		return platform.Attestation{}, fmt.Errorf("server: attestation redirect URI: %w", err)
	}
	return platform.Attestation{ClientID: cfg.AttestClientID, Origin: po.Origin}, nil
}

// seedModuleJobs runs each contributed job's Seed for the install tenant, in that tenant's transaction.
// The seeds are idempotent (keyed enqueues), so running them on every boot or on several nodes leaves one
// cadence. A module starts no goroutine of its own.
func seedModuleJobs(ctx context.Context, db *store.DB, c *module.Contributions, tid tenant.ID) error {
	cjobs, err := jobcontrib.All(c)
	if err != nil {
		return err
	}
	for _, j := range cjobs {
		if j.Seed == nil {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, time.Minute)
		err := db.WithTenant(sctx, tid, func(ctx context.Context, tx store.Tx) error { return j.Seed(ctx, tx, tid) })
		cancel()
		if err != nil {
			return fmt.Errorf("server: seed job %s: %w", j.Kind.Name, err)
		}
	}
	return nil
}
