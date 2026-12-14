package server

// M2a-F3 S2: activation grants the activator, and only the activator, the console roles on the new
// connection's naming context, in the activation transaction, through the real rbac and sync kernels.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type grantSink struct {
	evs  []audit.Event
	fail audit.Kind
}

func (s *grantSink) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	if ev.Kind == s.fail {
		return errors.New("sink refused")
	}
	if ev.Kind == kindActivationGrant { // the real chainer refuses an invalid event
		if err := ev.Validate(); err != nil {
			return err
		}
	}
	s.evs = append(s.evs, ev)
	return nil
}

func (s *grantSink) AppendPlatform(ctx context.Context, tx store.Tx, ev audit.Event) error {
	return s.Append(ctx, tx, ev)
}

// rootFacts answers the ancestry read of a naming-context root: it hangs directly under its connection.
type rootFacts struct{}

func (rootFacts) Facts(_ context.Context, _ authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	return authority.Facts{Exists: true, AncestorsComplete: true, Ancestors: []string{q.Target.Connection}}, nil
}

type grantEnv struct {
	d      *storetest.Database
	db     *store.DB
	ten    tenant.ID
	reg    *connection.Registry
	grants *rbac.Grants
	hooks  connection.ActivationHooks
	sync   *syncKernel
	svc    *connection.Service
	conn   connection.Connection
	sink   *grantSink
	log    *bytes.Buffer
	// owner is a personal tenant-owner; other holds nothing.
	owner, other string
}

// newGrantEnv composes the activation hook as server.go does, over a connector that passes every check
// (or over verify, when given).
func newGrantEnv(t *testing.T, s *storetest.Server, verify connection.ConnectorClient) *grantEnv {
	t.Helper()
	ctx := context.Background()
	d := s.NewMigratedDatabase(t)
	db, ten, _ := hardeningOn(t, d, 0)
	e := &grantEnv{d: d, db: db, ten: ten, reg: connection.NewRegistry(db), sink: &grantSink{}, log: &bytes.Buffer{}}
	src := fixedConnectorSource{&passingConnector{}}
	if verify == nil {
		vopts, err := verifyOptions(src)
		if err != nil {
			t.Fatal(err)
		}
		verify = client.New(vopts...)
	}
	var err error
	if e.sync, err = buildSync(db, e.reg, src, jobs.NewRegistry(), "node-1", time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	az, err := rbacAuthorizer(db, rootFacts{})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := newActivationGrant(az, e.sink, slog.New(slog.NewTextHandler(e.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e.grants, e.hooks = grant.grants, connection.ActivationHooks{grant, e.sync.Jobs}
	if e.svc, err = connection.NewService(e.reg, verify, e.sink, connection.WithActivationHook(e.hooks)); err != nil {
		t.Fatal(err)
	}
	sessions, err := authn.New(authn.Config{DB: db, Audit: nopSink{}})
	if err != nil {
		t.Fatal(err)
	}
	ownerWriter, err := buildOwnerAssignments(db, nopSink{}, sessions)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := authn.NewAccounts(db, sessions, rbac.Owners{})
	if err != nil {
		t.Fatal(err)
	}
	account := func(name string, owner bool) string {
		var id string
		if err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
			a, err := authn.CreateIn(ctx, tx, authn.NewAccount{Tenant: ten, Kind: authn.KindLocal, DisplayName: name, Email: name + "@example.com", CreatedBy: "system"})
			if err != nil {
				return err
			}
			id = a.ID
			if err := rbac.SeedBuiltIns(ctx, tx, ten); err != nil {
				return err
			}
			if owner {
				_, err = ownerWriter.GrantIn(ctx, tx, ten, id, cliActor)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := accounts.SetState(ctx, ten, id, authn.AccountActive, cliActor); err != nil {
			t.Fatal(err)
		}
		return id
	}
	e.owner, e.other = account("owner", true), account("other", false)
	if e.conn, err = e.reg.Create(ctx, ten, connection.New{Kind: connection.KindADForest, DisplayName: "ad", CredentialID: bkCred, Transport: connection.TransportLDAPS}); err != nil {
		t.Fatal(err)
	}
	return e
}

func person(id string) authority.Chain {
	return authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(id), Kind: authority.Human}}
}

// rootsOf lists "role kind guid" of every assignment root on the connection held by account ("" is anyone).
func (e *grantEnv) rootsOf(t *testing.T, account string) []string {
	t.Helper()
	var out []string
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT ro.role_name || ' ' || r.root_kind || ' ' || r.root_guid::text
FROM public.authz_assignment_roots r
JOIN public.authz_assignments a ON a.tenant_id = r.tenant_id AND a.id = r.assignment_id
JOIN public.authz_roles ro ON ro.tenant_id = a.tenant_id AND ro.id = a.role_id
WHERE r.connection_id = $1::uuid AND ($2 = '' OR a.account_id::text = $2) ORDER BY 1`, string(e.conn.ID), account)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// syncQueued reports whether the first read is already queued: a second enqueue is then a duplicate.
func (e *grantEnv) syncQueued(t *testing.T) bool {
	t.Helper()
	var dup bool
	undo := errors.New("undo")
	err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		q, err := e.sync.Jobs.Enqueue(ctx, tx, e.ten, e.conn.ID)
		if err != nil {
			return err
		}
		dup = q.Duplicate
		return undo
	})
	if !errors.Is(err, undo) {
		t.Fatal(err)
	}
	return dup
}

func (e *grantEnv) assertGranted(t *testing.T, account string, c connection.Connection) {
	t.Helper()
	tail := " naming_context " + string(c.DirectoryIdentity)
	want := directoryReaderRole + tail + "," + reportRunnerRole + tail
	if got := strings.Join(e.rootsOf(t, account), ","); got != want {
		t.Fatalf("activator's roots = %q, want %q", got, want)
	}
	if all := e.rootsOf(t, ""); len(all) != len(consoleRoles) {
		t.Fatalf("assignments on the connection = %v, want only the activator's", all)
	}
	n := 0
	for _, ev := range e.sink.evs {
		if ev.Kind == kindActivationGrant && string(ev.Actor.Requester.ID) == account {
			n++
		}
	}
	if n != len(consoleRoles) {
		t.Fatalf("grant audit events = %d, want %d", n, len(consoleRoles))
	}
}

func (e *grantEnv) assertNothing(t *testing.T) {
	t.Helper()
	c, err := e.reg.Get(context.Background(), e.ten, e.conn.ID)
	if err != nil || c.State != connection.StateDraft {
		t.Fatalf("connection = %v, %v, want a draft", c.State, err)
	}
	if got := e.rootsOf(t, ""); len(got) != 0 {
		t.Fatalf("a refused activation left grants: %v", got)
	}
	if e.syncQueued(t) {
		t.Fatal("a refused activation queued a sync")
	}
}

func TestHumanActivationGrants(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newGrantEnv(t, s, nil)
		out, err := e.svc.Activate(context.Background(), e.ten, e.conn.ID, person(e.owner))
		if err != nil {
			t.Fatal(err)
		}
		e.assertGranted(t, e.owner, out.Connection)
		if got := e.rootsOf(t, e.other); len(got) != 0 { // TestOtherAdminNotGranted
			t.Fatalf("a second admin was granted: %v", got)
		}
		if !e.syncQueued(t) { // TestActivationStillEnqueuesSync
			t.Fatal("no sync queued")
		}
	})
}

// An admin who is not an owner but already holds the permissions over the root may activate.
func TestActivationGrantsActivator(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		e := newGrantEnv(t, s, nil)
		run, err := e.svc.Verify(ctx, e.ten, e.conn.ID, connection.KindOnboarding, person(e.other))
		if err != nil {
			t.Fatal(err)
		}
		root := rbac.Root{Kind: rbac.NamingContext, Connection: string(e.conn.ID), GUID: string(run.Verification.ObservedIdentity)}
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error {
			const held = "99999999-9999-4999-8999-999999999999"
			if err := e.grants.CreateRole(ctx, tx, person(e.owner), held, "held-before", rbac.Tier2, []authz.Permission{"directory.read", "reports.run"}); err != nil {
				return err
			}
			return e.grants.Grant(ctx, tx, person(e.owner), rbac.GrantInput{ID: "88888888-8888-4888-8888-888888888888", RoleID: held,
				Subject: rbac.SubjectRef{Kind: rbac.SubjectAccount, Account: e.other}, Roots: []rbac.Root{root}})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Activate(ctx, e.ten, e.conn.ID, person(e.other)); err != nil {
			t.Fatal(err)
		}
		if got := e.rootsOf(t, e.other); len(got) != 1+len(consoleRoles) {
			t.Fatalf("roots = %v", got)
		}
		if got := e.rootsOf(t, e.owner); len(got) != 0 {
			t.Fatalf("the owner was granted: %v", got)
		}
	})
}

func TestActivationRefusedWhenActivatorCannotGrant(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newGrantEnv(t, s, nil)
		_, err := e.svc.Activate(context.Background(), e.ten, e.conn.ID, person(e.other))
		var denied *connection.ActivationDeniedError
		if !errors.As(err, &denied) || denied.Privilege != "directory.read" {
			t.Fatalf("Activate = %v, want a denial naming directory.read", err)
		}
		e.assertNothing(t)
	})
}

// The second role's audit append fails: the first role's grant and the activation roll back with it.
func TestActivationGrantFailureRollsBack(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newGrantEnv(t, s, nil)
		e.sink.fail = kindActivationGrant
		if _, err := e.svc.Activate(context.Background(), e.ten, e.conn.ID, person(e.owner)); err == nil {
			t.Fatal("activation succeeded without its grant")
		}
		e.assertNothing(t)
	})
}

// Someone added a permission to the console role: activation hands out nothing rather than more.
func TestActivationRefusesWidenedRole(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		e := newGrantEnv(t, s, nil)
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error {
			return e.grants.CreateRole(ctx, tx, person(e.owner), roleID(directoryReaderRole, e.ten), directoryReaderRole, rbac.Tier2,
				[]authz.Permission{"directory.read", "reports.run"})
		}); err != nil {
			t.Fatal(err)
		}
		_, err := e.svc.Activate(ctx, e.ten, e.conn.ID, person(e.owner))
		var role *connection.ActivationRoleError
		if !errors.As(err, &role) || role.Role != directoryReaderRole {
			t.Fatalf("Activate = %v, want a role refusal", err)
		}
		e.assertNothing(t)
	})
}

// The lab bootstrap activates as the system: no grant, a log line, and the activation stands.
func TestLabActivationStillSucceeds(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newGrantEnv(t, s, nil)
		system := authority.Chain{Requester: authority.Principal{ID: "lab-bootstrap", Kind: authority.System}}
		out, err := e.svc.Activate(context.Background(), e.ten, e.conn.ID, system)
		if err != nil || out.Connection.State != connection.StateActive {
			t.Fatalf("Activate = %v, %v", out.Connection.State, err)
		}
		if got := e.rootsOf(t, ""); len(got) != 0 {
			t.Fatalf("a system activation granted: %v", got)
		}
		if !strings.Contains(e.log.String(), "activation grant skipped") || !strings.Contains(e.log.String(), string(e.conn.ID)) {
			t.Fatalf("log = %q", e.log.String())
		}
		if !e.syncQueued(t) {
			t.Fatal("no sync queued")
		}
	})
}

type fixedResult struct{ res connection.VerifyResult }

func (f fixedResult) VerifyConnection(context.Context, connection.VerifyRequest) (connection.VerifyResult, error) {
	return f.res, nil
}

// overrideOnly permits every actor the override: the grant's own check is what is under test.
type overrideOnly struct{}

func (overrideOnly) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}

func (overrideOnly) Authorize(context.Context, authority.Chain, authz.Permission, authority.TargetRef, authority.Facts) error {
	return nil
}

func TestOverrideActivationGrantsAndSyncs(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		const forestRoot = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
		e := newGrantEnv(t, s, fixedResult{connection.VerifyResult{DirectoryIdentity: forestRoot, CheckListVersion: 1, Verdict: connection.VerdictRefused,
			Outcomes: map[connection.Check]connection.Outcome{"V5": connection.OutcomePass, "V7": connection.OutcomeFail, "V8": connection.OutcomePass},
			Findings: []connection.Finding{{Check: "V7", Code: "over.tier0_group", Kind: connection.FindingExcessiveRight, Severity: connection.SeverityBlock, Fingerprint: strings.Repeat("a", 64)}}}})
		refused, err := e.svc.Activate(ctx, e.ten, e.conn.ID, person(e.owner))
		if !errors.Is(err, connection.ErrActivationRefused) {
			t.Fatalf("setup activation: %v", err)
		}
		late := &connection.LateService{}
		late.Bind(e.svc)
		// The Action as the module registers it, so the hook it was wired with is the one under test.
		contrib, _, err := bootReport(ctx, capability.NewSet(capability.DirectoryAD), directory.Services{Connection: e.reg, Lifecycle: late}, owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		const override = operation.ActionID("connections.tier0_override.acknowledge")
		i := slices.IndexFunc(contrib.Actions(), func(a operation.Action) bool { return a.Describe().ID == override })
		if i < 0 {
			t.Fatal("the override Action is not registered")
		}
		act := contrib.Actions()[i]
		areg, err := operation.NewRegistry(act)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: e.sink, PlatformAudit: e.sink, Authz: overrideOnly{}, Registry: areg})
		if err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(map[string]string{"connection_id": string(e.conn.ID), "verification_id": string(refused.Verification.ID),
			"acknowledgement": "activeDIQ will be Tier 0 in this forest"})
		run := func(who string) error {
			_, err := runner.RunStore(ctx, operation.Request{Tenant: e.ten, Actor: person(who), Action: override, Input: in,
				Operation: step.OperationID("op-" + who), FreshStepUp: true})
			return err
		}
		// An admin who cannot grant: the override rolls back with the refused grant.
		if err := run(e.other); !errors.Is(err, operation.ErrDenied) {
			t.Fatalf("override without the privilege = %v", err)
		}
		e.assertNothing(t)
		if err := run(e.owner); err != nil {
			t.Fatal(err)
		}
		c, err := e.reg.Get(ctx, e.ten, e.conn.ID)
		if err != nil || c.State != connection.StateActive {
			t.Fatalf("after the override: %v %v", c.State, err)
		}
		e.assertGranted(t, e.owner, c)
		if !e.syncQueued(t) {
			t.Fatal("the override queued no sync")
		}
	})
}
