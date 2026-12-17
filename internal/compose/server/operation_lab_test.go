//go:build lab

package server

import (
	"context"
	"errors"
	"fmt"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	adprov "github.com/skenzeriq/activediq/internal/connector/provider/ad"
	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/labadmin"
	"github.com/skenzeriq/activediq/internal/connector/read"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// T-0421 on Samba: `make lab-up && go test -tags lab ./internal/compose/server -run TestLabRule5`.
// TM-D19 rule 5 end to end: a real Postgres, the real operation runner, the real rbac authorizer with
// the backing-object guard and root resolver, the real client.ConnectorReads / ConnectorFacts, and a
// real read handler over a real LDAPS session to the lab DC. Only the gRPC hop is in-process.
// Samba proves the LDAP reads and the DSA pin; a second DC (two replicas of one NC) is a Windows-lab case.

const labDom = "DC=lab,DC=activediq,DC=test"

// readRec is one read the facts reader made: which object, whether it carried a DSA pin, and the
// DC (DSA GUID) whose header answered.
type readRec struct {
	Object   string
	Pinned   bool
	PinDSA   string
	ServedBy string
}

// recTransport is an in-process client.ReadTransport over the connector's read.Handler. It records
// every read and adds nothing to the request: client.ConnectorReads sends the DirectoryIdentity itself.
type recTransport struct {
	h  *read.Handler
	mu sync.Mutex
	rs []readRec
}

type replay struct {
	ms []*connectorv1.ReadResponse
}

func (r *replay) Recv() (*connectorv1.ReadResponse, error) {
	if len(r.ms) == 0 {
		return nil, ioEOF
	}
	m := r.ms[0]
	r.ms = r.ms[1:]
	return m, nil
}

type collect struct{ ms []*connectorv1.ReadResponse }

func (c *collect) Send(m *connectorv1.ReadResponse) error { c.ms = append(c.ms, m); return nil }

func (t *recTransport) Read(ctx context.Context, req *connectorv1.ReadRequest) (client.ReadStream, error) {
	c := &collect{}
	rec := readRec{Object: uuidText(req.GetGuid().GetValue())}
	if p := req.GetDc().GetPinnedDsaGuid().GetValue(); len(p) != 0 {
		rec.Pinned, rec.PinDSA = true, uuidText(p)
	}
	err := t.h.Read(ctx, req, c)
	for _, m := range c.ms {
		if h := m.GetHeader(); h != nil {
			rec.ServedBy = uuidText(h.GetObserved().GetDc().GetDsaGuid().GetValue())
		}
	}
	t.mu.Lock()
	t.rs = append(t.rs, rec)
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &replay{ms: c.ms}, nil
}

func (t *recTransport) take() []readRec {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.rs
	t.rs = nil
	return out
}

func uuidText(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// labDCs lists the lab DC (the one the session is bound to) as the only writable DC; the production
// pinner (dcPinner) turns it into the pin.
type labDCs struct{ dsa string }

func (l labDCs) WritableDCs(context.Context, string, authority.NamingContextID) ([]client.WritableDC, error) {
	return []client.WritableDC{{Host: "localhost", DSAGUID: l.dsa}}, nil
}

type labSettings struct{}

func (labSettings) ApprovalForIrreversible(context.Context) (bool, error) { return false, nil }

type resetIn struct{ GUID string }
type resetPayload struct{}
type resetOut struct{}

// resetAction is a stand-in for the objects.user.reset_password Action, which has no product
// implementation yet: the permission, the AD target and the planned NC are what rule 5 sees. It never
// writes (the lab user is not modified); the test is about the decision, not the write.
func resetAction(t *testing.T, conn, nc string) operation.Action {
	t.Helper()
	a, err := operation.Define(operation.Typed[resetIn, resetPayload, resetOut]{
		Descriptor: operation.Descriptor{ID: "objects.user.reset_password", Version: 1, Permission: "objects.user.reset_password", ScopeClass: authz.ScopeTenant,
			Input: "#/components/schemas/ResetPassword", Target: operation.TargetAD, Reversibility: operation.Irreversible, AuditKind: "directory.user.password_reset"},
		Addressed: func(in resetIn) []operation.AddressedRef {
			return []operation.AddressedRef{{Ref: authority.TargetRef{Connection: conn, GUID: in.GUID, Class: "user", NC: authority.NamingContextID(nc)}}}
		},
		Plan: func(_ context.Context, _ operation.PlanContext, in resetIn) ([]operation.TypedStep[resetPayload], error) {
			return []operation.TypedStep[resetPayload]{{Plan: operation.StepPlan{
				Target: authority.TargetRef{Connection: conn, GUID: in.GUID, Class: "user", NC: authority.NamingContextID(nc)},
				Kind:   "ldap.modify", Reversibility: operation.Irreversible, Credential: true,
				Diff: []operation.Change{{Attribute: "unicodePwd", Secret: true}}}}}, nil
		},
		Apply: func(context.Context, step.Step, operation.TypedStep[resetPayload]) (resetOut, error) {
			return resetOut{}, nil
		},
		Verify: func(context.Context, step.Step, operation.TypedStep[resetPayload], resetOut) (operation.Verdict, error) {
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[resetPayload], resetOut) (resetIn, error) {
			return resetIn{}, operation.ErrIrreversible
		},
		Observe: func(context.Context, authority.Pins, operation.TypedStep[resetPayload], time.Time) (operation.Observation, error) {
			return operation.ObservedBefore, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// labRig is one tenant's product wiring over the lab: the objects it made, the recording transport and
// the authorizer and runner built the way the composition root builds them.
type labRig struct {
	e                         *bkEnv
	ctx                       context.Context
	tr                        *recTransport
	rd                        client.Reads
	az                        operation.Authorizer
	runner                    *operation.Runner
	cp                        *audit.Checkpointer
	dsa, nc, site             string
	broad, kid, plain, backer string
	helpdsk                   string
	admin                     *labadmin.Admin
	plainDN                   string
	sess                      *ad.Session
	prov                      *adprov.ADProvider
	conns                     *connection.Registry
	jr                        *jobs.Registry
	le                        *testlab.Env
}

// labParts is what a rig variant's action builder sees of the rig being built.
type labParts struct {
	conn, nc string
	sess     *ad.Session
	prov     *adprov.ADProvider
	reads    client.Reads
}

func newLabRig(t *testing.T, s *storetest.Server) *labRig { return newLabRigWith(t, s, nil) }

// newLabRigWith builds the rig; actions, when set, replaces the stand-in reset Action with the real ones.
func newLabRigWith(t *testing.T, s *storetest.Server, actions func(*testing.T, labParts) []operation.Action) *labRig {
	t.Helper()
	{
		le := testlab.Load(t)
		e := bkSetup(t, s)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		t.Cleanup(cancel)

		// --- the lab: an admin connection for fixtures, a service session for the connector.
		admin := labadmin.Dial(t, le.Port, le.Pool, "Administrator@lab.activediq.test", le.Values["LAB_ADMIN_PASSWORD"])
		sess, err := ad.Open(ctx, ad.Config{Servers: []string{"localhost:" + le.Port}, RootCAs: le.Pool, PageSize: 500,
			Credential: ad.Credential{BindName: "svc-activediq@lab.activediq.test", Password: secret.FromBytes([]byte(le.Values["LAB_SVC_PASSWORD"]))}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sess.Close() })
		guidOf := func(dn string) string {
			g, err := guid.FromBytes(admin.ObjectGUID(dn))
			if err != nil {
				t.Fatal(err)
			}
			return uuidText(provider.GUIDToWire(g).GetValue())
		}
		seq := time.Now().UnixNano() % 1_000_000
		mkOU := admin.CreateOU
		mkUser := admin.CreateUser
		broadDN := mkOU(fmt.Sprintf("T0421b%d", seq), labDom)
		kidDN := mkOU("Kid", broadDN)
		plainDN := mkUser(fmt.Sprintf("t0421p%d", seq), kidDN)
		backerDN := mkUser(fmt.Sprintf("t0421k%d", seq), kidDN)
		deskDN := mkUser(fmt.Sprintf("t0421d%d", seq), "CN=Users,"+labDom)
		broad, kid, plain, backer, desk, nc := guidOf(broadDN), guidOf(kidDN), guidOf(plainDN), guidOf(backerDN), guidOf(deskDN), guidOf(labDom)

		// --- the connector: handler over the lab session; the identity the handler expects is the one
		// the connection record carries.
		ident := &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
			ForestRootNcGuid: &connectorv1.Guid{Value: mustUUID(t, nc)}}}}
		prov := adprov.NewADProvider(sess, nil, ident, &labPins{})
		h, err := read.New(prov)
		if err != nil {
			t.Fatal(err)
		}
		dc, err := prov.BoundDC(ctx)
		if err != nil {
			t.Fatal(err)
		}
		dsa := uuidText(dc.GetDsaGuid().GetValue())
		site := dc.GetSite()

		// --- the product: connection record, reads, facts, authorizer, runner.
		reg := connection.NewRegistry(e.db)
		if _, err := reg.Transition(ctx, e.ten, connection.ID(e.ad), connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatalf("connection transition: %v", err)
		}
		if _, err := reg.SetDirectoryIdentity(ctx, e.ten, connection.ID(e.ad), connectionIdentity(nc)); err != nil {
			t.Fatalf("connection identity: %v", err)
		}
		tr := &recTransport{h: h}
		reads, err := client.NewConnectorReads(reg, tr)
		if err != nil {
			t.Fatal(err)
		}
		facts := directoryFacts(reads)
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error { return rbac.SeedBuiltIns(ctx, tx, e.ten) }); err != nil {
			t.Fatal(err)
		}
		az, err := rbacAuthorizer(e.db, facts)
		if err != nil {
			t.Fatal(err)
		}
		ch := audit.NewChainer(e.db)
		cp := audit.NewCheckpointer(ch, fixedKeys{}, noAnchor{})
		if err := e.db.WithTenant(ctx, e.ten, func(ctx context.Context, tx store.Tx) error { return cp.InitTenant(ctx, tx, e.ten) }); err != nil {
			t.Fatal(err)
		}
		acts := []operation.Action{resetAction(t, e.ad, nc)}
		if actions != nil {
			acts = actions(t, labParts{conn: e.ad, nc: nc, sess: sess, prov: prov, reads: reads})
		}
		areg, err := operation.NewRegistry(acts...)
		if err != nil {
			t.Fatal(err)
		}
		labPin, err := newDCPinner(labDCs{dsa: dsa})
		if err != nil {
			t.Fatal(err)
		}
		jr := jobs.NewRegistry()
		runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: e.db, Audit: ch, Authz: az, Registry: areg, Facts: facts, Jobs: jr, Credentials: connectionCredentials{reg},
			Keys: fixedKeys{}, Pinner: labPin, Settings: labSettings{}, Component: "lab", Scope: labScope{nc: nc, chains: map[string][]string{
				plain:  {kid, broad, nc},
				backer: {kid, broad, nc},
			}}})
		if err != nil {
			t.Fatal(err)
		}

		// --- accounts and grants: helpdesk (a directory account on `desk`) holds helpdesk-operator over
		// the Kid OU; an administrator account rests on `backer` and holds platform-administrator over
		// the broader OU that contains Kid.
		const (
			helpdsk = "c0000000-0000-4000-8000-0000000004a1"
			admAcct = "c0000000-0000-4000-8000-0000000004a2"
		)
		e.account(t, helpdsk, "directory", e.ad, desk, "", "active")
		e.account(t, admAcct, "directory", e.ad, backer, "", "active")
		assignRole(t, e, "helpdesk-operator", helpdsk, kid)
		assignRole(t, e, "platform-administrator", admAcct, broad)

		return &labRig{rd: reads, e: e, ctx: ctx, tr: tr, az: az, runner: runner, cp: cp, dsa: dsa, site: site, nc: nc, broad: broad, kid: kid, plain: plain, backer: backer, helpdsk: helpdsk, admin: admin, plainDN: plainDN, sess: sess, prov: prov, conns: reg, jr: jr, le: le}
	}
}

// pinnedCtx is the context the runner hands the facts port for one pinned decision.
func (r *labRig) pinnedCtx() context.Context {
	return authority.WithDSAPins(authority.WithTenant(r.ctx, r.e.ten.String()), authority.DSAPins{authority.NamingContextID(r.nc): r.dsa})
}

func (r *labRig) target(g string) authority.TargetRef {
	return authority.TargetRef{Connection: r.e.ad, GUID: g, Class: "user", NC: authority.NamingContextID(r.nc)}
}

func (r *labRig) human() authority.Chain {
	return authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(r.helpdsk), Kind: authority.Human}}
}

const resetPerm = "objects.user.reset_password"

// T-0421 acceptance 1 (decision half) and 3: the composed authorizer over LIVE lab facts. The target's
// facts are read pinned to the lab DC; the root resolver walks the scope roots' ancestry unpinned. The
// test records which DC served each read and pins the contract: the target read is served by the pinned
// DC, every read names the DC that served it, and the unpinned ancestry reads are visible (on a one-DC
// lab they necessarily agree with the pin; with two replicas nothing forces them to, which is the
// consistency residual of the T-0385 review and a Windows-lab case).
func TestLabRule5LiveFactsDecideBackingObject(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newLabRig(t, s)
		pc := r.pinnedCtx()
		decide := func(g string) (error, []readRec) {
			r.tr.take()
			f, err := directoryFacts(r.rd).Facts(pc, authority.Pins{authority.NamingContextID(r.nc): "localhost"}, r.az.FactsQuery(r.human(), resetPerm, r.target(g)))
			if err != nil {
				t.Fatalf("live facts of %s: %v", g, err)
			}
			err = r.az.Authorize(pc, r.human(), resetPerm, r.target(g), f)
			return err, r.tr.take()
		}
		if err, _ := decide(r.plain); err != nil {
			t.Fatalf("reset of an ordinary user in scope: %v", err)
		}
		err, rs := decide(r.backer)
		if !errors.Is(err, rbac.ErrDenied) || !strings.Contains(err.Error(), string(rbac.ReasonBackingObject)) {
			t.Fatalf("reset of the backing object = %v, want a %s denial", err, rbac.ReasonBackingObject)
		}
		t.Logf("pinned DC (DSA): %s", r.dsa)
		var pinned, unpinned int
		for _, x := range rs {
			t.Logf("read of %s: pinned=%v pin=%s served-by=%s", x.Object, x.Pinned, x.PinDSA, x.ServedBy)
			if x.ServedBy == "" {
				t.Errorf("read of %s names no serving DC", x.Object)
			}
			if x.Pinned {
				pinned++
				if x.ServedBy != r.dsa || x.PinDSA != r.dsa {
					t.Errorf("pinned read of %s served by %s (pin %s), want the pinned DC %s", x.Object, x.ServedBy, x.PinDSA, r.dsa)
				}
			} else {
				unpinned++
				if x.ServedBy != r.dsa {
					t.Errorf("unpinned ancestry read of %s served by %s; the lab has one DC (%s)", x.Object, x.ServedBy, r.dsa)
				}
			}
		}
		if pinned == 0 || unpinned == 0 {
			t.Errorf("want both a pinned target read and unpinned ancestry reads for one decision, got %d pinned, %d unpinned: %+v", pinned, unpinned, rs)
		}
	})
}

// T-0421 acceptance 1: through SubmitDirectory, an ordinary in-scope reset plans and a reset of a
// backing object is refused by rule 5 at preauth (ADR-0005 amendment M2b-F4K P4): a uniform not-found, no
// operation, item or job, and an event audited outcome denied (T-0477).
func TestLabRule5ResetOfBackingObjectIsRefusedThroughTheRunner(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newLabRig(t, s)
		failf := func(f string, a ...any) { t.Errorf(f, a...) }
		submit := func(target string) (operation.Submission, error) {
			return r.runner.SubmitDirectory(r.ctx, operation.Request{Tenant: r.e.ten, Action: "objects.user.reset_password",
				Input: operation.Input(fmt.Sprintf(`{"GUID":%q}`, target)), Actor: r.human()})
		}
		// written counts what a submit leaves behind that could lead to a directory write.
		written := func() (ops, items, queued int) {
			err := r.e.db.WithTenant(r.ctx, r.e.ten, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.operations WHERE tenant_id = $1::uuid),
					(SELECT count(*) FROM public.operation_items WHERE tenant_id = $1::uuid),
					(SELECT count(*) FROM public.jobs WHERE tenant_id = $1::uuid)`, r.e.ten.String()).Scan(&ops, &items, &queued)
			})
			if err != nil {
				t.Fatalf("counting operations: %v", err)
			}
			return ops, items, queued
		}
		ok, err := submit(r.plain)
		if err != nil || ok.Blocked != 0 || ok.Planned != 1 {
			t.Fatalf("ordinary user in scope: %+v, %v; want one planned, none blocked", ok, err)
		}
		ops, items, queued := written()
		bad, err := submit(r.backer)
		if !errors.Is(err, operation.ErrNotFound) || bad.Operation != "" || bad.Planned != 0 {
			failf("backing object: %+v, %v; want %v and no operation", bad, err, operation.ErrNotFound)
		}
		if o, i, q := written(); o != ops || i != items || q != queued {
			failf("backing object left operations/items/jobs %d/%d/%d, want %d/%d/%d", o, i, q, ops, items, queued)
		}
		var denials int
		for _, ev := range auditEvents(t, r.e, r.cp, r.ctx, "lab") {
			if ev.TargetGUID == r.backer && ev.Outcome == "denied" && ev.Reason == "preauth_refused" {
				denials++
			}
		}
		if denials != 1 {
			failf("denied preauth_refused events for the backing object = %d, want 1", denials)
		}
		// The not-found is uniform, so prove the cause: the same requester, permission and target over the
		// live facts is refused by rule 5.
		pc := r.pinnedCtx()
		f, err := directoryFacts(r.rd).Facts(pc, authority.Pins{authority.NamingContextID(r.nc): "localhost"}, r.az.FactsQuery(r.human(), resetPerm, r.target(r.backer)))
		if err != nil {
			t.Fatalf("live facts of the backing object: %v", err)
		}
		if err := r.az.Authorize(pc, r.human(), resetPerm, r.target(r.backer), f); !errors.Is(err, rbac.ErrDenied) || !strings.Contains(err.Error(), string(rbac.ReasonBackingObject)) {
			failf("reset of the backing object = %v, want a %s denial", err, rbac.ReasonBackingObject)
		}
	})
}

// ADR-0005 O8, removed from scope between Plan and Apply, AD OU root, against the real lab DC: the
// helpdesk operator holds helpdesk-operator over the Kid OU; the user is moved out of it by an
// administrator; the live facts read from the DC (the target on the pinned DC, its ancestry walked) now
// show a parent chain outside the root, and the same authorizer that allowed the first decision refuses
// the second. The Apply-time arm of the same rule, through the runner on Postgres, is
// internal/platform/operation TestO8RemovedFromScopeADOUMovedOut.
func TestLabO8RemovedFromScopeADOUMovedOut(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newLabRig(t, s)
		pc := r.pinnedCtx()
		decide := func() error {
			f, err := directoryFacts(r.rd).Facts(pc, authority.Pins{authority.NamingContextID(r.nc): "localhost"}, r.az.FactsQuery(r.human(), resetPerm, r.target(r.plain)))
			if err != nil {
				t.Fatalf("live facts: %v", err)
			}
			return r.az.Authorize(pc, r.human(), resetPerm, r.target(r.plain), f)
		}
		if err := decide(); err != nil {
			t.Fatalf("in scope before the move: %v", err)
		}
		r.admin.Move(r.plainDN, "CN=Users,"+labDom)
		if err := decide(); !errors.Is(err, rbac.ErrDenied) {
			t.Fatalf("after the move out of the OU root = %v, want a denial", err)
		}
		sub, err := r.runner.SubmitDirectory(r.ctx, operation.Request{Tenant: r.e.ten, Action: "objects.user.reset_password",
			Input: operation.Input(fmt.Sprintf(`{"GUID":%q}`, r.plain)), Actor: r.human()})
		if err != nil {
			t.Fatal(err)
		}
		if sub.Planned != 0 || sub.Blocked != 1 || itemReason(t, r.e, sub.Operation) != "denied" {
			t.Fatalf("a moved-out user was planned: %+v", sub)
		}
	})
}

// T-1600 acceptance 2 (ADM-133) on the lab: the site the real bound DC reports (DcIdentity.site) is what
// the pinner ranks by. The DcIdentity.site -> WritableDC.Site mapping itself is proven by the non-lab
// TestWritableDCsCarriesReportedSite; this test supplies the lab's real site value to the pinner. Preferring that site pins the DC; preferring a site
// with no reachable DC still pins it, because the preference is a hint. Samba hosts one DC, so the
// two-site case (preferred DC down, another site's DC used) is covered by TestPinPreferringSite over a
// fake list; a real two-site topology is a Windows-lab case (ticket filed for test-engineer).
func TestLabSitePreferenceUsesRealDCSite(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newLabRig(t, s)
		if r.site == "" {
			t.Fatal("the lab DC reported no site; DcIdentity.site must reach WritableDC.Site")
		}
		p, err := newDCPinner(labSiteDCs{dsa: r.dsa, site: r.site})
		if err != nil {
			t.Fatal(err)
		}
		for name, sites := range map[string][]string{"preferred site is the DC's": {r.site}, "preferred site has no DC": {"No-Such-Site", r.site + "-x"}} {
			pin, err := p.PinPreferring(r.ctx, r.e.ad, authority.NamingContextID(r.nc), "", sites)
			if err != nil || pin.DSAGUID != r.dsa {
				t.Fatalf("%s: pin = %+v, err %v; want the lab DC %s", name, pin, err, r.dsa)
			}
		}
	})
}

type labSiteDCs struct{ dsa, site string }

func (l labSiteDCs) WritableDCs(context.Context, string, authority.NamingContextID) ([]client.WritableDC, error) {
	return []client.WritableDC{{Host: "localhost", DSAGUID: l.dsa, Site: l.site}}, nil
}

// labScope is the inventory as synced when the rig was built: each lab user the tests submit, in the lab's
// naming context, with its real parent chain (nearest first, ending at the naming context head). It is not
// updated by a later move, so a test that moves an object leaves it stale, as before the next sync. An object
// it does not list is unknown.
type labScope struct {
	nc     string
	chains map[string][]string
}

func (l labScope) InventoryFacts(_ context.Context, _ store.Tx, _ tenant.ID, qs []authority.FactsQuery) ([]operation.InventoryFacts, error) {
	out := make([]operation.InventoryFacts, len(qs))
	for i, q := range qs {
		if chain, ok := l.chains[q.Target.GUID]; ok {
			out[i] = operation.InventoryFacts{Found: true, NC: authority.NamingContextID(l.nc), Facts: authority.Facts{Exists: true, Ancestors: chain, AncestorsComplete: true}}
		}
	}
	return out, nil
}
