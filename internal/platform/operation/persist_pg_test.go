package operation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"encoding/hex"
	"encoding/json/v2"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

// ---- fakes: a directory, a pinner, settings, provenance, alerts, keys, a gate ----

type dirFake struct {
	// planHook, when set, runs first inside Plan.
	planHook   func(ctx context.Context) error
	tpl        string                    // when set, Plan asks pc.Templates about this Template first
	stepUpWhen func(Input) (bool, error) // optional TM-D30 predicate for the action it builds
	mu         sync.Mutex
	val        map[string]string
	pwdSet     map[string]time.Time
	applies    map[string]int
	mode       map[string]string   // guid -> behaviour of Apply
	found      []step.Tier0Finding // the objects the "tier0" Verify names; none means it names nothing
	touch      map[string]string   // guid -> a second object the step's change touches (the Toucher hook)
	secret     string
	noNC       bool          // plan AD targets without a naming context
	creates    bool          // the Action is a create: it has the Created and Refs hooks and Verify answers the object
	badNC      string        // set by Apply when the Step's NC/pin disagree with the plan
	kept       secret.Secret // the Step's secret as the Action saw it
	conn       string        // connection ID of planned targets; "c1" when empty
	// live, when set, is what the Action's Apply reads as the target's facts before it re-checks, as
	// client.Write does; otherwise Apply re-checks with bare "exists" facts.
	live func(context.Context, authority.FactsQuery) (authority.Facts, error)
	// ctxTenant records, per Action hook, the tenant on the context the runner passed (empty when none).
	ctxTenant map[string]string
}

// seeTenant notes the tenant on a hook's context. The Action's directory calls resolve their connection
// under it, so a hook that gets none fails every real write (T-1636).
func (d *dirFake) seeTenant(ctx context.Context, hook string) {
	tn, _ := authority.TenantFrom(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctxTenant == nil {
		d.ctxTenant = map[string]string{}
	}
	d.ctxTenant[hook] = tn
}

func (d *dirFake) connID() string {
	if d.conn != "" {
		return d.conn
	}
	return "c1"
}

func newDir() *dirFake {
	return &dirFake{val: map[string]string{}, pwdSet: map[string]time.Time{}, applies: map[string]int{}, mode: map[string]string{}, touch: map[string]string{}}
}

func (d *dirFake) get(g string) string { d.mu.Lock(); defer d.mu.Unlock(); return d.val[g] }
func (d *dirFake) set(g, v string)     { d.mu.Lock(); d.val[g] = v; d.mu.Unlock() }

type itemIn struct {
	GUID  string
	Want  string
	Phase int
	Cred  bool
}
type dirIn struct{ Items []itemIn }
type dirPayload struct{ GUID, Before, Want string }
type dirOut struct {
	GUID   string
	Report []step.Tier0Finding
}

func (d *dirFake) action(t *testing.T, id ActionID, stepUp, secretIn bool, class Reversibility) Action {
	a, err := Define(Typed[dirIn, dirPayload, dirOut]{
		Descriptor: Descriptor{ID: id, Version: 1, Permission: "ad.user.set", ScopeClass: authz.ScopeTenant, Input: "#/components/schemas/Dir", Target: TargetAD,
			Reversibility: class, AuditKind: "directory.user.changed", StepUp: stepUp, StepUpWhen: d.stepUpWhen, SecretInput: secretIn},
		Addressed: func(in dirIn) []AddressedRef {
			refs := make([]AddressedRef, 0, len(in.Items))
			for _, it := range in.Items {
				refs = append(refs, AddressedRef{Ref: authority.TargetRef{Connection: d.connID(), GUID: it.GUID, Class: "user", NC: "dc=example"}})
			}
			return refs
		},
		Plan: func(ctx context.Context, pc PlanContext, in dirIn) ([]TypedStep[dirPayload], error) {
			if d.planHook != nil {
				if err := d.planHook(ctx); err != nil {
					return nil, err
				}
			}
			if d.tpl != "" {
				if err := pc.Templates.CheckTemplate(ctx, "ad.user.set", d.tpl); err != nil {
					return nil, err
				}
			}
			nc := authority.NamingContextID("dc=example")
			if d.noNC {
				nc = ""
			}
			var out []TypedStep[dirPayload]
			for _, it := range in.Items {
				before := d.get(it.GUID)
				if before == it.Want {
					out = append(out, TypedStep[dirPayload]{Plan: StepPlan{Target: authority.TargetRef{Connection: d.connID(), GUID: it.GUID, Class: "user", NC: nc},
						Kind: "ldap.modify", Reversibility: class}, Payload: dirPayload{GUID: it.GUID}})
					continue
				}
				out = append(out, TypedStep[dirPayload]{
					Plan: StepPlan{Target: authority.TargetRef{Connection: d.connID(), GUID: it.GUID, Class: "user", NC: nc}, Kind: "ldap.modify",
						Reversibility: class, Phase: it.Phase, Credential: it.Cred,
						Diff: []Change{{Attribute: "title", Before: []string{before}, After: []string{it.Want}}}},
					Payload: dirPayload{GUID: it.GUID, Before: before, Want: it.Want}})
			}
			return out, nil
		},
		Apply: func(ctx context.Context, s step.Step, p TypedStep[dirPayload]) (dirOut, error) {
			d.seeTenant(ctx, "apply")
			if err := s.Valid(); err != nil {
				return dirOut{}, err
			}
			// What client.Write does: the pin is keyed by the Step's NC, which is the planned target's NC.
			if h, ok := s.DC(s.NC()); s.NC() != "dc=example" || !ok || h != "dc1.example.test" {
				d.mu.Lock()
				d.badNC = fmt.Sprintf("nc=%q dc=%q ok=%v", s.NC(), h, ok)
				d.mu.Unlock()
				return dirOut{}, errors.New("nc/pin mismatch")
			}
			// Live facts, the re-check, then the write.
			facts := authority.Facts{Exists: true}
			if d.live != nil {
				var ferr error
				if facts, ferr = d.live(ctx, s.FactsQuery()); ferr != nil {
					return dirOut{}, ferr
				}
			}
			if _, err := s.Recheck(ctx, facts); err != nil {
				return dirOut{}, err
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			g := p.Payload.GUID
			d.applies[g]++
			if secretIn {
				s.Secret().Expose(func(b []byte) { d.secret = string(b) })
				d.kept = s.Secret()
			}
			switch d.mode[g] {
			case "transient_before":
				return dirOut{}, fmt.Errorf("busy: %w", ErrTransient)
			case "transient_after":
				d.val[g] = p.Payload.Want
				return dirOut{}, fmt.Errorf("lost reply: %w", ErrTransient)
			case "stale":
				return dirOut{}, fmt.Errorf("moved: %w", ErrStaleState)
			case "unknown":
				return dirOut{}, ErrOutcomeUnknown
			case "defer":
				d.val[g] = p.Payload.Want
				return dirOut{GUID: g}, nil
			case "report", "report_verr":
				d.val[g] = p.Payload.Want
				return dirOut{GUID: g, Report: []step.Tier0Finding{{Object: "x-guid", Bases: []string{"C2"}}}}, nil
			case "report_unclassified":
				d.val[g] = p.Payload.Want
				return dirOut{GUID: g, Report: []step.Tier0Finding{{Object: "x-guid"}}}, nil
			}
			d.val[g] = p.Payload.Want
			d.pwdSet[g] = time.Now()
			return dirOut{GUID: g}, nil
		},
		Verify: func(ctx context.Context, _ step.Step, p TypedStep[dirPayload], _ dirOut) (Verdict, error) {
			d.seeTenant(ctx, "verify")
			if d.mode[p.Payload.GUID] == "defer" && d.mode["verified"] != "yes" {
				return Verdict{}, ErrDeferVerify
			}
			if d.mode[p.Payload.GUID] == "report_verr" {
				return Verdict{}, errors.New("read-back failed")
			}
			if d.mode[p.Payload.GUID] == "verr" {
				return Verdict{}, errors.New("read-back failed")
			}
			if d.mode[p.Payload.GUID] == "tier0" {
				return Verdict{Reason: ReasonTier0AfterWrite, Tier0: d.found}, nil
			}
			if d.get(p.Payload.GUID) != p.Payload.Want {
				return Verdict{Reason: "mismatch"}, nil
			}
			return Verdict{OK: true, Object: d.located(p.Payload.GUID)}, nil
		},
		Touched: func(p TypedStep[dirPayload]) []authority.TargetRef {
			if g := d.touch[p.Payload.GUID]; g != "" {
				return []authority.TargetRef{{Connection: "c1", GUID: g, Class: "user", NC: "dc=example"}}
			}
			return nil
		},
		Tier0:   func(o dirOut) []step.Tier0Finding { return o.Report },
		Created: d.createdHook(),
		Refs:    d.refsHook(),
		Inverse: func(TypedStep[dirPayload], dirOut) (dirIn, error) { return dirIn{}, ErrIrreversible },
		Observe: func(ctx context.Context, _ authority.Pins, p TypedStep[dirPayload], claimedAt time.Time) (Observation, error) {
			d.seeTenant(ctx, "observe")
			d.mu.Lock()
			defer d.mu.Unlock()
			g := p.Payload.GUID
			if p.Plan.Credential {
				if d.pwdSet[g].After(claimedAt) {
					return ObservedAfter, nil
				}
				return ObservedBefore, nil
			}
			switch d.val[g] {
			case p.Payload.Want:
				return ObservedAfter, nil
			case p.Payload.Before:
				return ObservedBefore, nil
			}
			return ObservedOther, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func cmpPinner(p Pinner) Pinner {
	if p == nil {
		return pinFake{}
	}
	return p
}

// credFake names a fixed DM-11 credential for every connection.
type credFake struct{}

const fakeCredentialID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"

func (credFake) CredentialOf(context.Context, tenant.ID, string) (string, error) {
	return fakeCredentialID, nil
}

func cmpCreds(c CredentialSource) CredentialSource {
	if c == nil {
		return credFake{}
	}
	return c
}

// credCtl is a credential source a test can change or break between steps.
type credCtl struct {
	mu    sync.Mutex
	id    string
	err   error
	calls int
}

func (c *credCtl) CredentialOf(context.Context, tenant.ID, string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.id, c.err
}

func (c *credCtl) set(id string, err error) { c.mu.Lock(); c.id, c.err = id, err; c.mu.Unlock() }

type badPin DCPin

func (b badPin) Pin(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	return DCPin(b), nil
}

type pinFake struct{}

func (pinFake) Pin(context.Context, string, authority.NamingContextID, string) (DCPin, error) {
	return DCPin{Host: "dc1.example.test", DSAGUID: "11111111-2222-3333-4444-555555555555"}, nil
}

type settingsFake struct{ irreversible bool }

func (s settingsFake) ApprovalForIrreversible(context.Context) (bool, error) {
	return s.irreversible, nil
}

type provFake struct {
	tied        map[[2]authority.PrincipalID]bool
	err         error
	unexplained bool
}

func (p provFake) Tied(_ context.Context, _ tenant.ID, actor, subject authority.Principal, _ time.Time) (bool, error) {
	return p.tied[[2]authority.PrincipalID{actor.ID, subject.ID}], p.err
}

func (p provFake) Unexplained(context.Context, tenant.ID, authority.Principal, time.Time) (bool, error) {
	return p.unexplained, p.err
}

type alertsFake struct {
	mu  sync.Mutex
	got []Alert
}

func (a *alertsFake) Alert(_ context.Context, _ store.Tx, _ tenant.ID, x Alert) error {
	a.mu.Lock()
	a.got = append(a.got, x)
	a.mu.Unlock()
	return nil
}
func (a *alertsFake) reasons() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, x := range a.got {
		out = append(out, x.Reason)
	}
	return out
}

type keySrc struct{}

func (keySrc) DEK(context.Context, store.Tx, tenant.ID, uint32) (keys.DEK, error) {
	return keys.DEKFromBytes(1, bytes.Repeat([]byte{7}, keys.DEKSize))
}

type holdGate struct {
	route Route
	err   error
}

func (holdGate) ID() GateID { return "test-gate" }
func (g holdGate) Route(context.Context, PlanSummary) (Route, error) {
	return g.route, g.err
}

type prig struct {
	t      *testing.T
	d      *storetest.Database
	db     *store.DB
	r      *Runner
	dir    *dirFake
	alerts *alertsFake
	prov   *provFake
	gone   *standingFake
	tn     tenant.ID
}

type rigOpt struct {
	gate       Gate
	irrev      bool
	attempts   int
	slots      int
	stepUp     bool
	stepUpWhen func(Input) (bool, error)
	secretIn   bool
	class      Reversibility
	pinner     Pinner
	sites      SiteHints
	ref        string
	cred       CredentialSource
	chunked    bool                         // the Action plans in chunks (ChunkPlanner)
	creates    bool                         // the Action is a create (dirFake.creates)
	mix        func(item int) Reversibility // chunked only: per-item reversibility override
	onApplied  func(context.Context, store.Tx, AppliedStep) error
}

func newPRig(t *testing.T, s *storetest.Server, o rigOpt) *prig {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ch := audit.NewChainer(db)
	cp := audit.NewCheckpointer(ch, keySrc{})
	tn := tenanttest.Seed(t, d.ExecOwner, "A")
	if err := db.WithTenant(ctx, tn, func(ctx context.Context, tx store.Tx) error { return cp.InitTenant(ctx, tx, tn) }); err != nil {
		t.Fatal(err)
	}
	p := &prig{t: t, d: d, db: db, dir: newDir(), alerts: &alertsFake{}, prov: &provFake{tied: map[[2]authority.PrincipalID]bool{}}, tn: tn,
		gone: &standingFake{}}
	if o.class == "" {
		o.class = Reversible
	}
	p.dir.stepUpWhen, p.dir.creates = o.stepUpWhen, o.creates
	act := p.dir.action(t, "ad.user.set", o.stepUp, o.secretIn, o.class)
	if o.chunked {
		act = chunkedDir{Action: act, mix: o.mix}
	}
	reg, err := NewRegistry(act)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{SecretAttr: testSecretAttr, DB: db, Audit: ch, Authz: &authzFake{}, Registry: reg, Facts: factsFake{}, Scope: scopeFake{}, Gate: o.gate, Jobs: jobs.NewRegistry(),
		Keys: keySrc{}, Pinner: cmpPinner(o.pinner), Credentials: cmpCreds(o.cred), Sites: o.sites, Settings: settingsFake{irreversible: o.irrev}, Provenance: p.prov, Standing: p.gone, Alerts: p.alerts,
		OnApplied: o.onApplied, Attempts: o.attempts, Slots: o.slots, Backoff: time.Millisecond, Lease: time.Minute}
	if p.r, err = NewRunner(cfg); err != nil {
		t.Fatal(err)
	}
	p.r.sleep = func(time.Duration) {}
	return p
}

// owner and exec run as the superuser: the owner role is subject to FORCE ROW LEVEL SECURITY and sees no
// tenant rows. They are fixture helpers; the statements are test text.
func (p *prig) owner(sql string, args ...any) []string {
	p.t.Helper()
	ctx := context.Background()
	c, err := p.d.Admin(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer c.Close(ctx)
	rows, err := c.Query(ctx, sql, args...)
	if err != nil {
		p.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			p.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		p.t.Fatal(err)
	}
	return out
}

func (p *prig) exec(sql string, args ...any) {
	p.t.Helper()
	ctx := context.Background()
	c, err := p.d.Admin(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, sql, args...); err != nil {
		p.t.Fatal(err)
	}
}

var alice = authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}

func (p *prig) req(items ...itemIn) Request {
	in := fmt.Sprintf(`{"Items":[%s]}`, joinItems(items))
	return Request{Tenant: p.tn, Actor: alice, Action: "ad.user.set", Input: Input(in), Origin: OriginConsole}
}

func joinItems(items []itemIn) string {
	var parts []string
	for _, it := range items {
		parts = append(parts, fmt.Sprintf(`{"GUID":%q,"Want":%q,"Phase":%d,"Cred":%t}`, it.GUID, it.Want, it.Phase, it.Cred))
	}
	return strings.Join(parts, ",")
}

func (p *prig) opState(id step.OperationID) string {
	return p.owner(`SELECT state FROM public.operations WHERE id = $1::uuid`, string(id))[0]
}

// stepRow returns state|reason|attempt|recovered of item n's only step.
func (p *prig) stepRow(id step.OperationID, item int) string {
	return p.owner(`SELECT state || '|' || COALESCE(reason, '') || '|' || attempt || '|' || recovered FROM public.operation_steps
WHERE operation_id = $1::uuid AND item_no = $2`, string(id), item)[0]
}

func (p *prig) runChunks(id step.OperationID) {
	p.t.Helper()
	for phase := 0; phase < 3; phase++ {
		if err := p.r.RunChunk(context.Background(), p.tn, p.r.txFor(p.tn), chunkArgs{Operation: string(id), Phase: phase, Chunk: 0}); err != nil {
			p.t.Fatal(err)
		}
	}
}

// takeJobs claims every available job of a kind, as a worker would, and returns them.
func (p *prig) takeJobs(kind string) []jobs.Claimed {
	p.t.Helper()
	got, err := jobs.Claim(context.Background(), p.db, []jobs.KindLease{{Kind: kind, Lease: time.Minute}}, 100)
	if err != nil {
		p.t.Fatal(err)
	}
	return got
}

func (p *prig) events(kind string) int {
	n := p.owner(`SELECT count(*) FROM public.audit_event WHERE kind = $1`, kind)
	var c int
	fmt.Sscan(n[0], &c)
	return c
}

// ---- tests ----

func TestSubmitAndApplyEndToEnd(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.set("g1", "old")
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}, itemIn{GUID: "g2", Want: "x"}, itemIn{GUID: "g3", Want: ""}))
		if err != nil {
			t.Fatal(err)
		}
		if sub.State != OpQueued || sub.Planned != 2 || sub.Skipped != 1 {
			t.Fatalf("sub = %+v", sub)
		}
		if n := len(p.takeJobs(JobApply)); n != 1 {
			t.Fatalf("apply jobs = %d", n)
		}
		p.runChunks(sub.Operation)
		if st := p.opState(sub.Operation); st != "succeeded" {
			t.Fatalf("operation = %s", st)
		}
		if p.dir.get("g1") != "new" || p.dir.get("g2") != "x" {
			t.Fatal("directory not written")
		}
		if got := p.stepRow(sub.Operation, 0); got != "verified||1|false" {
			t.Fatalf("step = %s", got)
		}
		if p.dir.badNC != "" {
			t.Fatalf("Step NC/pin disagree with the plan: %s", p.dir.badNC)
		}
		if got := p.owner(`SELECT dc_host || '|' || naming_context FROM public.operation_steps WHERE operation_id = $1::uuid AND item_no = 0`, string(sub.Operation))[0]; got != "dc1.example.test|dc=example" {
			t.Fatalf("recorded pin = %s", got)
		}
		if p.events("directory.user.changed") != 2 || p.events("operation.started") != 1 || p.events("operation.completed") != 1 {
			t.Fatalf("events: step=%d started=%d completed=%d", p.events("directory.user.changed"), p.events("operation.started"), p.events("operation.completed"))
		}
		dup, err := p.r.SubmitDirectory(context.Background(), func() Request { r := p.req(itemIn{GUID: "g1", Want: "new"}); r.IdempotencyKey = "k"; return r }())
		if err != nil || dup.Duplicate {
			t.Fatal(err, dup)
		}
		again, err := p.r.SubmitDirectory(context.Background(), func() Request { r := p.req(itemIn{GUID: "g9", Want: "z"}); r.IdempotencyKey = "k"; return r }())
		if err != nil || !again.Duplicate || again.Operation != dup.Operation {
			t.Fatalf("idempotent resubmit = %+v %v", again, err)
		}
	})
}

// T-1629: a directory-write step event carries dc and credential_id, in increasing key order, and never
// the bind account name or SID. The join to a DC log line needs nothing outside the exported chain.
func TestStepEventCarriesDCAndCredentialID(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.set("g1", "old")
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if err != nil {
			t.Fatal(err)
		}
		p.runChunks(sub.Operation)
		rows := p.owner(`SELECT encode(envelope, 'hex') FROM public.audit_event WHERE kind = 'directory.user.changed' AND event_id LIKE $1`, "op-"+string(sub.Operation)+"-%")
		if len(rows) != 1 {
			t.Fatalf("step events = %d, want 1", len(rows))
		}
		raw, _ := hex.DecodeString(rows[0])
		env, err := audit.ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		got := map[string]string{}
		for _, d := range env.Details {
			keys = append(keys, d.Key)
			got[d.Key] = d.Value
			if strings.Contains(d.Value, "svc-") || strings.Contains(d.Value, "S-1-5-") {
				t.Fatalf("detail %s leaks a bind identity: %s", d.Key, d.Value)
			}
		}
		if got["dc"] != "dc1.example.test" || got["credential_id"] != fakeCredentialID || !sort.StringsAreSorted(keys) {
			t.Fatalf("details = %v", env.Details)
		}
		if keys[0] != "credential_id" || keys[1] != "dc" {
			t.Fatalf("keys = %v", keys)
		}
	})
}

// T-1629 review: the deferred read-back's verified_later event names dc and credential_id too.
func TestVerifiedLaterEventCarriesDCAndCredentialID(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.mode["a"] = "defer"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		p.runChunks(sub.Operation)
		p.dir.mode["verified"] = "yes"
		if err := p.r.Verify(context.Background(), p.tn, p.r.txFor(p.tn), string(sub.Operation)); err != nil {
			t.Fatal(err)
		}
		rows := p.owner(`SELECT encode(envelope, 'hex') FROM public.audit_event WHERE kind = 'directory.user.changed' AND event_id LIKE $1 ORDER BY seq DESC LIMIT 1`, "op-"+string(sub.Operation)+"-%")
		if len(rows) != 1 {
			t.Fatalf("events = %d", len(rows))
		}
		raw, _ := hex.DecodeString(rows[0])
		env, err := audit.ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		if env.Reason != "verified_later" {
			t.Fatalf("last step event reason = %q", env.Reason)
		}
		var keys []string
		got := map[string]string{}
		for _, d := range env.Details {
			keys = append(keys, d.Key)
			got[d.Key] = d.Value
		}
		if got["dc"] != "dc1.example.test" || got["credential_id"] != fakeCredentialID || !sort.StringsAreSorted(keys) {
			t.Fatalf("details = %v", env.Details)
		}
	})
}

// lastStepEvent returns the newest step event of an operation.
func (p *prig) lastStepEvent(op step.OperationID) audit.Envelope {
	p.t.Helper()
	rows := p.owner(`SELECT encode(envelope, 'hex') FROM public.audit_event WHERE kind = 'directory.user.changed' AND event_id LIKE $1 ORDER BY seq DESC LIMIT 1`, "op-"+string(op)+"-%")
	if len(rows) != 1 {
		p.t.Fatalf("events = %d", len(rows))
	}
	raw, _ := hex.DecodeString(rows[0])
	env, err := audit.ParseEnvelope(raw)
	if err != nil {
		p.t.Fatal(err)
	}
	return env
}

func detailsOf(env audit.Envelope) map[string]string {
	m := map[string]string{}
	for _, d := range env.Details {
		m[d.Key] = d.Value
	}
	return m
}

// The credential is named before the write: when it cannot be, nothing is written (T-1629).
func TestCredentialUnresolvedBeforeWriteWritesNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		cc := &credCtl{err: errors.New("no credential")}
		p := newPRig(t, s, rigOpt{cred: cc})
		p.dir.set("a", "old")
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "new"}))
		p.runChunks(sub.Operation)
		if p.dir.applies["a"] != 0 || p.dir.get("a") != "old" {
			t.Fatalf("a write reached the directory (applies=%d)", p.dir.applies["a"])
		}
		if row := p.stepRow(sub.Operation, 0); !strings.HasPrefix(row, "failed|credential_unresolved|") {
			t.Fatalf("step = %q", row)
		}
		env := p.lastStepEvent(sub.Operation)
		if env.Outcome != string(audit.Failure) || env.Reason != "credential_unresolved" || len(env.Details) != 0 {
			t.Fatalf("event = %+v", env)
		}
	})
}

// The lookup failing after the write must not lose the audit event, and a rotation must not change it.
func TestCredentialLostAfterWriteStillAuditedWithClaimTimeID(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		cc := &credCtl{id: fakeCredentialID}
		p := newPRig(t, s, rigOpt{cred: cc})
		p.dir.mode["a"] = "defer"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		p.runChunks(sub.Operation)
		if p.dir.applies["a"] != 1 {
			t.Fatalf("applies = %d", p.dir.applies["a"])
		}
		first := detailsOf(p.lastStepEvent(sub.Operation))
		if first["credential_id"] != fakeCredentialID {
			t.Fatalf("applied event details = %v", first)
		}
		// The connection's credential is replaced, then the lookup breaks altogether.
		cc.set("00000000-0000-4000-8000-00000000beef", nil)
		callsBefore := cc.calls
		p.dir.mode["verified"] = "yes"
		if err := p.r.Verify(context.Background(), p.tn, p.r.txFor(p.tn), string(sub.Operation)); err != nil {
			t.Fatal(err)
		}
		cc.set("", errors.New("gone"))
		if _, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil {
			t.Fatalf("reconcile looped on an error: %v", err)
		}
		env := p.lastStepEvent(sub.Operation)
		if env.Reason != "verified_later" || detailsOf(env)["credential_id"] != fakeCredentialID {
			t.Fatalf("verified_later event = %+v", env)
		}
		if cc.calls != callsBefore {
			t.Fatalf("the credential was looked up again after the write (%d calls)", cc.calls-callsBefore)
		}
	})
}

func TestEmptyCredentialIDCannotBeEmitted(t *testing.T) {
	if err := requireCredentialDetail(detail("credential_id", "", "dc", "dc1.example.test")); err == nil {
		t.Fatal("an empty credential_id was accepted")
	}
	if err := requireCredentialDetail(detail("credential_id", fakeCredentialID, "dc", "dc1.example.test")); err != nil {
		t.Fatal(err)
	}
	if err := requireCredentialDetail(nil); err != nil {
		t.Fatal(err)
	}
}

func TestBadDSAPinFailsPlanAndIsNotPersisted(t *testing.T) {
	for name, pin := range map[string]DCPin{
		"empty":  {Host: "dc1.example.test"},
		"nil":    {Host: "dc1.example.test", DSAGUID: "00000000-0000-0000-0000-000000000000"},
		"nohost": {DSAGUID: "11111111-2222-3333-4444-555555555555"},
	} {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			p := newPRig(t, s, rigOpt{pinner: badPin(pin)})
			p.dir.set("g1", "old")
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: err = %v, want ErrInvalid", name, err)
			}
			// The DC is pinned before the row is inserted (ADR-0005 amendment M2b-F4K P4): nothing is persisted.
			if n := p.owner(`SELECT count(*)::text FROM public.operations`)[0]; sub.Operation != "" || n != "0" {
				t.Fatalf("%s: operation %q, %s rows persisted for a bad pin", name, sub.Operation, n)
			}
		})
	}
}

func TestPhasesRunInOrder(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "1", Phase: 1}, itemIn{GUID: "b", Want: "1", Phase: 0}))
		if err != nil {
			t.Fatal(err)
		}
		if n := len(p.takeJobs(JobApply)); n != 1 {
			t.Fatalf("only the first phase is queued, got %d jobs", n)
		}
		if err := p.r.RunChunk(context.Background(), p.tn, p.r.txFor(p.tn), chunkArgs{Operation: string(sub.Operation), Phase: 0}); err != nil {
			t.Fatal(err)
		}
		if p.dir.get("a") != "" || p.dir.get("b") != "1" {
			t.Fatal("phase 1 ran before phase 0 finished")
		}
		if n := len(p.takeJobs(JobApply)); n != 1 {
			t.Fatalf("the settled phase enqueues the next in the recording transaction, got %d new jobs", n)
		}
	})
}

// claimOnly claims the next step as a worker that then dies.
func (p *prig) claimOnly(id step.OperationID) *claimed {
	p.t.Helper()
	var c *claimed
	err := p.r.txFor(p.tn)(context.Background(), func(ctx context.Context, tx store.Tx) (err error) {
		c, err = p.r.claimNext(ctx, tx, p.tn, string(id), 0, 0)
		return err
	})
	if err != nil || c == nil {
		p.t.Fatalf("claim: %v %v", c, err)
	}
	return c
}

func (p *prig) lapse(id step.OperationID) {
	p.exec(`UPDATE public.operation_steps SET claimed_until = now() - interval '1 second' WHERE operation_id = $1::uuid AND state = 'applying'`, string(id))
}

func TestReconcileLapsedClaim(t *testing.T) {
	cases := []struct {
		name      string
		dirValue  string // what the directory holds after the "crash"
		cancel    bool
		cred      bool
		pwdAfter  bool
		want      string
		wantApply int
	}{
		{"after-state is applied, recovered", "new", false, false, false, "verified||2|true", 0},
		{"before-state is applied again", "old", false, false, false, "verified||2|false", 1},
		{"before-state while cancelling is not_run", "old", true, false, false, "not_run|cancelled|2|false", 0},
		{"anything else is stale_state", "other", false, false, false, "failed|stale_state|2|false", 0},
		{"password never re-applied: outcome unknown", "old", false, true, false, "failed|outcome_unknown|2|false", 0},
		{"password set after the claim is applied", "new", false, true, true, "verified||2|true", 0},
	}
	for _, tc := range cases {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			t.Run(tc.name, func(t *testing.T) {
				p := newPRig(t, s, rigOpt{})
				p.dir.set("g1", "old")
				sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new", Cred: tc.cred}))
				if err != nil {
					t.Fatal(err)
				}
				c := p.claimOnly(sub.Operation)
				p.dir.set("g1", tc.dirValue)
				if tc.pwdAfter {
					p.dir.pwdSet["g1"] = c.claimedAt.Add(time.Second)
				}
				if tc.cancel {
					if _, err := p.r.Cancel(context.Background(), p.tn, alice, string(sub.Operation)); err != nil {
						t.Fatal(err)
					}
					if p.opState(sub.Operation) != "cancelling" {
						t.Fatalf("operation = %s", p.opState(sub.Operation))
					}
				}
				p.lapse(sub.Operation)
				if n, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil || n != 1 {
					t.Fatalf("reconcile = %d %v", n, err)
				}
				if got := p.stepRow(sub.Operation, 0); got != tc.want {
					t.Fatalf("step = %s, want %s", got, tc.want)
				}
				if p.dir.applies["g1"] != tc.wantApply {
					t.Fatalf("applies = %d, want %d", p.dir.applies["g1"], tc.wantApply)
				}
			})
		})
	}
}

// A step left applying with no stored credential_id (deployed before migration 0082) whose credential can
// no longer be resolved: a write that landed is recorded as applied, not as "never written" (T-1629).
func TestReconcileUnresolvedCredentialObservesBeforeRecording(t *testing.T) {
	cases := []struct {
		name, dirValue, wantPrefix string
		wantApply                  int
	}{
		{"write landed", "new", "verified||", 0},
		{"write did not land", "old", "failed|credential_unresolved|", 0},
	}
	for _, tc := range cases {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			t.Run(tc.name, func(t *testing.T) {
				cc := &credCtl{err: errors.New("gone")}
				p := newPRig(t, s, rigOpt{cred: cc})
				p.dir.set("g1", "old")
				sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
				if err != nil {
					t.Fatal(err)
				}
				p.claimOnly(sub.Operation) // applying, credential_id still ''
				p.dir.set("g1", tc.dirValue)
				p.lapse(sub.Operation)
				if n, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil || n != 1 {
					t.Fatalf("reconcile = %d %v", n, err)
				}
				if got := p.stepRow(sub.Operation, 0); !strings.HasPrefix(got, tc.wantPrefix) {
					t.Fatalf("step = %s, want prefix %s", got, tc.wantPrefix)
				}
				if p.dir.applies["g1"] != tc.wantApply {
					t.Fatalf("applies = %d", p.dir.applies["g1"])
				}
				if d := detailsOf(p.lastStepEvent(sub.Operation)); d["dc"] != "" || d["credential_id"] != "" {
					t.Fatalf("an event without a resolved credential names dc/credential_id: %v", d)
				}
			})
		})
	}
}

func TestSupersededAttemptChangesNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.set("g1", "old")
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		old := p.claimOnly(sub.Operation)
		p.lapse(sub.Operation)
		p.dir.set("g1", "old")
		if _, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil {
			t.Fatal(err)
		}
		before := p.stepRow(sub.Operation, 0)
		// The revived original writer reports a failure for its superseded attempt 1.
		if err := p.r.record(context.Background(), p.tn, p.r.txFor(p.tn), old, recordSpec{failed: "late"}); err != nil {
			t.Fatal(err)
		}
		if got := p.stepRow(sub.Operation, 0); got != before || !strings.HasPrefix(got, "verified") {
			t.Fatalf("a superseded attempt changed the step: %s -> %s", before, got)
		}
		if got := p.alerts.reasons(); len(got) != 0 {
			t.Fatalf("a non-tier0 late result raised alerts: %v", got)
		}
	})
}

func TestRetriesExhausted(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{attempts: 3})
		p.dir.set("a", "old")
		p.dir.set("b", "old")
		p.dir.mode["a"], p.dir.mode["b"] = "transient_after", "transient_before"
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "new"}, itemIn{GUID: "b", Want: "new"}))
		if err != nil {
			t.Fatal(err)
		}
		p.runChunks(sub.Operation)
		if got := p.stepRow(sub.Operation, 0); !strings.HasPrefix(got, "verified|") || !strings.Contains(got, "|true") {
			t.Fatalf("after-state in place must not be failed: %s", got)
		}
		if got := p.stepRow(sub.Operation, 1); !strings.HasPrefix(got, "failed|retries_exhausted|3") {
			t.Fatalf("before-state: %s", got)
		}
		if st := p.opState(sub.Operation); st != "partially_succeeded" {
			t.Fatalf("operation = %s", st)
		}
	})
}

func TestStaleStateAndOutcomeUnknown(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.mode["a"], p.dir.mode["b"] = "stale", "unknown"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
		p.runChunks(sub.Operation)
		if p.stepRow(sub.Operation, 0) != "failed|stale_state|1|false" || p.stepRow(sub.Operation, 1) != "failed|outcome_unknown|1|false" {
			t.Fatalf("steps = %s / %s", p.stepRow(sub.Operation, 0), p.stepRow(sub.Operation, 1))
		}
		if p.opState(sub.Operation) != "failed" {
			t.Fatal(p.opState(sub.Operation))
		}
	})
}

func TestLostJobRedrivenBySweeper(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.r.cfg.StallWindow = time.Minute
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		for _, c := range p.takeJobs(JobApply) { // the job is lost: it ran and vanished without driving the steps
			err := p.db.WithTenant(context.Background(), p.tn, func(ctx context.Context, tx store.Tx) error { return jobs.Complete(ctx, tx, c.Ref) })
			if err != nil {
				t.Fatal(err)
			}
		}
		p.exec(`UPDATE public.operations SET updated_at = now() - interval '1 hour'`)
		p.exec(`UPDATE public.operation_steps SET updated_at = now() - interval '1 hour'`)
		if err := p.r.Sweep(context.Background(), p.tn, p.r.txFor(p.tn)); err != nil {
			t.Fatal(err)
		}
		if n := len(p.takeJobs(JobApply)); n != 1 {
			t.Fatalf("sweeper did not re-drive: %d jobs", n)
		}
		_ = sub
	})
}

func TestSweepSettlesFinishedOperationAndDropsExpiredSecrets(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{secretIn: true})
		r := p.req(itemIn{GUID: "a", Want: "n"})
		r.Secrets = map[int]secret.Secret{0: secret.FromBytes([]byte("Sup3rSecret!"))}
		sub, err := p.r.SubmitDirectory(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		if n := p.owner(`SELECT count(*) FROM public.operation_secrets`)[0]; n != "1" {
			t.Fatalf("secrets = %s", n)
		}
		if blob := p.owner(`SELECT encode(sealed_secret, 'escape') FROM public.operation_secrets`)[0]; strings.Contains(blob, "Sup3rSecret") {
			t.Fatal("secret stored in the clear")
		}
		if in := p.owner(`SELECT COALESCE(encode(input, 'escape'), 'NULL') FROM public.operations`)[0]; in != "NULL" {
			t.Fatalf("a secret-input operation keeps its input: %s", in)
		}
		p.exec(`UPDATE public.operation_secrets SET expires_at = now() - interval '1 second'`)
		p.runChunks(sub.Operation)
		if got := p.stepRow(sub.Operation, 0); got != "failed|secret_expired|1|false" {
			t.Fatalf("expired secret: %s", got)
		}
		if p.dir.applies["a"] != 0 {
			t.Fatal("wrote with an expired secret")
		}
	})
}

func TestSecretUsedThenDeleted(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{secretIn: true})
		r := p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"})
		r.Secrets = map[int]secret.Secret{0: secret.FromBytes([]byte("pw-a")), 1: secret.FromBytes([]byte("pw-b"))}
		sub, err := p.r.SubmitDirectory(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		p.runChunks(sub.Operation)
		if p.opState(sub.Operation) != "succeeded" || p.dir.secret == "" {
			t.Fatalf("state %s secret %q", p.opState(sub.Operation), p.dir.secret)
		}
		if n := p.owner(`SELECT count(*) FROM public.operation_secrets`)[0]; n != "0" {
			t.Fatalf("secrets left after success: %s", n)
		}
		if !p.dir.kept.IsEmpty() {
			t.Fatal("the step's secret was not destroyed after the step")
		}
		if err := p.d.ExecOwner(context.Background(), `SELECT 1`); err != nil {
			t.Fatal(err)
		}
	})
}

func TestADTargetWithoutNCIsBlockedAtPlan(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.noNC = true
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		if err != nil {
			t.Fatal(err)
		}
		if sub.Blocked != 1 || sub.Planned != 0 {
			t.Fatalf("sub = %+v", sub)
		}
		if n := len(p.takeJobs(JobApply)); n != 0 {
			t.Fatalf("apply jobs = %d", n)
		}
		if p.dir.applies["a"] != 0 {
			t.Fatal("an unpinned AD target was applied")
		}
	})
}

// completedEnvelope returns the operation's single operation.completed envelope.
func (p *prig) completedEnvelope(id step.OperationID) audit.Envelope {
	p.t.Helper()
	rows := p.owner(`SELECT encode(envelope, 'hex') FROM public.audit_event WHERE kind = 'operation.completed' AND event_id LIKE $1`, "op-"+string(id)+"-%")
	if len(rows) != 1 {
		p.t.Fatalf("operation.completed events for %s = %d, want exactly 1", id, len(rows))
	}
	raw, err := hex.DecodeString(rows[0])
	if err != nil {
		p.t.Fatal(err)
	}
	env, err := audit.ParseEnvelope(raw)
	if err != nil {
		p.t.Fatal(err)
	}
	return env
}

// T-0477: a plan whose every item is refused by authorisation is a denied attempt; a technical block
// (facts, pinning) stays a failure.
func TestPlanRefusalAuditOutcome(t *testing.T) {
	cases := []struct {
		name        string
		setup       func(p *prig)
		wantOutcome string
		wantReason  string
		wantTarget  string
	}{
		{"scope denied", func(p *prig) {
			p.r.cfg.Authz.(*authzFake).denyAt.Store(2) // role lost between preauth (call 1) and plan
		}, "denied", "denied", "a"},
		{"tier0", func(p *prig) { p.r.cfg.Facts = factsFake{tier0: true} }, "denied", "tier0", "a"},
		{"facts unavailable", func(p *prig) { p.r.cfg.Facts = factsFake{errOn: map[string]bool{"a": true}} }, "failure", "plan_failed", ""},
		{"no pin", func(p *prig) { p.dir.noNC = true }, "failure", "plan_failed", ""},
	}
	for _, c := range cases {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			p := newPRig(t, s, rigOpt{})
			c.setup(p)
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if sub.State != OpPlanFailed || sub.Blocked != 1 {
				t.Fatalf("%s: sub = %+v", c.name, sub)
			}
			env := p.completedEnvelope(sub.Operation)
			if env.Outcome != c.wantOutcome || env.Reason != c.wantReason || env.TargetGUID != c.wantTarget {
				t.Fatalf("%s: outcome/reason/target = %s/%s/%s, want %s/%s/%s", c.name, env.Outcome, env.Reason, env.TargetGUID, c.wantOutcome, c.wantReason, c.wantTarget)
			}
			if env.Requester.ID == "" {
				t.Fatalf("%s: no actor on the event", c.name)
			}
		})
	}
}

// refusedEvents returns "guid/reason/outcome" of each operation.refused event of the operation.
func (p *prig) refusedEvents(id step.OperationID) []string {
	p.t.Helper()
	rows := p.owner(`SELECT encode(envelope, 'hex') FROM public.audit_event WHERE kind = 'operation.refused' AND event_id LIKE $1 ORDER BY event_id`, "op-"+string(id)+"-%")
	var out []string
	for _, h := range rows {
		raw, err := hex.DecodeString(h)
		if err != nil {
			p.t.Fatal(err)
		}
		env, err := audit.ParseEnvelope(raw)
		if err != nil {
			p.t.Fatal(err)
		}
		if env.Requester.ID == "" {
			p.t.Fatal("refused event without an actor")
		}
		out = append(out, env.TargetGUID+"/"+env.Reason+"/"+env.Outcome)
	}
	return out
}

// T-0482: every item refused by authorisation at plan has its own denied event, however the rest of
// the plan went, and the target named by operation.completed is not repeated.
func TestPlanRefusalsAreAudited(t *testing.T) {
	cases := []struct {
		name      string
		facts     factsFake
		items     []itemIn
		wantState string
		wantOut   string
		wantRsn   string
		want      []string
	}{
		{"tier0 mixed with facts unavailable", factsFake{tier0On: map[string]bool{"a": true}, errOn: map[string]bool{"b": true}},
			[]itemIn{{GUID: "a", Want: "n"}, {GUID: "b", Want: "n"}}, "plan_failed", "failure", "plan_failed", []string{"a/tier0/denied"}},
		{"tier0 alongside a planned item", factsFake{tier0On: map[string]bool{"b": true}},
			[]itemIn{{GUID: "a", Want: "n"}, {GUID: "b", Want: "n"}}, "queued", "", "", []string{"b/tier0/denied"}},
		{"all refused: one event per target", factsFake{tier0On: map[string]bool{"a": true, "b": true}},
			[]itemIn{{GUID: "a", Want: "n"}, {GUID: "b", Want: "n"}}, "plan_failed", "denied", "tier0", []string{"b/tier0/denied"}},
	}
	for _, c := range cases {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			p := newPRig(t, s, rigOpt{})
			p.r.cfg.Facts = c.facts
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(c.items...))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if string(sub.State) != c.wantState {
				t.Fatalf("%s: state %s", c.name, sub.State)
			}
			if got := p.refusedEvents(sub.Operation); !slices.Equal(got, c.want) {
				t.Fatalf("%s: refused events = %v, want %v", c.name, got, c.want)
			}
			if c.wantOut != "" {
				env := p.completedEnvelope(sub.Operation)
				if env.Outcome != c.wantOut || env.Reason != c.wantRsn {
					t.Fatalf("%s: completed = %s/%s", c.name, env.Outcome, env.Reason)
				}
			}
		})
	}
}

func TestSlotLimit(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{slots: 1})
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
		p.claimOnly(sub.Operation)
		err := p.r.txFor(p.tn)(context.Background(), func(ctx context.Context, tx store.Tx) error {
			_, err := p.r.claimNext(ctx, tx, p.tn, string(sub.Operation), 0, 0)
			return err
		})
		if !errors.Is(err, errBusy) {
			t.Fatalf("second claim on a full DC = %v", err)
		}
	})
}

func TestGateErrorLeavesOperationPlannedAndAlerts(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{gate: holdGate{err: errors.New("gate down")}})
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		if !errors.Is(err, ErrGate) {
			t.Fatalf("err = %v", err)
		}
		if p.opState(sub.Operation) != "planned" || len(p.alerts.reasons()) != 1 {
			t.Fatalf("state %s alerts %v", p.opState(sub.Operation), p.alerts.reasons())
		}
		if n := len(p.takeJobs(JobApply)); n != 0 {
			t.Fatal("an unapproved operation has jobs")
		}
	})
}

var bob = authority.Principal{ID: "bob", Kind: authority.Human}

func TestKernelHolds(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		t.Run("automation over max_objects is held", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{})
			r := p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"})
			r.Origin, r.MaxObjects = OriginAutomation, 1
			r.Actor = authority.Chain{Requester: authority.Principal{ID: "pol", Kind: authority.Automation}}
			sub, err := p.r.SubmitDirectory(context.Background(), r)
			if err != nil || sub.State != OpAwaitingApproval || sub.Hold != HoldBlastRadius {
				t.Fatalf("%+v %v", sub, err)
			}
		})
		t.Run("irreversible with the tenant setting is held", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{irrev: true, class: Irreversible})
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
			if err != nil || sub.Hold != HoldIrreversible {
				t.Fatalf("%+v %v", sub, err)
			}
		})
		t.Run("a StepUp action started by a token is held; a human without step-up is refused", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{stepUp: true})
			r := p.req(itemIn{GUID: "a", Want: "n"})
			r.Actor = authority.Chain{Requester: authority.Principal{ID: "tok", Kind: authority.APIToken}}
			sub, err := p.r.SubmitDirectory(context.Background(), r)
			if err != nil || sub.Hold != HoldStepUp {
				t.Fatalf("%+v %v", sub, err)
			}
			if _, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"})); !errors.Is(err, ErrDenied) {
				t.Fatalf("human without step-up: %v", err)
			}
		})
		t.Run("StepUpWhen: true is refused for a human and held for a token; false needs neither (TM-D30)", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{stepUpWhen: wantsExt})
			tok := authority.Chain{Requester: authority.Principal{ID: "tok", Kind: authority.APIToken}}
			// predicate true
			r := p.req(itemIn{GUID: "a", Want: "ext"})
			r.Actor = tok
			if sub, err := p.r.SubmitDirectory(context.Background(), r); err != nil || sub.Hold != HoldStepUp {
				t.Fatalf("token, predicate true: %+v %v", sub, err)
			}
			if _, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "b", Want: "ext"})); !errors.Is(err, ErrDenied) {
				t.Fatalf("human without step-up, predicate true: %v", err)
			}
			fresh := p.req(itemIn{GUID: "c", Want: "ext"})
			fresh.FreshStepUp = true
			if sub, err := p.r.SubmitDirectory(context.Background(), fresh); err != nil || sub.Hold == HoldStepUp {
				t.Fatalf("human with step-up, predicate true: %+v %v", sub, err)
			}
			// predicate false
			r = p.req(itemIn{GUID: "d", Want: "int"})
			r.Actor = tok
			if sub, err := p.r.SubmitDirectory(context.Background(), r); err != nil || sub.Hold == HoldStepUp {
				t.Fatalf("token, predicate false: %+v %v", sub, err)
			}
			if sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "e", Want: "int"})); err != nil || sub.Hold == HoldStepUp {
				t.Fatalf("human, predicate false: %+v %v", sub, err)
			}
		})
		t.Run("StepUpWhen: a predicate error fails closed", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{stepUpWhen: func(Input) (bool, error) { return false, errors.New("boom") }})
			if _, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"})); !errors.Is(err, ErrDenied) {
				t.Fatalf("human: %v", err)
			}
			r := p.req(itemIn{GUID: "a", Want: "n"})
			r.Actor = authority.Chain{Requester: authority.Principal{ID: "tok", Kind: authority.APIToken}}
			if sub, err := p.r.SubmitDirectory(context.Background(), r); err != nil || sub.Hold != HoldStepUp {
				t.Fatalf("token: %+v %v", sub, err)
			}
		})
		t.Run("undo of an operation that needed approval is held", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{})
			r := p.req(itemIn{GUID: "a", Want: "n"})
			r.Origin, r.UndoNeededApproval = OriginUndo, true
			sub, err := p.r.SubmitDirectory(context.Background(), r)
			if err != nil || sub.Hold != HoldUndoNeededAppr {
				t.Fatalf("%+v %v", sub, err)
			}
		})
	})
}

func TestApprovals(t *testing.T) {
	human := Approval{Principal: bob, Interactive: true}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		held := func(t *testing.T, o rigOpt) (*prig, Submission) {
			o.gate = holdGate{route: Route{Kind: RouteHold, Ref: o.ref}}
			p := newPRig(t, s, o)
			r := p.req(itemIn{GUID: "a", Want: "n"})
			r.FreshStepUp = true
			sub, err := p.r.SubmitDirectory(context.Background(), r)
			if err != nil || sub.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", sub, err)
			}
			return p, sub
		}
		ctx := context.Background()
		t.Run("a directory-admitted human approves; the operation is queued", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			got, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human)
			if err != nil || got.State != OpQueued {
				t.Fatalf("%+v %v", got, err)
			}
			if p.events("operation.approved") != 1 {
				t.Fatal("approval not recorded")
			}
		})
		t.Run("StepUpWhen: an approval of an operation whose input trips the predicate needs a fresh step-up", func(t *testing.T) {
			ext := func(t *testing.T, want string) (*prig, Submission) {
				o := rigOpt{stepUpWhen: wantsExt, gate: holdGate{route: Route{Kind: RouteHold}}}
				p := newPRig(t, s, o)
				r := p.req(itemIn{GUID: "a", Want: want})
				r.FreshStepUp = true
				sub, err := p.r.SubmitDirectory(context.Background(), r)
				if err != nil || sub.State != OpAwaitingApproval {
					t.Fatalf("%+v %v", sub, err)
				}
				return p, sub
			}
			p, sub := ext(t, "ext")
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); !errors.Is(err, ErrStepUpRequired) {
				t.Fatalf("predicate true, no step-up: %v", err)
			}
			if got, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, Approval{Principal: bob, Interactive: true, FreshStepUp: true}); err != nil || got.State != OpQueued {
				t.Fatalf("predicate true, step-up: %+v %v", got, err)
			}
			p, sub = ext(t, "int")
			if got, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); err != nil || got.State != OpQueued {
				t.Fatalf("predicate false: %+v %v", got, err)
			}
		})
		t.Run("refusals", func(t *testing.T) {
			p, sub := held(t, rigOpt{stepUp: true})
			id := string(sub.Operation)
			for name, c := range map[string]struct {
				hash string
				ap   Approval
				want error
			}{
				"stale plan hash":   {"deadbeef", human, ErrStalePlanHash},
				"the initiator":     {sub.PlanHash, Approval{Principal: alice.Requester, Interactive: true, FreshStepUp: true}, ErrSelfApproval},
				"a token":           {sub.PlanHash, Approval{Principal: authority.Principal{ID: "t", Kind: authority.APIToken}, Interactive: true}, ErrNotHuman},
				"a non-interactive": {sub.PlanHash, Approval{Principal: bob}, ErrNotHuman},
				"no fresh step-up":  {sub.PlanHash, human, ErrStepUpRequired},
			} {
				if _, err := p.r.Approve(ctx, p.tn, id, c.hash, c.ap); !errors.Is(err, c.want) {
					t.Errorf("%s: %v, want %v", name, err, c.want)
				}
			}
			if p.opState(sub.Operation) != "awaiting_approval" {
				t.Fatal("a refusal moved the operation")
			}
		})
		for _, dir := range []string{"approver-created-requester", "requester-created-approver"} {
			t.Run("sock puppet "+dir, func(t *testing.T) {
				p, sub := held(t, rigOpt{})
				if dir == "approver-created-requester" {
					p.prov.tied[[2]authority.PrincipalID{"bob", "alice"}] = true
				} else {
					p.prov.tied[[2]authority.PrincipalID{"alice", "bob"}] = true
				}
				if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); !errors.Is(err, ErrSockPuppet) {
					t.Fatalf("err = %v", err)
				}
				if got := p.alerts.reasons(); len(got) == 0 || got[len(got)-1] != "sock_puppet_approval" {
					t.Fatalf("alerts = %v", got)
				}
			})
		}
		t.Run("a provenance error fails closed", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			p.prov.err = errors.New("db down")
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); !errors.Is(err, ErrSockPuppet) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("an unexplained group membership is allowed and alerts", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			p.prov.unexplained = true
			got, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human)
			if err != nil || got.State != OpQueued {
				t.Fatalf("%+v %v", got, err)
			}
			if a := p.alerts.reasons(); len(a) == 0 || a[len(a)-1] != "approver_membership_unexplained" {
				t.Fatalf("alerts = %v", a)
			}
		})
		t.Run("an approver outside the scope is refused", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			p.r.cfg.Authz.(*authzFake).deny = map[authority.PrincipalID]bool{"bob": true}
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); !errors.Is(err, ErrNotApprover) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("a re-plan with the same hash keeps the approval", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); err != nil {
				t.Fatal(err)
			}
			p.exec(`UPDATE public.operations SET state = 'approved'`) // as if re-planned before the jobs ran
			again, err := p.r.Replan(ctx, p.tn, string(sub.Operation))
			if err != nil || again.PlanHash != sub.PlanHash || again.State != OpQueued {
				t.Fatalf("%+v %v", again, err)
			}
		})
		t.Run("approval needs operation.approve over an item blocked at plan", func(t *testing.T) {
			o := rigOpt{gate: holdGate{route: Route{Kind: RouteHold}}}
			p := newPRig(t, s, o)
			p.r.cfg.Facts = factsFake{errOn: map[string]bool{"b": true}}
			p.r.cfg.Authz.(*authzFake).denyAt2 = map[[2]string]bool{{"bob", "b"}: true}
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
			if err != nil || sub.State != OpAwaitingApproval || sub.Blocked != 1 {
				t.Fatalf("%+v %v", sub, err)
			}
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); !errors.Is(err, ErrNotApprover) {
				t.Fatalf("err = %v", err)
			}
			if p.opState(sub.Operation) != "awaiting_approval" {
				t.Fatal("a refused approval moved the operation")
			}
		})
		t.Run("a re-plan that unblocks an item clears the approval", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{gate: holdGate{route: Route{Kind: RouteHold}}})
			p.r.cfg.Facts = factsFake{errOn: map[string]bool{"b": true}} // b cannot be read at plan: blocked
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
			if err != nil || sub.State != OpAwaitingApproval || sub.Blocked != 1 {
				t.Fatalf("%+v %v", sub, err)
			}
			p.r.cfg.Facts = factsFake{} // readable again: the approver is authorised over every item
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); err != nil {
				t.Fatal(err)
			}
			p.exec(`UPDATE public.operations SET state = 'approved'`)
			again, err := p.r.Replan(ctx, p.tn, string(sub.Operation))
			if err != nil || again.PlanHash != sub.PlanHash || again.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", again, err)
			}
			if p.dir.applies["b"] != 0 {
				t.Fatal("b was written under an approval that never covered it")
			}
		})
		t.Run("a Request-held operation is decided only through the gate callback", func(t *testing.T) {
			p, sub := held(t, rigOpt{ref: "REQ-1"})
			id := string(sub.Operation)
			if _, err := p.r.Approve(ctx, p.tn, id, sub.PlanHash, human); !errors.Is(err, ErrApprovalByRequest) {
				t.Fatalf("direct approve: %v", err)
			}
			if err := p.r.Reject(ctx, p.tn, id, human); !errors.Is(err, ErrApprovalByRequest) {
				t.Fatalf("direct reject: %v", err)
			}
			if _, err := p.r.ApproveRequest(ctx, p.tn, id, sub.PlanHash, "REQ-2", p.set(sub, human)); !errors.Is(err, ErrApprovalByRequest) {
				t.Fatalf("wrong request: %v", err)
			}
			if got, err := p.r.ApproveRequest(ctx, p.tn, id, sub.PlanHash, "REQ-1", p.set(sub, human)); err != nil || got.State != OpQueued {
				t.Fatalf("%+v %v", got, err)
			}
		})
		t.Run("reject needs operation.approve over the items", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			p.r.cfg.Authz.(*authzFake).deny = map[authority.PrincipalID]bool{"bob": true}
			if err := p.r.Reject(ctx, p.tn, string(sub.Operation), human); !errors.Is(err, ErrNotApprover) {
				t.Fatalf("err = %v", err)
			}
			if p.opState(sub.Operation) != "awaiting_approval" {
				t.Fatal("an out-of-scope reject moved the operation")
			}
			p.r.cfg.Authz.(*authzFake).deny = nil
			if err := p.r.Reject(ctx, p.tn, string(sub.Operation), human); err != nil || p.opState(sub.Operation) != "rejected" {
				t.Fatalf("%v %s", err, p.opState(sub.Operation))
			}
		})
		t.Run("a re-plan with a changed hash clears the approval", func(t *testing.T) {
			p, sub := held(t, rigOpt{})
			if _, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, human); err != nil {
				t.Fatal(err)
			}
			p.exec(`UPDATE public.operations SET state = 'approved'`)
			p.dir.set("a", "drifted") // the before-state in the plan changes
			again, err := p.r.Replan(ctx, p.tn, string(sub.Operation))
			if err != nil || again.PlanHash == sub.PlanHash || again.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", again, err)
			}
		})
	})
}

func TestCancelRunning(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
		p.claimOnly(sub.Operation) // item a is in flight
		if st, err := p.r.Cancel(context.Background(), p.tn, alice, string(sub.Operation)); err != nil || st != OpCancelling {
			t.Fatalf("%s %v", st, err)
		}
		if _, err := p.r.Cancel(context.Background(), p.tn, authority.Chain{Requester: bob}, string(sub.Operation)); !errors.Is(err, ErrDenied) {
			t.Fatalf("a stranger cancelled: %v", err)
		}
		p.runChunks(sub.Operation)
		if p.dir.get("b") != "" {
			t.Fatal("a cancelled operation kept claiming")
		}
	})
}

func TestDeferredVerifyIsDrivenLater(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.mode["a"] = "defer"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		p.runChunks(sub.Operation)
		if got := p.stepRow(sub.Operation, 0); !strings.HasPrefix(got, "applied|") || p.opState(sub.Operation) != "running" {
			t.Fatalf("step %s op %s", got, p.opState(sub.Operation))
		}
		p.dir.mode["verified"] = "yes"
		if err := p.r.Verify(context.Background(), p.tn, p.r.txFor(p.tn), string(sub.Operation)); err != nil {
			t.Fatal(err)
		}
		if p.stepRow(sub.Operation, 0) != "verified||1|false" || p.opState(sub.Operation) != "succeeded" {
			t.Fatalf("step %s op %s", p.stepRow(sub.Operation, 0), p.opState(sub.Operation))
		}
	})
}

// T-0482 security review: refusals with different reasons in one plan each reach the chain exactly
// once with their own reason, whichever order the items come in.
func TestPlanRefusalsKeepEachReason(t *testing.T) {
	for _, order := range [][]string{{"a", "b"}, {"b", "a"}} {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			p := newPRig(t, s, rigOpt{})
			p.r.cfg.Facts = factsFake{tier0On: map[string]bool{"a": true}}
			// Calls 1 and 2 are preauth; a is Tier-0 and never reaches Authorize, so call 3 is b at plan.
			p.r.cfg.Authz.(*authzFake).denyAt.Store(3)
			var items []itemIn
			for _, g := range order {
				items = append(items, itemIn{GUID: g, Want: "n"})
			}
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(items...))
			if err != nil {
				t.Fatal(err)
			}
			if sub.State != OpPlanFailed {
				t.Fatalf("order %v: state %s", order, sub.State)
			}
			seen := map[string][]string{}
			env := p.completedEnvelope(sub.Operation)
			if env.Outcome != "denied" {
				t.Fatalf("order %v: completed outcome %s", order, env.Outcome)
			}
			if env.TargetGUID != "" {
				seen[env.TargetGUID] = append(seen[env.TargetGUID], env.Reason)
			}
			for _, e := range p.refusedEvents(sub.Operation) {
				parts := strings.Split(e, "/")
				seen[parts[0]] = append(seen[parts[0]], parts[1])
			}
			if !slices.Equal(seen["a"], []string{"tier0"}) || !slices.Equal(seen["b"], []string{"denied"}) || len(seen) != 2 {
				t.Fatalf("order %v: events by target = %v", order, seen)
			}
		})
	}
}

// T-0319: the Verify reason tier0_after_write moves a running operation to cancelling in the recording
// transaction, so no later item is started, and raises the critical alert.
func TestTier0AfterWriteCancelsRunningOperation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.mode["a"] = "tier0"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
		p.runChunks(sub.Operation)
		if got := p.stepRow(sub.Operation, 0); got != "verify_failed|tier0_after_write|1|false" {
			t.Fatalf("step a = %s", got)
		}
		if p.dir.get("b") != "" {
			t.Fatal("an item was executed after the tier0_after_write signal")
		}
		if got := p.stepRow(sub.Operation, 1); !strings.HasPrefix(got, "not_run|") {
			t.Fatalf("step b = %s", got)
		}
		if st := p.opState(sub.Operation); st != "cancelled" {
			t.Fatalf("operation = %s", st)
		}
		if got := p.alerts.reasons(); len(got) != 1 || got[0] != ReasonTier0AfterWrite || p.alerts.got[0].Severity != "critical" || p.alerts.got[0].Operation != string(sub.Operation) {
			t.Fatalf("alerts = %+v", p.alerts.got)
		}
		if n := p.events("operation.cancelled"); n != 2 { // the tier0 signal and the completed cancel
			t.Fatalf("operation.cancelled events = %d", n)
		}
		if got := p.owner(`SELECT count(*) FROM public.audit_event WHERE kind = 'operation.cancelled' AND event_id LIKE '%-tier0'`)[0]; got != "1" {
			t.Fatalf("tier0 audit events = %s", got)
		}
	})
}

// The deferred read-back path does the same.
func TestTier0AfterWriteFromDeferredVerify(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.mode["a"] = "defer"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		p.runChunks(sub.Operation)
		p.dir.mode["verified"] = "yes"
		p.dir.mode["a"] = "tier0"
		if err := p.r.Verify(context.Background(), p.tn, p.r.txFor(p.tn), string(sub.Operation)); err != nil {
			t.Fatal(err)
		}
		if got := p.stepRow(sub.Operation, 0); got != "verify_failed|tier0_after_write|1|false" || p.opState(sub.Operation) != "cancelled" {
			t.Fatalf("step %s op %s", got, p.opState(sub.Operation))
		}
		if got := p.alerts.reasons(); len(got) != 1 || got[0] != ReasonTier0AfterWrite {
			t.Fatalf("alerts = %v", got)
		}
	})
}

// A signal that arrives once the operation has settled is only audited; the operation is not
// retroactively cancelled.
func TestTier0AfterWriteOnSettledOperationIsOnlyAudited(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		p.runChunks(sub.Operation)
		if st := p.opState(sub.Operation); st != "succeeded" {
			t.Fatalf("operation = %s", st)
		}
		c := &claimed{key: step.Key{Operation: sub.Operation}}
		err := p.r.txFor(p.tn)(context.Background(), func(ctx context.Context, q store.Tx) error {
			return p.r.cancelOnTier0(ctx, q, p.tn, c, nil, false, func(context.Context, store.Tx, Alert) error { return nil })
		})
		if err != nil {
			t.Fatal(err)
		}
		if st := p.opState(sub.Operation); st != "succeeded" {
			t.Fatalf("settled operation moved to %s", st)
		}
		if got := p.owner(`SELECT count(*) FROM public.audit_event WHERE kind = 'operation.cancelled' AND event_id LIKE '%-tier0'`)[0]; got != "1" {
			t.Fatalf("tier0 audit events = %s", got)
		}
	})
}

const tier0Count = `SELECT count(*) FROM public.audit_event WHERE kind = 'operation.cancelled' AND event_id LIKE '%-tier0'`

// A tier0_after_write verdict from a superseded attempt must not fail open: the step stays as the
// owning attempt recorded it, but the signal is audited, the running operation is cancelled and the
// critical alert is raised (immediate path).
func TestTier0AfterWriteFromSupersededAttempt(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.set("a", "old")
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "new"}, itemIn{GUID: "b", Want: "new"}))
		old := p.claimOnly(sub.Operation)
		p.lapse(sub.Operation)
		p.dir.set("a", "old")
		if _, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil {
			t.Fatal(err)
		}
		before := p.stepRow(sub.Operation, 0)
		if st := p.opState(sub.Operation); st != "running" {
			t.Fatalf("precondition: operation = %s", st)
		}
		spec := recordSpec{applied: true, verifyFailed: ReasonTier0AfterWrite}
		if err := p.r.record(context.Background(), p.tn, p.r.txFor(p.tn), old, spec); err != nil {
			t.Fatal(err)
		}
		if got := p.stepRow(sub.Operation, 0); got != before {
			t.Fatalf("superseded attempt changed the step: %s -> %s", before, got)
		}
		if st := p.opState(sub.Operation); st != "cancelling" {
			t.Fatalf("operation = %s", st)
		}
		if got := p.alerts.reasons(); len(got) != 1 || got[0] != ReasonTier0AfterWrite || p.alerts.got[0].Severity != "critical" {
			t.Fatalf("alerts = %+v", p.alerts.got)
		}
		if got := p.owner(tier0Count)[0]; got != "1" {
			t.Fatalf("tier0 audit events = %s", got)
		}
		if got := p.owner(`SELECT count(*) FROM public.audit_event WHERE event_id LIKE '%-a1-tier0'`)[0]; got != "1" {
			t.Fatalf("per-attempt event id missing: %s", got)
		}
	})
}

// The same for the deferred read-back path (verifyApplied) when the attempt no longer owns the step.
func TestTier0AfterWriteFromSupersededDeferredVerify(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.mode["a"] = "defer"
		sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
		p.runChunks(sub.Operation)
		c := &claimed{key: step.Key{Operation: sub.Operation}, attempt: 1}
		err := p.r.txFor(p.tn)(context.Background(), func(ctx context.Context, q store.Tx) error {
			op, err := loadOp(ctx, q, p.tn, string(sub.Operation), false)
			if err != nil {
				return err
			}
			act, _ := p.r.cfg.Registry.Lookup(op.Action)
			c.op, c.act, c.d = op, act, act.Describe()
			var plan []byte
			if err := q.QueryRow(ctx, `SELECT plan FROM public.operation_steps WHERE operation_id = $1::uuid`, string(sub.Operation)).Scan(&plan); err != nil {
				return err
			}
			return json.Unmarshal(plan, &c.plan)
		})
		if err != nil {
			t.Fatal(err)
		}
		// A reconciler attempt took the step over; this stale one sees Tier-0 on its read-back.
		p.exec(`UPDATE public.operation_steps SET attempt = 2 WHERE operation_id = $1::uuid`, string(sub.Operation))
		before := p.stepRow(sub.Operation, 0)
		p.dir.mode["verified"] = "yes"
		p.dir.mode["a"] = "tier0"
		if err := p.r.verifyApplied(context.Background(), p.tn, p.r.txFor(p.tn), c); err != nil {
			t.Fatal(err)
		}
		if got := p.stepRow(sub.Operation, 0); got != before {
			t.Fatalf("superseded attempt changed the step: %s -> %s", before, got)
		}
		if st := p.opState(sub.Operation); st != "cancelling" {
			t.Fatalf("operation = %s", st)
		}
		if got := p.alerts.reasons(); len(got) != 1 || got[0] != ReasonTier0AfterWrite {
			t.Fatalf("alerts = %v", got)
		}
		if got := p.owner(tier0Count)[0]; got != "1" {
			t.Fatalf("tier0 audit events = %s", got)
		}
	})
}

// tenantPin records the tenant the runner puts on the ctx it hands to Pin.
type tenantPin struct{ got string }

func (t *tenantPin) Pin(ctx context.Context, _ string, _ authority.NamingContextID, _ string) (DCPin, error) {
	t.got, _ = authority.TenantFrom(ctx)
	return DCPin{Host: "dc1.example.test", DSAGUID: "11111111-2222-3333-4444-555555555555"}, nil
}

// The pinner always sees the operation's own tenant, even when the caller's ctx carries another one.
func TestPinnerReceivesOperationTenant(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		tp := &tenantPin{}
		p := newPRig(t, s, rigOpt{pinner: tp})
		p.dir.set("g1", "old")
		ctx := authority.WithTenant(context.Background(), "99999999-9999-9999-9999-999999999999")
		if _, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "g1", Want: "new"})); err != nil {
			t.Fatal(err)
		}
		if tp.got != p.tn.String() {
			t.Fatalf("pinner saw tenant %q, want the operation's %q", tp.got, p.tn.String())
		}
	})
}

// wantsExt is the test predicate: step-up is required when any item wants "ext".
func wantsExt(in Input) (bool, error) {
	var v dirIn
	if err := json.Unmarshal(in, &v); err != nil {
		return false, err
	}
	for _, it := range v.Items {
		if it.Want == "ext" {
			return true, nil
		}
	}
	return false, nil
}

type siteHints struct {
	sites []string
	err   error
	calls int
}

func (h *siteHints) PreferredSites(context.Context, authority.Chain) ([]string, error) {
	h.calls++
	return h.sites, h.err
}

// sitePin implements SitePinner and records what it was asked; plain Pin must not be used when a hint exists.
type sitePin struct {
	pinFake
	got   []string
	plain int
}

func (s *sitePin) Pin(ctx context.Context, c string, nc authority.NamingContextID, prev string) (DCPin, error) {
	s.plain++
	return s.pinFake.Pin(ctx, c, nc, prev)
}

func (s *sitePin) PinPreferring(ctx context.Context, c string, nc authority.NamingContextID, prev string, sites []string) (DCPin, error) {
	s.got = sites
	return s.pinFake.Pin(ctx, c, nc, prev)
}

// ADM-133: the requester's site preference reaches the pinner, once per plan, and a plan with no
// preference pins exactly as before.
func TestSitePreferenceReachesPinner(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		sp, h := &sitePin{}, &siteHints{sites: []string{"Branch", "HQ"}}
		p := newPRig(t, s, rigOpt{pinner: sp, sites: h})
		p.dir.set("g1", "old")
		p.dir.set("g2", "old")
		if _, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}, itemIn{GUID: "g2", Want: "new"})); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(sp.got, []string{"Branch", "HQ"}) || sp.plain != 0 || h.calls != 1 {
			t.Fatalf("pinner got %v (plain Pin %d times), hint read %d times", sp.got, sp.plain, h.calls)
		}
		none, h2 := &sitePin{}, &siteHints{}
		p2 := newPRig(t, s, rigOpt{pinner: none, sites: h2})
		p2.dir.set("g1", "old")
		if _, err := p2.r.SubmitDirectory(context.Background(), p2.req(itemIn{GUID: "g1", Want: "new"})); err != nil {
			t.Fatal(err)
		}
		if none.got != nil || none.plain != 1 {
			t.Fatalf("no preference: PinPreferring got %v, plain Pin %d times", none.got, none.plain)
		}
	})
}

// A hint that cannot be read fails the submit: the setting is not silently dropped.
func TestSitePreferenceReadFailureFailsSubmit(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{sites: &siteHints{err: errors.New("db down")}})
		p.dir.set("g1", "old")
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if err == nil {
			t.Fatal("want an error")
		}
		// The DC is pinned before the row is inserted (ADR-0005 amendment M2b-F4K P4): nothing is persisted.
		if n := p.owner(`SELECT count(*)::text FROM public.operations`)[0]; sub.Operation != "" || n != "0" {
			t.Fatalf("operation %q, %s rows persisted after a failed hint read", sub.Operation, n)
		}
	})
}

// T-1636: every Action hook that reaches the directory runs under the operation's tenant on its context
// (the connection is resolved from it). Without it the first real write failed outcome_unknown.
func TestActionHooksRunUnderTheOperationsTenant(t *testing.T) {
	want := func(t *testing.T, p *prig, hooks ...string) {
		t.Helper()
		for _, h := range hooks {
			if got, ok := p.dir.ctxTenant[h]; !ok || got != p.tn.String() {
				t.Errorf("%s hook ran with tenant %q (called %v), want %s", h, got, ok, p.tn)
			}
		}
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		t.Run("apply and verify", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{})
			p.dir.set("g1", "old")
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
			if err != nil {
				t.Fatal(err)
			}
			p.runChunks(sub.Operation)
			want(t, p, "apply", "verify")
		})
		t.Run("observe after a transient apply", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{attempts: 3})
			p.dir.set("a", "old")
			p.dir.mode["a"] = "transient_after"
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "new"}))
			if err != nil {
				t.Fatal(err)
			}
			p.runChunks(sub.Operation)
			want(t, p, "observe")
		})
		t.Run("reconcile observe", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{})
			p.dir.set("g1", "old")
			sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
			if err != nil {
				t.Fatal(err)
			}
			p.claimOnly(sub.Operation)
			p.dir.set("g1", "new")
			p.lapse(sub.Operation)
			if n, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil || n != 1 {
				t.Fatalf("reconcile = %d %v", n, err)
			}
			want(t, p, "observe", "verify")
		})
		t.Run("deferred verify", func(t *testing.T) {
			p := newPRig(t, s, rigOpt{})
			p.dir.mode["a"] = "defer"
			sub, _ := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "a", Want: "n"}))
			p.runChunks(sub.Operation)
			p.dir.mu.Lock()
			p.dir.ctxTenant = nil
			p.dir.mu.Unlock()
			p.dir.mode["verified"] = "yes"
			if err := p.r.Verify(context.Background(), p.tn, p.r.txFor(p.tn), string(sub.Operation)); err != nil {
				t.Fatal(err)
			}
			want(t, p, "verify")
		})
	})
}

// AC1/AC3 on the Submit path: the Plan's gate carries the stored operation's chain and tenant, and a
// refusal fails the plan as a denied attempt with the gate's code. Removing the Templates binding in
// planAndRoute turns the first case into a nil-gate panic/denial and fails this test.
func TestSubmitBindsTemplateGateAndAuditsRefusal(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		p.dir.tpl = "tpl-1"
		ta := &tmplAuthz{}
		p.r.cfg.TemplateAuthz = ta
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g1", Want: "new"}))
		if err != nil || sub.State != OpQueued {
			t.Fatalf("sub=%+v err=%v", sub, err)
		}
		if ta.calls != 1 || ta.chain.Requester.ID != alice.Requester.ID || ta.tenant != p.tn.String() || ta.template != "tpl-1" {
			t.Fatalf("calls=%d chain=%+v tenant=%q template=%q", ta.calls, ta.chain, ta.tenant, ta.template)
		}

		ta.err = errors.New("not permitted")
		sub, err = p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g2", Want: "x"}))
		if err == nil || sub.State != OpPlanFailed {
			t.Fatalf("refused: sub=%+v err=%v", sub, err)
		}
		env := p.completedEnvelope(sub.Operation)
		if env.Outcome != "denied" || env.Reason != "template_not_permitted" || env.Requester.ID == "" {
			t.Fatalf("audit = %s/%s", env.Outcome, env.Reason)
		}

		// No TemplateAuthz at all: fail closed, same refusal.
		p.r.cfg.TemplateAuthz = nil
		sub, err = p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: "g3", Want: "x"}))
		if err == nil || sub.State != OpPlanFailed || p.completedEnvelope(sub.Operation).Reason != "template_not_permitted" {
			t.Fatalf("nil authz: sub=%+v err=%v", sub, err)
		}
	})
}

// scopeFake is an inventory that knows every object, in "dc=example", with a complete ancestry.
type scopeFake struct{}

func (scopeFake) InventoryFacts(_ context.Context, _ store.Tx, _ tenant.ID, qs []authority.FactsQuery) ([]InventoryFacts, error) {
	out := make([]InventoryFacts, len(qs))
	for i := range qs {
		out[i] = InventoryFacts{Found: true, NC: "dc=example", Facts: authority.Facts{Exists: true, AncestorsComplete: true}}
	}
	return out, nil
}
