package connection_test

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/rightstate"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"github.com/skenzeriq/activediq/migrations"
)

const (
	famR3 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE
	famR4 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R4_ACCOUNT_STATE
	famR9 = connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE
)

// judged is a passing run asked for every write family, which judged each one on each root and
// found nothing missing.
func judged(roots ...string) connection.VerifyResult {
	r := passing()
	r.EnabledFamilies = writechange.WriteFamilies()
	for _, g := range roots {
		r.Roots = append(r.Roots, connection.RootEvaluation{Root: g, Outcome: connection.RootEvaluated})
		for _, f := range r.EnabledFamilies {
			r.Evidence = append(r.Evidence, connection.FamilyEvidence{Family: f, Root: g})
		}
	}
	return r
}

func health(t *testing.T, e *env, tid tenant.ID, id connection.ID) connection.Health {
	t.Helper()
	// withFindings false: the states are for every reader.
	h, err := e.reg.Health(context.Background(), tid, id, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// allFamilies asserts every write family reads want. Anything but verified is a refusal for the gate.
func allFamilies(t *testing.T, h connection.Health, want rightstate.State) {
	t.Helper()
	for _, f := range writechange.WriteFamilies() {
		if got := h.Family(f); got != want {
			t.Errorf("%s = %s, want %s", f, got, want)
		}
	}
}

func (e *svcEnv) verify(t *testing.T, tid tenant.ID, id connection.ID, r connection.VerifyResult) connection.VerificationID {
	t.Helper()
	e.cl.set(r, nil)
	out, err := e.svc.Verify(context.Background(), tid, id, connection.KindOnboarding, human("alice"))
	if err != nil {
		t.Fatal(err)
	}
	return out.Verification.ID
}

func (e *env) forceRoot(t *testing.T, tid tenant.ID, id connection.ID, root string) {
	t.Helper()
	if _, err := e.raw(tid, `INSERT INTO public.connection_managed_roots (tenant_id, connection_id, root_guid, added_by, added_at)
		VALUES ($1::uuid, $2::uuid, $3, 'x', now())`, tid.String(), string(id), root); err != nil {
		t.Fatal(err)
	}
}

// A1: with no managed root every write family reads not_checked, whatever the run claims to have judged.
func TestNoManagedRootsAllWriteFamiliesNotChecked(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		a := e.draft(t)
		b, err := e.reg.Create(ctx, e.b, forest("other"))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			tid tenant.ID
			id  connection.ID
		}{{e.a, a.ID}, {e.b, b.ID}} {
			allFamilies(t, health(t, e.env, c.tid, c.id), rightstate.NotChecked) // never verified
			e.verify(t, c.tid, c.id, judged(rootOU1))                            // evidence for a root nobody manages
			h := health(t, e.env, c.tid, c.id)
			if !h.WriteGateOpen {
				t.Fatalf("control: the gate is closed: %+v", h)
			}
			allFamilies(t, h, rightstate.NotChecked)
			if h.Family(famR9) != rightstate.NotChecked || h.ReportsRead != rightstate.NotChecked {
				t.Fatalf("r9 = %s reports = %s", h.Family(famR9), h.ReportsRead)
			}
		}
	})
}

// A3: a Tier-0 root forced into the table never verifies a family, even if a run claims evidence on it.
func TestForcedTier0RootNeverVerifies(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		c := e.draft(t)
		e.forceRoot(t, e.a, c.ID, rootHead)

		skipped := judged()
		skipped.Roots = []connection.RootEvaluation{{Root: rootHead, Outcome: connection.RootTier0Skipped}}
		e.verify(t, e.a, c.ID, skipped)
		if got := e.cl.reqs[len(e.cl.reqs)-1].ManagedRoots; !slices.Equal(got, []string{rootHead}) {
			t.Fatalf("control: the run was asked about %v", got)
		}
		h := health(t, e.env, e.a, c.ID)
		allFamilies(t, h, rightstate.NotChecked)
		if h.ReportsRead != rightstate.NotChecked {
			t.Fatalf("reports = %s", h.ReportsRead)
		}

		lying := judged(rootHead)
		lying.Roots[0].Outcome = connection.RootTier0Skipped
		e.verify(t, e.a, c.ID, lying)
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.NotChecked)

		// Control: the outcome is the only thing that held it back.
		e.verify(t, e.a, c.ID, judged(rootHead))
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.Verified)
	})
}

// B15: a root that verified and later reads Tier-0 gives no evidence any more.
func TestStoredRootTurnedTier0NotChecked(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		c := e.draft(t)
		e.seedRoots(t, e.a, c.ID, rootOU1)
		e.verify(t, e.a, c.ID, judged(rootOU1))
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.Verified)

		turned := judged(rootOU1)
		turned.Roots[0].Outcome = connection.RootTier0Skipped
		e.verify(t, e.a, c.ID, turned)
		h := health(t, e.env, e.a, c.ID)
		allFamilies(t, h, rightstate.NotChecked)
		if h.ReportsRead != rightstate.NotChecked {
			t.Fatalf("reports = %s", h.ReportsRead)
		}
	})
}

// A5b: a run is asked about the stored roots.
func TestRunAsksAboutStoredManagedRoots(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		c := e.draft(t)
		if err := e.setRoots(t, c.ID, rootOU1, rootOU2); err != nil {
			t.Fatal(err)
		}
		e.verify(t, e.a, c.ID, judged(rootOU1, rootOU2))
		for _, r := range e.cl.reqs {
			if !slices.Equal(r.ManagedRoots, []string{rootOU1, rootOU2}) {
				t.Fatalf("run asked about %v", r.ManagedRoots)
			}
		}
	})
}

// A5b: the stored run records the families asked, the evidence, the root outcomes and each missing
// finding's family.
func TestFindingFamilyStored(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		if err := e.setRoots(t, c.ID, rootOU1); err != nil {
			t.Fatal(err)
		}
		r := judged(rootOU1)
		r.Findings = []connection.Finding{{Check: "V9", Code: "missing.family_right", Kind: connection.FindingMissingRight,
			Severity: connection.SeverityWarn, ObjectGUID: rootOU1, Family: famR4, Fingerprint: fp("r4")}}
		vid := e.verify(t, e.a, c.ID, r)

		var v connection.Verification
		if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx store.Tx) (err error) {
			v, err = connection.Store{}.GetVerification(ctx, tx, c.ID, vid, true)
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(v.Findings) != 1 || v.Findings[0].Family != famR4 {
			t.Fatalf("findings = %+v", v.Findings)
		}
		if !slices.Equal(v.EnabledFamilies, r.EnabledFamilies) || !slices.Equal(v.Evidence, r.Evidence) || !slices.Equal(v.Roots, r.Roots) {
			t.Fatalf("asked %v evidence %v roots %v", v.EnabledFamilies, v.Evidence, v.Roots)
		}
		h := health(t, e.env, e.a, c.ID)
		if h.Family(famR4) != rightstate.Missing || h.Family(famR3) != rightstate.Verified {
			t.Fatalf("r4 = %s r3 = %s", h.Family(famR4), h.Family(famR3))
		}
	})
}

type askScope struct{}

func (askScope) VerifyScope(context.Context, connection.Connection) (client.VerifyScope, error) {
	return client.VerifyScope{EnabledFamilies: writechange.WriteFamilies()}, nil
}

func pbGUID(t *testing.T, s string) *connectorv1.Guid {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	return &connectorv1.Guid{Value: b}
}

// A V9 excess finding tagged R3 on the wire is stored with family 0 and does not change R3's state.
func TestExcessFindingStoresNoFamily(t *testing.T) {
	const run = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		if err := e.setRoots(t, c.ID, rootOU1); err != nil {
			t.Fatal(err)
		}
		var checks []*connectorv1.CheckResult
		for n := connectorv1.VerificationCheck_VERIFICATION_CHECK_V1_LOCATE; n <= connectorv1.VerificationCheck_VERIFICATION_CHECK_V9_EXCESS_IN_MANAGED_OUS; n++ {
			checks = append(checks, &connectorv1.CheckResult{Check: n, Outcome: connectorv1.CheckOutcome_CHECK_OUTCOME_PASS})
		}
		var evidence []*connectorv1.FamilyEvidence
		for _, f := range writechange.WriteFamilies() {
			evidence = append(evidence, &connectorv1.FamilyEvidence{Family: f, Root: pbGUID(t, rootOU1)})
		}
		print32, err := hex.DecodeString(fp("excess"))
		if err != nil {
			t.Fatal(err)
		}
		stream := &replay{msgs: []*connectorv1.VerifyConnectionResponse{
			{Event: &connectorv1.VerifyConnectionResponse_Header{Header: &connectorv1.VerificationHeader{
				VerificationId: pbGUID(t, run), CheckListVersion: "1"}}},
			{Event: &connectorv1.VerifyConnectionResponse_Findings{Findings: &connectorv1.FindingsChunk{Findings: []*connectorv1.RightsFinding{{
				Check: connectorv1.VerificationCheck_VERIFICATION_CHECK_V9_EXCESS_IN_MANAGED_OUS,
				Kind:  connectorv1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: connectorv1.FindingSeverity_FINDING_SEVERITY_WARN,
				Code: "over.managed_ou_write_dacl", Object: pbGUID(t, rootOU1), Family: famR3, Fingerprint: print32}}}}},
			{Event: &connectorv1.VerifyConnectionResponse_Completed{Completed: &connectorv1.VerificationCompleted{
				Verdict: connectorv1.VerificationVerdict_VERIFICATION_VERDICT_PASS, Checks: checks, FindingCount: 1,
				DirectoryIdentity: &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{
					AdForest: &connectorv1.AdForestIdentity{ForestRootNcGuid: pbGUID(t, forestRoot)}}},
				FamilyEvidence: evidence,
				RootEvaluations: []*connectorv1.RootEvaluation{{Root: pbGUID(t, rootOU1),
					Outcome: connectorv1.RootOutcome_ROOT_OUTCOME_EVALUATED}},
			}}},
		}}
		cl := client.New(client.WithVerifyTransport(stream), client.WithVerifyScope(askScope{}))
		res, err := cl.VerifyConnection(ctx, connection.VerifyRequest{Connection: c, Kind: connection.KindManual,
			VerificationID: run, ManagedRoots: []string{rootOU1}})
		if err != nil {
			t.Fatal(err)
		}
		vid := e.verify(t, e.a, c.ID, res)

		var v connection.Verification
		if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx store.Tx) (err error) {
			v, err = connection.Store{}.GetVerification(ctx, tx, c.ID, vid, true)
			return
		}); err != nil {
			t.Fatal(err)
		}
		if len(v.Findings) != 1 || v.Findings[0].Family != 0 {
			t.Fatalf("findings = %+v", v.Findings)
		}
		h := health(t, e.env, e.a, c.ID)
		if h.ExcessiveCount != 1 || h.MissingCount != 0 || h.Family(famR3) != rightstate.Verified {
			t.Fatalf("excess %d missing %d r3 %s", h.ExcessiveCount, h.MissingCount, h.Family(famR3))
		}
	})
}

// A10: evidence older than the last change of the roots says nothing, even for the same set.
func TestRootsChangedInvalidatesEvidence(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		e.cl.set(judged(rootOU1), nil)
		if err := e.setRoots(t, c.ID, rootOU1); err != nil {
			t.Fatal(err)
		}
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.Verified)

		// A run in flight keeps the change from being verified, so the newest run predates it.
		if _, err := e.reg.Transition(ctx, e.a, c.ID, connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}
		if err := e.setRoots(t, c.ID, rootOU1); !errors.Is(err, connection.ErrRootsNotVerified) {
			t.Fatalf("err = %v", err)
		}
		h := health(t, e.env, e.a, c.ID)
		allFamilies(t, h, rightstate.NotChecked)
		if h.ReportsRead != rightstate.NotChecked {
			t.Fatalf("reports = %s", h.ReportsRead)
		}

		if _, err := e.reg.Transition(ctx, e.a, c.ID, connection.StateVerifying, connection.StateDraft); err != nil {
			t.Fatal(err)
		}
		e.verify(t, e.a, c.ID, judged(rootOU1))
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.Verified)
	})
}

// A connection taken out of service reads every family not_checked, although its last run verified them.
func TestOutOfServiceConnectionNotVerified(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		e.cl.set(judged(rootOU1), nil)
		if err := e.setRoots(t, c.ID, rootOU1); err != nil {
			t.Fatal(err)
		}
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.Verified) // control: the draft's run
		old, err := e.reg.Health(ctx, e.a, c.ID, false, time.Now().Add(connection.RightsStaleAfter+time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		allFamilies(t, old, rightstate.NotChecked) // stale rights
		e.bind(t, e.a, c.ID)                       // DM-10.I3: the database wants a binding before active
		for _, step := range [][2]connection.State{{connection.StateDraft, connection.StateActive}, {connection.StateActive, connection.StateSuspended}} {
			if _, err := e.reg.Transition(ctx, e.a, c.ID, step[0], step[1]); err != nil {
				t.Fatal(err)
			}
		}
		h := health(t, e.env, e.a, c.ID)
		allFamilies(t, h, rightstate.NotChecked)
		if h.ReportsRead != rightstate.NotChecked {
			t.Fatalf("reports = %s", h.ReportsRead)
		}
	})
}

// The evidence and root-outcome rows of one tenant are invisible to, and unwritable by, another.
func TestVerificationEvidenceTenantIsolation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newRootSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		e.cl.set(judged(rootOU1), nil)
		if err := e.setRoots(t, c.ID, rootOU1); err != nil {
			t.Fatal(err)
		}
		h := health(t, e.env, e.a, c.ID)
		allFamilies(t, h, rightstate.Verified)

		if _, err := e.reg.Health(ctx, e.b, c.ID, true, time.Now()); !errors.Is(err, connection.ErrNotFound) {
			t.Fatalf("other tenant health: %v", err)
		}
		for q, own := range map[string]int64{
			`SELECT 1 FROM public.connection_verification_evidence`: int64(len(writechange.WriteFamilies())),
			`SELECT 1 FROM public.connection_verification_roots`:    1,
		} {
			if got, err := e.raw(e.a, q); err != nil || got != own {
				t.Fatalf("own rows of %s: %d %v", q, got, err)
			}
			if got, err := e.raw(e.b, q); err != nil || got != 0 {
				t.Fatalf("other tenant rows of %s: %d %v", q, got, err)
			}
		}
		// Neither tenant B writing as A, nor B hanging its own row on A's run.
		for _, ins := range []string{
			`INSERT INTO public.connection_verification_evidence (tenant_id, verification_id, family, root_guid, checked_at)
				VALUES ($1::uuid, $2::uuid, 3, $3, now())`,
			`INSERT INTO public.connection_verification_roots (tenant_id, verification_id, root_guid, outcome)
				VALUES ($1::uuid, $2::uuid, $3, 'evaluated')`,
		} {
			for _, as := range []tenant.ID{e.a, e.b} {
				if _, err := e.raw(e.b, ins, as.String(), string(h.LastVerificationID), rootOU2); err == nil {
					t.Fatalf("tenant B wrote a row as %s: %s", as, ins)
				}
			}
		}
		// Control: the same statements succeed for the owning tenant, so the refusals above were isolation.
		for _, ins := range []string{
			`INSERT INTO public.connection_verification_evidence (tenant_id, verification_id, family, root_guid, checked_at)
				VALUES ($1::uuid, $2::uuid, 3, $3, now())`,
			`INSERT INTO public.connection_verification_roots (tenant_id, verification_id, root_guid, outcome)
				VALUES ($1::uuid, $2::uuid, $3, 'evaluated')`,
		} {
			if _, err := e.raw(e.a, ins, e.a.String(), string(h.LastVerificationID), rootOU2); err != nil {
				t.Fatalf("control insert: %v", err)
			}
		}
		allFamilies(t, health(t, e.env, e.a, c.ID), rightstate.Verified)
	})
}

func migrationsWhere(t *testing.T, keep func(string) bool) fstest.MapFS {
	t.Helper()
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	out := fstest.MapFS{}
	for _, n := range names {
		if !keep(n) {
			continue
		}
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		out[n] = &fstest.MapFile{Data: b}
	}
	return out
}

// A9: a connection verified before F11 reads every family not_checked until its next run, although its
// gate is open and roots are set.
func TestPreF11RowsReadNotChecked(t *testing.T) {
	const vid = "99999999-0000-4000-8000-000000000001"
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		if err := d.Apply(ctx, migrationsWhere(t, func(n string) bool { return n < "0131" })); err != nil {
			t.Fatal(err)
		}
		a := tenanttest.Seed(t, d.ExecOwner, "A")
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		e := &env{db: db, d: d, reg: connection.NewRegistry(db), a: a}
		c, err := e.reg.Create(ctx, a, forest("corp"))
		if err != nil {
			t.Fatal(err)
		}
		admin, err := d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer admin.Close(ctx)
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := admin.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec(`INSERT INTO public.connection_verifications (tenant_id, id, connection_id, credential_id, kind, requested_by,
			started_at, completed_at, check_list_version, outcomes, verdict, digest_salt, findings_digest)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, 'manual', 'x', now(), now(), 1,
			'{"V5":"pass","V7":"pass","V8":"pass"}', 'pass', decode(repeat('01', 16), 'hex'), decode(repeat('02', 32), 'hex'))`,
			a.String(), vid, string(c.ID), cred)
		exec(`INSERT INTO public.connection_verification_findings (tenant_id, verification_id, ordinal, check_name, code, kind,
			severity, fingerprint) VALUES ($1::uuid, $2::uuid, 0, 'V9', 'missing.family_right', 'missing_right', 'warn', $3)`,
			a.String(), vid, fp("old"))
		exec(`UPDATE public.connections SET last_verification_id = $1::uuid WHERE id = $2::uuid`, vid, string(c.ID))

		if err := d.Apply(ctx, migrationsWhere(t, func(n string) bool { return n >= "0131" })); err != nil {
			t.Fatalf("upgrade of a database with verifications: %v", err)
		}
		e.forceRoot(t, a, c.ID, rootOU1)
		h := health(t, e, a, c.ID)
		if h.LastVerificationID != vid || !h.WriteGateOpen || h.RightsStale || h.MissingCount != 1 {
			t.Fatalf("control: %+v", h)
		}
		allFamilies(t, h, rightstate.NotChecked)
		if h.Family(famR9) != rightstate.NotChecked || h.ReportsRead != rightstate.NotChecked {
			t.Fatalf("r9 = %s reports = %s", h.Family(famR9), h.ReportsRead)
		}

		cl := &fakeClient{}
		svc, err := connection.NewService(e.reg, cl, &recorder{})
		if err != nil {
			t.Fatal(err)
		}
		(&svcEnv{env: e, svc: svc, cl: cl}).verify(t, a, c.ID, judged(rootOU1))
		allFamilies(t, health(t, e, a, c.ID), rightstate.Verified)
	})
}
