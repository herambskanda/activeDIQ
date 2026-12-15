package ad_test

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/modules/ad"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

type noFacts struct{}

func (noFacts) Facts(context.Context, authority.Pins, authority.FactsQuery) (authority.Facts, error) {
	return authority.Facts{}, nil
}

// knownScope is an inventory that knows every object, in the naming context the request names (the ref's
// own), with a complete ancestry: these tests are about the write, not the sync.
type knownScope struct{}

func (knownScope) InventoryFacts(_ context.Context, _ store.Tx, _ tenant.ID, qs []authority.FactsQuery) ([]operation.InventoryFacts, error) {
	out := make([]operation.InventoryFacts, len(qs))
	for i, q := range qs {
		out[i] = operation.InventoryFacts{Found: true, NC: q.Target.NC, Facts: authority.Facts{Exists: true, AncestorsComplete: true}}
	}
	return out, nil
}

type onePin struct{}

func (onePin) Pin(context.Context, string, authority.NamingContextID, string) (operation.DCPin, error) {
	return operation.DCPin{Host: "dc1.example.test", DSAGUID: "11111111-2222-3333-4444-555555555555"}, nil
}

type oneCredential struct{}

func (oneCredential) CredentialOf(context.Context, tenant.ID, string) (string, error) {
	return "7c9e6679-7425-40de-944b-e07fc1f90ae7", nil
}

// kernel is the directory pipeline over a migrated database: submit, the apply jobs, verify.
type kernel struct {
	r  *operation.Runner
	sk *sink
	tn tenant.ID
}

func newKernel(t *testing.T, s *storetest.Server, act operation.Action) *kernel {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	d := s.NewMigratedDatabase(t)
	db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	reg, err := operation.NewRegistry(act)
	if err != nil {
		t.Fatal(err)
	}
	jr := jobs.NewRegistry()
	k := &kernel{sk: &sink{}, tn: tenanttest.Seed(t, d.ExecOwner, "A")}
	k.r, err = operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: db, Audit: k.sk, Authz: &scopeAuthz{}, Registry: reg,
		Facts: noFacts{}, Jobs: jr, Pinner: onePin{}, Credentials: oneCredential{}, Scope: knownScope{}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := jobs.NewWorker(db, jr, jobs.WorkerConfig{PollMin: 10 * time.Millisecond, PollMax: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() { // runs before db.Close
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return k
}

// run submits id over in and returns the operation's state once the worker has settled it.
func (k *kernel) run(t *testing.T, id operation.ActionID, in operation.Input) (operation.Submission, operation.Status) {
	t.Helper()
	ctx := context.Background()
	sub, err := k.r.SubmitDirectory(ctx, operation.Request{Tenant: k.tn, Action: id, Input: in, FreshStepUp: true,
		Actor: authority.Chain{Requester: authority.Principal{ID: "tech", Kind: authority.Human}}, Origin: operation.OriginConsole})
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		st, err := k.r.StatusOf(ctx, k.tn, string(sub.Operation))
		if err != nil {
			t.Fatal(err)
		}
		switch st.State {
		case operation.OpSucceeded, operation.OpNoChange, operation.OpFailed, operation.OpPartiallySucceeded, operation.OpAwaitingApproval, operation.OpPlanFailed:
			return sub, st
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation stuck in %s: %+v", st.State, st)
		}
	}
}

// kindOnlyCase is one digest-less kind on a real before-state, with the read-back that proves it ran.
type kindOnlyCase struct {
	id      operation.ActionID
	action  func(t *testing.T) (operation.Action, operation.Input)
	applied func() bool
}

// kindOnlyCases are the nine kinds whose write is the kind itself.
func kindOnlyCases() []kindOnlyCase {
	var cases []kindOnlyCase
	account := func(id operation.ActionID, a *accounts, applied func() bool) {
		cases = append(cases, kindOnlyCase{id: id, applied: applied, action: func(t *testing.T) (operation.Action, operation.Input) {
			return actions(t, a)[id], inputs(t)[id]
		}})
	}
	value := func(a *accounts, attr string) string { return first(a.dir.Read(obj, attr)) }

	u := newAccounts()
	account(ad.UnlockID, u, func() bool { return value(u, "lockoutTime") == "0" })
	e := newAccounts()
	e.dir.Seed(obj, "userAccountControl", uacDisabled)
	account(ad.EnableID, e, func() bool { return value(e, "userAccountControl") == uacEnabled })
	d := newAccounts()
	account(ad.DisableID, d, func() bool { return value(d, "userAccountControl") == uacDisabled })
	c := newAccounts()
	c.class = ad.ClassComputer
	account(ad.ComputerResetID, c, func() bool { return value(c, "pwdLastSet") == "133700000000000000" })

	for seg, guid := range map[string]string{"user": obj, "group": grp, "computer": cmp, "contact": cnt, "ou": ouX} {
		dir := kindOnlyDir()
		id := ad.VerbID(seg, "delete")
		cases = append(cases, kindOnlyCase{id: id,
			action: func(t *testing.T) (operation.Action, operation.Input) {
				return lifeActions(t, dir, nil)[id], input(t, ad.DeleteInput{Target: tgt(guid)})
			},
			applied: func() bool { _, there := dir.objs[guid]; return !there },
		})
	}
	slices.SortFunc(cases, func(a, b kindOnlyCase) int {
		if a.id < b.id {
			return -1
		}
		return 1
	})
	return cases
}

const cnt = "34343434-3434-4343-8343-343434343434"

func kindOnlyDir() *dirFake {
	d := classDir()
	d.objs[cnt] = client.ObjectState{Exists: true, Class: "contact", Parent: ouA, RDN: "Vendor"}
	d.children[ouX] = &client.ChildCount{}
	return d
}

// e2-5 FR-07: the kernel applies every digest-less kind. It must not read the empty Diff as no change.
func TestKernelDoesNotSkipKindOnlyStep(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		cases := kindOnlyCases()
		if len(cases) != 9 {
			t.Fatalf("%d digest-less kinds, want 9", len(cases))
		}
		for _, c := range cases {
			t.Run(string(c.id), func(t *testing.T) {
				act, in := c.action(t)
				k := newKernel(t, s, act)
				sub, st := k.run(t, c.id, in)
				if sub.Planned != 1 || sub.Skipped != 0 {
					t.Fatalf("planned %d, skipped %d: want the step planned", sub.Planned, sub.Skipped)
				}
				if st.State != operation.OpSucceeded || st.Steps[operation.StepVerified] != 1 || !c.applied() {
					t.Fatalf("status %+v, applied %t", st, c.applied())
				}
				// The audit rows carry the kind and the target, and no attribute rows.
				var kinds int
				for _, ev := range k.sk.events {
					if len(ev.Changes) != 0 {
						t.Errorf("event %s carries attribute rows: %+v", ev.Kind, ev.Changes)
					}
					if ev.Kind == act.Describe().AuditKind && ev.Target.GUID != "" {
						kinds++
					}
				}
				if kinds == 0 {
					t.Error("no audit event of the Action's kind names the target")
				}
			})
		}
	})
}

// e2-5 FR-11: unlocking an account that is not locked writes nothing and says so.
func TestUnlockNoChange(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for _, lockout := range []string{"0", ""} {
			a := newAccounts()
			a.dir.Seed(obj, "lockoutTime", lockout)
			k := newKernel(t, s, actions(t, a)[ad.UnlockID])
			_, st := k.run(t, ad.UnlockID, inputs(t)[ad.UnlockID])
			if st.State != operation.OpNoChange || a.dir.Writes() != 0 {
				t.Fatalf("lockoutTime %q: status %+v, %d writes", lockout, st, a.dir.Writes())
			}
		}
	})
}
