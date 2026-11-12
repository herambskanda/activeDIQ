package write

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/tier0"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// fakeAccountSession is a one-object directory behind AccountSession. It runs the real decide
// callback on an ad.Entry built from its state and applies the Modify the sender builds, so the
// request shape (delete-old + add-new, replace lockoutTime 0) is what the test asserts on.
type fakeAccountSession struct {
	class    []string
	uac      string
	lockout  string
	usn      uint64
	obj      guidT
	requests []*ldap.ModifyRequest
}

func (f *fakeAccountSession) ReadModify(_ context.Context, _ dn.ObjectRef, _ []string, decide func(*ad.Entry) (ad.ModifySender, error)) (bool, error) {
	attrs := map[string][][]byte{"objectGUID": {f.obj.Bytes()}, "objectClass": nil,
		"userAccountControl": {[]byte(f.uac)}, "uSNChanged": {[]byte(strconv.FormatUint(f.usn, 10))}}
	for _, c := range f.class {
		attrs["objectClass"] = append(attrs["objectClass"], []byte(c))
	}
	if f.lockout != "" {
		attrs["lockoutTime"] = [][]byte{[]byte(f.lockout)}
	}
	send, err := decide(ad.NewEntry("CN=x,DC=corp,DC=example", attrs))
	if err != nil || send == nil {
		return false, err
	}
	return true, send(f, "<guid-dn>")
}

// Modify records the request and applies it like a DC: a delete naming a value that is not there fails.
func (f *fakeAccountSession) Modify(r *ldap.ModifyRequest) error {
	f.requests = append(f.requests, r)
	for _, c := range r.Changes {
		switch c.Modification.Type {
		case "userAccountControl":
			switch c.Operation {
			case ldap.DeleteAttribute:
				if len(c.Modification.Vals) != 1 || c.Modification.Vals[0] != f.uac {
					return ad.NewError(ad.CodeTargetChanged)
				}
			case ldap.AddAttribute:
				f.uac = c.Modification.Vals[0]
			}
		case "lockoutTime":
			f.lockout = c.Modification.Vals[0]
		}
	}
	f.usn++
	return nil
}

type accountProv struct {
	*fakeProv
	sess AccountSession
}

func (p accountProv) AccountSession() AccountSession { return p.sess }
func (p accountProv) PropertyGuard(context.Context) (PropertyGuard, error) {
	return &tier0.Set{}, nil
}

type accountRig struct {
	h    *Handler
	sess *fakeAccountSession
	id   guidT
}

func newAccountRig(t *testing.T, sess *fakeAccountSession) *accountRig {
	t.Helper()
	r := newRig(t, ptr(passRun(nil)))
	id := mk(70)
	sess.obj = id
	h, err := New(accountProv{r.prov, sess}, r.gate, WithRecorder(r.rec), WithClock(func() time.Time { return r.now }))
	if err != nil {
		t.Fatal(err)
	}
	return &accountRig{h: h, sess: sess, id: id}
}

func userSess(uac, lockout string) *fakeAccountSession {
	return &fakeAccountSession{class: []string{"top", "person", "organizationalPerson", "user"}, uac: uac, lockout: lockout, usn: 100}
}

func changeOf(k connectorv1.WriteKind) *connectorv1.WriteChange {
	switch k {
	case connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_UserUnlock{UserUnlock: &connectorv1.UserUnlock{}}}
	case connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE:
		return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_AccountEnable{AccountEnable: &connectorv1.AccountEnable{}}}
	}
	return &connectorv1.WriteChange{Change: &connectorv1.WriteChange_AccountDisable{AccountDisable: &connectorv1.AccountDisable{}}}
}

var digestKeys = map[connectorv1.WriteKind]string{
	connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK:     DigestUserUnlock,
	connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE:  DigestAccountEnable,
	connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE: DigestAccountDisable,
}

func (r *accountRig) plan(t *testing.T, k connectorv1.WriteKind) (*connectorv1.PlanResponse, error) {
	req := planReq(r.id, ctxFor(r.id))
	req.Kind, req.Change = k, changeOf(k)
	return r.h.Plan(context.Background(), req)
}

// clientDigest is what directory/client computes for the same step: kind key, connection, object, NC.
func clientDigest(k connectorv1.WriteKind, id guidT, nc guidT) []byte {
	d := step.Compute(digestKeys[k], authority.TargetRef{Connection: connID, GUID: wireText(id), NC: authority.NamingContextID(wireText(nc))}, nil)
	return d[:]
}

func (r *accountRig) apply(t *testing.T, k connectorv1.WriteKind, pre *connectorv1.TargetPrecondition) (*connectorv1.ApplyResponse, error) {
	req := applyReq(r.id, ctxFor(r.id))
	nc := mk(71)
	req.Target.NcGuid = toWire(nc)
	req.Kind, req.Change, req.Precondition = k, changeOf(k), pre
	req.PlanDigest = clientDigest(k, r.id, nc)
	return r.h.Apply(context.Background(), req)
}

func (r *accountRig) planThenApply(t *testing.T, k connectorv1.WriteKind) (*connectorv1.PlanResponse, *connectorv1.ApplyResponse, error) {
	t.Helper()
	p, err := r.plan(t, k)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if p.GetNoOp() {
		return p, nil, nil
	}
	a, err := r.apply(t, k, p.GetPrecondition())
	return p, a, err
}

func wantCode(t *testing.T, err error, want connectorv1.ErrorCode, rule string) {
	t.Helper()
	ce := connErr(t, err)
	if ce.GetCode() != want || (rule != "" && ce.GetRejectedInput().GetRuleId() != rule) {
		t.Fatalf("got %s %q, want %s %q", ce.GetCode(), ce.GetRejectedInput().GetRuleId(), want, rule)
	}
}

func TestAccountEnableClearsOnlyAccountDisable(t *testing.T) {
	// 66050 = NORMAL_ACCOUNT | ACCOUNTDISABLE | DONT_EXPIRE_PASSWORD: the other bits must survive.
	r := newAccountRig(t, userSess("66050", ""))
	_, a, err := r.planThenApply(t, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE)
	if err != nil {
		t.Fatal(err)
	}
	if a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || r.sess.uac != "66048" {
		t.Fatalf("outcome %s uac %s", a.GetOutcome(), r.sess.uac)
	}
	if len(r.sess.requests) != 1 {
		t.Fatalf("%d modify requests", len(r.sess.requests))
	}
	ch := r.sess.requests[0].Changes
	if len(ch) != 2 || ch[0].Operation != ldap.DeleteAttribute || ch[0].Modification.Vals[0] != "66050" ||
		ch[1].Operation != ldap.AddAttribute || ch[1].Modification.Vals[0] != "66048" {
		t.Fatalf("not a delete-old + add-new compare-and-set: %+v", ch)
	}
	if a.GetUsnChangedAfter() != 101 || a.GetReadBack().GetAttributes()[0].GetValues()[0].GetText() != "66048" || a.GetWritten().GetDc() == nil {
		t.Fatalf("read-back/written not filled: %v", a)
	}
}

func TestAccountDisableThenRetryIsAlreadyApplied(t *testing.T) {
	r := newAccountRig(t, userSess("512", ""))
	k := connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE
	p, a, err := r.planThenApply(t, k)
	if err != nil || r.sess.uac != "514" || a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED {
		t.Fatalf("first: %v uac %s", err, r.sess.uac)
	}
	// The same step retried with the old precondition: uSNChanged has moved, the after-state is in place.
	a2, err := r.apply(t, k, p.GetPrecondition())
	if err != nil || a2.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED || len(r.sess.requests) != 1 {
		t.Fatalf("retry: %v %v requests %d", err, a2.GetOutcome(), len(r.sess.requests))
	}
	// A fresh Plan of the same step is a no-op.
	if p2, _ := r.plan(t, k); !p2.GetNoOp() {
		t.Fatal("plan of an already disabled account is not a no-op")
	}
}

func TestAccountSecondWriterBetweenPlanAndApply(t *testing.T) {
	r := newAccountRig(t, userSess("514", ""))
	k := connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE
	p, err := r.plan(t, k)
	if err != nil {
		t.Fatal(err)
	}
	r.sess.uac, r.sess.usn = "66050", 101 // another admin set DONT_EXPIRE_PASSWORD
	_, err = r.apply(t, k, p.GetPrecondition())
	wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_TARGET_CHANGED, "")
	if len(r.sess.requests) != 0 || r.sess.uac != "66050" {
		t.Fatalf("a write happened: %d requests, uac %s", len(r.sess.requests), r.sess.uac)
	}
}

func TestUnlockReplacesLockoutTimeAndRetries(t *testing.T) {
	r := newAccountRig(t, userSess("512", "133500000000000000"))
	k := connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK
	p, a, err := r.planThenApply(t, k)
	if err != nil || a.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_APPLIED || r.sess.lockout != "0" {
		t.Fatalf("%v lockout %q", err, r.sess.lockout)
	}
	ch := r.sess.requests[0].Changes
	if len(ch) != 1 || ch[0].Operation != ldap.ReplaceAttribute || ch[0].Modification.Type != "lockoutTime" || ch[0].Modification.Vals[0] != "0" {
		t.Fatalf("%+v", ch)
	}
	a2, err := r.apply(t, k, p.GetPrecondition())
	if err != nil || a2.GetOutcome() != connectorv1.ApplyOutcome_APPLY_OUTCOME_ALREADY_APPLIED {
		t.Fatalf("retry %v %v", err, a2.GetOutcome())
	}
	// An account that was never locked has no lockoutTime at all.
	r = newAccountRig(t, userSess("512", ""))
	if p, _ := r.plan(t, k); !p.GetNoOp() {
		t.Fatal("never-locked account is not a no-op")
	}
}

func TestAccountClassMatrix(t *testing.T) {
	user := []string{"top", "person", "organizationalPerson", "user"}
	computer := []string{"top", "person", "organizationalPerson", "user", "computer"}
	cases := []struct {
		name    string
		class   []string
		kind    connectorv1.WriteKind
		allowed bool
	}{
		{"unlock user", user, connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK, true},
		{"unlock computer", computer, connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK, false},
		{"enable user", user, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, true},
		{"enable computer", computer, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, true},
		{"disable computer", computer, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, true},
		{"enable group", []string{"top", "group"}, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, false},
		{"disable OU", []string{"top", "organizationalUnit"}, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, false},
		{"enable gMSA", append(append([]string{}, computer...), "msDS-GroupManagedServiceAccount"), connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, false},
		{"enable dMSA", append(append([]string{}, computer...), "msDS-DelegatedManagedServiceAccount"), connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, false},
		{"enable unknown computer subclass", append(append([]string{}, computer...), "xyzComputerSubclass"), connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, false},
		{"disable unknown computer subclass", append(append([]string{}, computer...), "xyzComputerSubclass"), connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, false},
		{"enable inetOrgPerson", append(append([]string{}, user...), "inetOrgPerson"), connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, true},
		{"unlock inetOrgPerson", append(append([]string{}, user...), "inetOrgPerson"), connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK, true},
		{"enable MSA", append(append([]string{}, computer...), "msDS-ManagedServiceAccount"), connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := userSess("514", "133500000000000000")
			s.class = c.class
			r := newAccountRig(t, s)
			_, err := r.plan(t, c.kind)
			if c.allowed {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, "ClassNotAllowed")
			if len(s.requests) != 0 {
				t.Fatal("wrote to a refused class")
			}
		})
	}
}

func TestAccountTier0TargetRefusedBeforeSession(t *testing.T) {
	s := userSess("514", "")
	r := newAccountRig(t, s)
	r.h.prov.(accountProv).tier0[r.id] = []Basis{tier0.C1}
	_, err := r.plan(t, connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE)
	wantTier0(t, err, connectorv1.Tier0RefusalStage_TIER0_REFUSAL_STAGE_LIVE_REREAD)
	if len(s.requests) != 0 {
		t.Fatal("wrote to a tier0 target")
	}
}

func TestAccountDigestIsTheClientsAndCoversTheKind(t *testing.T) {
	r := newAccountRig(t, userSess("514", ""))
	k := connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE
	p, _ := r.plan(t, k)
	req := applyReq(r.id, ctxFor(r.id))
	req.Target.NcGuid = toWire(mk(71))
	req.Kind, req.Change, req.Precondition = k, changeOf(k), p.GetPrecondition()
	// The digest the client computes for the other account kind does not authorise this one.
	req.PlanDigest = clientDigest(connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, r.id, mk(71))
	_, err := r.h.Apply(context.Background(), req)
	wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, "PlanDigestMismatch")
	// A change arm that is not the kind's arm is refused as a typed-change error.
	req.PlanDigest = clientDigest(k, r.id, mk(71))
	req.Change = changeOf(connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE)
	_, err = r.h.Apply(context.Background(), req)
	wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT, "")
	if len(r.sess.requests) != 0 {
		t.Fatal("wrote on a refused request")
	}
}

func TestAccountKindWithoutSessionIsRefused(t *testing.T) {
	r := newRig(t, ptr(passRun(nil)))
	r.prov.guard = &tier0.Set{}
	id := mk(72)
	req := planReq(id, ctxFor(id))
	req.Kind, req.Change = connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, changeOf(connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE)
	_, err := r.h.Plan(context.Background(), req)
	wantCode(t, err, connectorv1.ErrorCode_ERROR_CODE_PROVIDER_FAILURE, "")
}

func TestAccountPropertyWriteDeclaration(t *testing.T) {
	want := map[connectorv1.WriteKind]string{connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK: "lockoutTime",
		connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE: "userAccountControl", connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE: "userAccountControl"}
	for k, key := range want {
		pw, err := operations[k].PropertyWrite(changeOf(k))
		if err != nil || pw.Plane != tier0.PlaneAD || pw.Op != tier0.OpUpdate || len(pw.Keys) != 1 || pw.Keys[0] != key {
			t.Errorf("%s: %+v %v", k, pw, err)
		}
		if _, err := operations[k].PropertyWrite(&connectorv1.WriteChange{}); err == nil {
			t.Errorf("%s: declared a write for an empty change", k)
		}
	}
	if err := validateOps(operations); err != nil {
		t.Fatal(err)
	}
}
