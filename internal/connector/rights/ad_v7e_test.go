package rights

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/write"
	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// mustDN is the fake directory's DN key.
func mustDN(text string) string {
	d, err := dn.Parse(text, dn.Strict)
	if err != nil {
		panic(err)
	}
	return strings.ToLower(d.CanonicalString())
}

// container registers an object by DN and GUID with a descriptor that satisfies the V8 read check.
func (w *world) container(dnText string, g adguid.GUID) adguid.GUID {
	e := ad.NewEntry(dnText, map[string][][]byte{"objectGUID": {g.Bytes()}, "nTSecurityDescriptor": {headSD()}})
	w.f.byGUID[g.String()] = e
	d := mustDN(dnText)
	w.f.byDN[d] = e
	return g
}

// move puts the connector identity at dnText.
func (w *world) move(dnText string) {
	w.id.DN = dnText
	w.f.byDN[mustDN(dnText)] = w.id
}

func inRoot(r *ADResult) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Code == CodeIdentityInRoot {
			out = append(out, f)
		}
	}
	return out
}

func TestV7eIdentityInsideRootFails(t *testing.T) {
	w := newWorld(t)
	users := w.container("CN=Users,DC=lab,DC=test", guidN(8))
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{users}})
	f := inRoot(r)
	if len(f) != 1 || f[0].Check != v7 || f[0].Severity != v1.FindingSeverity_FINDING_SEVERITY_BLOCK || guidText(f[0].Object) != users.String() ||
		!slices.Equal(f[0].Fingerprint, Fingerprint(f[0].RightsFinding, w.idG.String())) {
		t.Fatalf("%v", codes(r))
	}
	if r.Verdict != v1.VerificationVerdict_VERIFICATION_VERDICT_REFUSED || r.Checks[0].Outcome != v1.CheckOutcome_CHECK_OUTCOME_FAIL {
		t.Fatalf("%v %v", r.Verdict, r.Checks)
	}
}

func TestV7eIdentityOutsideRootsPasses(t *testing.T) {
	w := newWorld(t)
	g := w.root("Managed")
	// A root that no longer exists contains nothing: it is V9's finding, not a V7 failure.
	r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{g, {0xde, 0xad}}})
	if len(inRoot(r)) != 0 || r.Checks[0].Outcome != v1.CheckOutcome_CHECK_OUTCOME_PASS {
		t.Fatalf("%v", codes(r))
	}
}

func TestV7eNestedOUBoundary(t *testing.T) {
	w := newWorld(t)
	staff := w.container("OU=Staff,DC=lab,DC=test", guidN(20))
	staff2 := w.container("OU=Staff2,DC=lab,DC=test", guidN(21))
	w.container("OU=Deep,OU=Staff2,DC=lab,DC=test", guidN(22))
	w.move("CN=svc,OU=Deep,OU=Staff2,DC=lab,DC=test")
	if r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{staff}}); len(inRoot(r)) != 0 || r.Verdict != v1.VerificationVerdict_VERIFICATION_VERDICT_PASS {
		t.Fatalf("a prefix-similar sibling is not inside: %v", codes(r))
	}
	if r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{staff2}}); len(inRoot(r)) != 1 {
		t.Fatalf("two levels down is inside: %v", codes(r))
	}
}

// A DC= component below a root is not the domain head: the walk goes on to the head's GUID.
func TestV7eWalkEndsAtTheHeadNotAtADCComponent(t *testing.T) {
	w := newWorld(t)
	staff := w.container("OU=Staff,DC=lab,DC=test", guidN(20))
	w.container("DC=zone,OU=Staff,DC=lab,DC=test", guidN(23))
	w.move("CN=svc,DC=zone,OU=Staff,DC=lab,DC=test")
	if r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{staff}}); len(inRoot(r)) != 1 {
		t.Fatalf("%v", codes(r))
	}
}

func TestV7eUnresolvedIdentityNotOverridable(t *testing.T) {
	for name, key := range map[string]string{"identity": "sid:" + idSIDt, "ancestor": "cn=users,dc=lab,dc=test"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			g := w.root("Managed")
			w.f.fail[key] = &ad.Error{Code: ad.CodeInsufficientRights}
			r := w.run(t, ADInput{ManagedRoots: []adguid.GUID{g}})
			if len(inRoot(r)) != 0 || r.Checks[0].Outcome != v1.CheckOutcome_CHECK_OUTCOME_COULD_NOT_VERIFY ||
				r.Verdict != v1.VerificationVerdict_VERIFICATION_VERDICT_COULD_NOT_VERIFY || r.WriteGateOpenable {
				t.Fatalf("%v %v %v", r.Verdict, r.Checks, codes(r))
			}
			// The server refuses a run with an unfingerprinted finding, which would lose this answer.
			seen := map[string]bool{}
			for _, f := range r.Findings {
				if len(f.Fingerprint) != 32 || seen[string(f.Fingerprint)] {
					t.Fatalf("finding %s: fingerprint %x", f.Code, f.Fingerprint)
				}
				seen[string(f.Fingerprint)] = true
			}
		})
	}
}

// The connector's own gate refuses a run whose identity is unresolved.
func TestV7eUnresolvedIdentityClosesGateBook(t *testing.T) {
	w := newWorld(t)
	g := w.root("Managed")
	w.f.fail["sid:"+idSIDt] = &ad.Error{Code: ad.CodeInsufficientRights}
	req := request(w)
	req.ManagedRoots = []*v1.Guid{pbGuid(g)}
	msgs, err := w.stream(t, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	feed := newRunFeed(req)
	book, err := write.NewGateBook(nopBaseline{}, func() time.Time { return time.Unix(1_700_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if r, ok := feed.observe(m); ok {
			book.Complete("c", r)
		}
	}
	ov := &v1.WriteGateOverride{AcknowledgedFingerprints: feed.blocking}
	if d := book.Check("c", true, ov); d.Open || d.State != v1.WriteGateState_WRITE_GATE_STATE_COULD_NOT_VERIFY {
		t.Fatalf("%+v", d)
	}
}

func TestV7eWriteGateOpenableFalse(t *testing.T) {
	w := newWorld(t)
	users := w.container("CN=Users,DC=lab,DC=test", guidN(8))
	req := request(w)
	req.ManagedRoots = []*v1.Guid{pbGuid(users)}
	msgs, err := w.stream(t, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	done := msgs[len(msgs)-1].GetCompleted()
	if done.GetWriteGateOpenable() {
		t.Fatal("openable")
	}
	// The run the connector's own gate stands on is marked, and no listed fingerprint opens it.
	feed := newRunFeed(req)
	var run write.Run
	var fps [][]byte
	for _, m := range msgs {
		for _, f := range m.GetFindings().GetFindings() {
			fps = append(fps, f.GetFingerprint())
		}
		if r, ok := feed.observe(m); ok {
			run = r
		}
	}
	if !run.NotOverridable || len(fps) == 0 {
		t.Fatalf("run %+v", run)
	}
}
