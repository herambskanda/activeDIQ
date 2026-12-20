package operation

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// The directory ref of a verified create and the stored outcome the deferred read-back needs
// (ADR-0005 amendment M2b-F4K P7). UNRUN: every test here needs PostgreSQL.

const (
	refObj   = "cccccccc-cccc-4ccc-8ccc-ccccccccccc1"
	refOther = "cccccccc-cccc-4ccc-8ccc-ccccccccccc2"
)

func (d *dirFake) createdHook() func(dirOut) string {
	if !d.creates {
		return nil
	}
	return func(o dirOut) string { return o.GUID }
}

func (d *dirFake) refsHook() func(TypedStep[dirPayload], string) (DirectoryRef, bool) {
	if !d.creates {
		return nil
	}
	return func(p TypedStep[dirPayload], object string) (DirectoryRef, bool) {
		ref := DirectoryRef{Object: object, Class: "user", Kind: "create"}
		if d.mode[p.Payload.GUID] == "badref" {
			ref.Class = "" // the table refuses it, so the recording transaction fails at the ref
		}
		return ref, true
	}
}

// located is the object the create's Verify says it found.
func (d *dirFake) located(g string) string {
	switch {
	case !d.creates || d.mode[g] == "object_none":
		return ""
	case d.mode[g] == "object_other":
		return refOther
	}
	return g
}

// refRows is object_guid|kind|naming_context of every ref of the operation.
func (p *prig) refRows(op string) []string {
	return p.owner(`SELECT object_guid::text || '|' || kind || '|' || naming_context FROM public.operation_directory_refs
WHERE operation_id = $1::uuid ORDER BY item_no, step_no`, op)
}

// createRun submits one create of refObj with the Action in mode and drives its chunks.
func createRun(t *testing.T, s *storetest.Server, mode string) (*prig, string) {
	t.Helper()
	p := newPRig(t, s, rigOpt{creates: true})
	p.dir.mode[refObj] = mode
	sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: refObj, Want: "n"}))
	if err != nil {
		t.Fatal(err)
	}
	p.runChunks(sub.Operation)
	return p, string(sub.Operation)
}

func (p *prig) verify(op string) {
	p.t.Helper()
	p.dir.mode["verified"] = "yes"
	if err := p.r.Verify(context.Background(), p.tn, p.r.txFor(p.tn), op); err != nil {
		p.t.Fatal(err)
	}
}

func (p *prig) wantStep(op, prefix string, refs ...string) {
	p.t.Helper()
	got := p.owner(`SELECT state || '|' || COALESCE(reason, '') FROM public.operation_steps WHERE operation_id = $1::uuid`, op)
	if len(got) != 1 || got[0] != prefix {
		p.t.Errorf("step = %v, want %s", got, prefix)
	}
	if r := p.refRows(op); !slices.Equal(r, refs) {
		p.t.Errorf("refs = %v, want %v", r, refs)
	}
}

func TestRefObjectEqualsVerdictObject(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "")
		p.wantStep(op, "verified|", refObj+"|create|dc=example")
	})
}

func TestOutcomePayloadPersisted(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "")
		rows := p.owner(`SELECT outcome::text FROM public.operation_steps WHERE operation_id = $1::uuid`, op)
		if len(rows) != 1 {
			t.Fatalf("rows = %v", rows)
		}
		out, err := decodeStoredOutcome([]byte(rows[0]))
		if err != nil || !strings.Contains(string(out.Payload), refObj) {
			t.Fatalf("stored outcome = %s (%v)", out.Payload, err)
		}
	})
}

func TestNoRefOnVerifyFailed(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "verr")
		p.wantStep(op, "verify_failed|verify_error")
	})
}

func TestNoRefOnTier0AfterWrite(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "tier0")
		p.wantStep(op, "verify_failed|tier0_after_write")
	})
}

func TestCreatedObjectMismatchIsVerifyFailureNoRef(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "object_other")
		p.wantStep(op, "verify_failed|created_object_mismatch")
	})
}

func TestCreatedObjectUnknownNoRef(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "object_none")
		p.wantStep(op, "verify_failed|created_object_unknown")
	})
}

// A deferred read-back writes no ref, while it waits and when it later verifies.
func TestNoRefOnDeferredVerify(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "defer")
		p.wantStep(op, "applied|")
		p.verify(op)
		p.wantStep(op, "verified|")
	})
}

// The later read-back verifies a create only because it is given the stored outcome: without it the
// reported GUID is unknown (the next test).
func TestDeferredVerifyReadsStoredOutcomePayload(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "defer")
		p.verify(op)
		p.wantStep(op, "verified|")
		if st := p.owner(`SELECT state FROM public.operations WHERE id = $1::uuid`, op); st[0] != "succeeded" {
			t.Errorf("operation = %v", st)
		}
	})
}

func TestDeferredCreateVerifyWithoutPayloadNoRef(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p, op := createRun(t, s, "defer")
		p.exec(`UPDATE public.operation_steps SET outcome = NULL WHERE operation_id = $1::uuid`, op)
		p.verify(op)
		p.wantStep(op, "verify_failed|created_object_unknown")
	})
}

// A create whose worker died: with anything but the after-state it is stale_state, and even with the
// after-state there is no stored outcome to bind the object to. Neither writes a ref.
func TestNoRefOnRecoveredCreate(t *testing.T) {
	for name, c := range map[string]struct{ value, want string }{
		"observed other": {"someone else", "failed|stale_state"},
		"observed after": {"n", "verify_failed|created_object_unknown"},
	} {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			t.Run(name, func(t *testing.T) {
				p := newPRig(t, s, rigOpt{creates: true})
				p.dir.set(refObj, "old")
				sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: refObj, Want: "n"}))
				if err != nil {
					t.Fatal(err)
				}
				p.claimOnly(sub.Operation)
				p.dir.set(refObj, c.value)
				p.lapse(sub.Operation)
				if _, err := p.r.Reconcile(context.Background(), p.tn, p.r.txFor(p.tn), 10); err != nil {
					t.Fatal(err)
				}
				p.wantStep(string(sub.Operation), c.want)
			})
		})
	}
}

// The ref is written in the transaction that records the step: when it cannot be written, the step is not
// recorded as verified either.
func TestRefWrittenInApplyTx(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{creates: true})
		p.dir.mode[refObj] = "badref"
		sub, err := p.r.SubmitDirectory(context.Background(), p.req(itemIn{GUID: refObj, Want: "n"}))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.r.RunChunk(context.Background(), p.tn, p.r.txFor(p.tn), chunkArgs{Operation: string(sub.Operation)}); err == nil {
			t.Fatal("the chunk reported no error although its ref could not be written")
		}
		p.wantStep(string(sub.Operation), "applying|")
	})
}
