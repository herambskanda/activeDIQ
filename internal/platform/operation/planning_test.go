package operation

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// I1: a deadline that a live plan could outlast is refused at construction.
func TestNewRunnerRefusesPlanDeadlineBelowTimeoutPlusMargin(t *testing.T) {
	reg, err := NewRegistry(behaviour{}.action(t, &fakeDB{}))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{SecretAttr: testSecretAttr, DB: &fakeDB{}, Audit: sink{}, Authz: &authzFake{}, Registry: reg}
	for _, c := range []struct {
		timeout, deadline time.Duration
		ok                bool
	}{
		{0, 0, true},
		{0, 15 * time.Minute, true},
		{0, 15*time.Minute - time.Second, false},   // below the plan job's 10 min plus 5
		{20 * time.Minute, 25 * time.Minute, true}, // PlanTimeout above the job timeout
		{20 * time.Minute, 25*time.Minute - time.Second, false},
	} {
		cfg.PlanTimeout, cfg.PlanDeadline = c.timeout, c.deadline
		_, err := NewRunner(cfg)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Fatalf("timeout %s deadline %s: %v", c.timeout, c.deadline, err)
		}
	}
}

// A lost undo race reaches the audit trail as the refusal it is.
func TestFailedUndoConflictAuditsItsRefusalCode(t *testing.T) {
	u := &run{}
	err := u.failed("persist_failed", fmt.Errorf("insert: %w", &NotUndoableError{Code: UndoAlreadyUndone}))
	if u.reason != UndoAlreadyUndone || !errors.Is(err, ErrNotUndoable) {
		t.Fatalf("reason = %q, err = %v", u.reason, err)
	}
}

// The support exit refuses an unnamed or non-human actor before it touches the database.
func TestFailStuckPlanNeedsANamedPerson(t *testing.T) {
	r := &Runner{}
	for _, c := range []authority.Chain{{}, {Requester: authority.Principal{ID: "job", Kind: authority.System}}} {
		if err := r.FailStuckPlan(context.Background(), tenant.New(), c, "x"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}
