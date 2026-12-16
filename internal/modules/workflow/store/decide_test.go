package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

func TestSamePlanRefusesStaleAndEmpty(t *testing.T) {
	for _, c := range [][2]string{{"a", "b"}, {"", "b"}, {"", ""}} {
		if err := samePlan(c[0], c[1]); !errors.Is(err, ErrPlanChanged) {
			t.Errorf("samePlan(%q, %q) = %v", c[0], c[1], err)
		}
	}
	if err := samePlan("b", "b"); err != nil {
		t.Error(err)
	}
}

// orderTx records the statements; the switch reads on, every other row is missing.
type orderTx struct{ sql []string }

type row struct{ on bool }

func (r row) Scan(dest ...any) error {
	if !r.on {
		return pgx.ErrNoRows
	}
	*(dest[0].(*bool)) = true
	return nil
}

func (o *orderTx) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected write")
}

func (o *orderTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected query")
}

func (o *orderTx) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	o.sql = append(o.sql, sql)
	return row{on: strings.Contains(sql, "workflow_settings")}
}

func TestDecideLocksTheSwitchBeforeTheRequest(t *testing.T) {
	tx := &orderTx{}
	_, err := Decide(context.Background(), tx, requests.Viewer{Tenant: "t", Principal: "p"},
		NewDecision{ID: "d", RequestID: "r", Decision: requests.DecisionApprove, PlanHash: "h"})
	if !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if len(tx.sql) != 2 || !strings.Contains(tx.sql[0], "FOR SHARE") || !strings.Contains(tx.sql[1], "FOR UPDATE OF r") {
		t.Errorf("lock order: %q", tx.sql)
	}
}

func TestDrainLeavesRunningWorkAlone(t *testing.T) {
	if slices.Contains(drainStates(), string(requests.StateExecuting)) {
		t.Error("executing Requests must not be drained")
	}
	n, err := expireEach([]string{"a", "queued", "b"}, func(id string) error {
		if id == "queued" {
			return operation.ErrExpireNotAwait
		}
		return nil
	})
	if err != nil || n != 2 {
		t.Errorf("expired %d, %v; want 2", n, err)
	}
	boom := errors.New("boom")
	if n, err := expireEach([]string{"a"}, func(string) error { return boom }); !errors.Is(err, boom) || n != 0 {
		t.Errorf("a real failure must abort the drain: %d %v", n, err)
	}
}
