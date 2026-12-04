package sync_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// psoModel mirrors the writer's contract: an edge needs the PSO's row once the budget is full (here: always
// full, to force the path), and the marker clears only when the directory count equals the stored edges.
type psoModel struct {
	stored map[inventory.GUID]bool
	edges  map[inventory.GUID]map[inventory.GUID]bool
	over   map[inventory.GUID]bool
	calls  []string
}

func newPSOModel() *psoModel {
	return &psoModel{stored: map[inventory.GUID]bool{}, edges: map[inventory.GUID]map[inventory.GUID]bool{}, over: map[inventory.GUID]bool{}}
}

func (m *psoModel) SetDomainPolicy(context.Context, store.Tx, inventory.ConnectionID, inventory.GUID, inventory.DomainPolicy, time.Time) error {
	return nil
}
func (m *psoModel) SetPSO(_ context.Context, _ store.Tx, _ inventory.ConnectionID, pso, _ inventory.GUID, _ inventory.PSO, _ time.Time) error {
	m.calls = append(m.calls, "pso")
	m.stored[pso] = true
	return nil
}
func (m *psoModel) SetPSOApplies(_ context.Context, _ store.Tx, _ inventory.ConnectionID, pso, t inventory.GUID, _ time.Time) error {
	m.calls = append(m.calls, "add")
	if !m.stored[pso] {
		return inventory.ErrPSONotStored
	}
	if m.edges[pso] == nil {
		m.edges[pso] = map[inventory.GUID]bool{}
	}
	m.edges[pso][t] = true
	return nil
}
func (m *psoModel) RemovePSOApplies(_ context.Context, _ store.Tx, _ inventory.ConnectionID, pso, t inventory.GUID, _ time.Time) error {
	m.calls = append(m.calls, "remove")
	delete(m.edges[pso], t)
	return nil
}
func (m *psoModel) SetPSOAppliesRead(_ context.Context, _ store.Tx, _ inventory.ConnectionID, pso inventory.GUID, n int) error {
	m.calls = append(m.calls, "read")
	if m.stored[pso] {
		m.over[pso] = n != len(m.edges[pso])
	}
	return nil
}

const (
	psoA = inventory.GUID("aaaaaaaa-0000-4000-8000-00000000000a")
	ncZ  = inventory.GUID("bbbbbbbb-0000-4000-8000-00000000000b")
	u1   = inventory.GUID("cccccccc-0000-4000-8000-000000000001")
	u2   = inventory.GUID("cccccccc-0000-4000-8000-000000000002")
)

// A delta that delivers PSO edges before the PSO's values commits: the edge is not an error, the PSO has no
// row (Unknown), and a later read that delivers the values stores them before the edges.
func TestStorePSOsEdgesBeforeValuesIsNotAFailedCycle(t *testing.T) {
	m := newPSOModel()
	at := time.Now()
	out, err := dsync.StorePSOs(context.Background(), nil, m, "c1", at, []dsync.PSOFeed{{PSO: psoA, NC: ncZ, Add: []inventory.GUID{u1}, DirectoryCount: 1}})
	if err != nil || out.NotStored != 1 {
		t.Fatalf("edges first: %+v %v", out, err)
	}
	if m.stored[psoA] {
		t.Fatal("a PSO with no values was stored")
	}
	m.calls = nil
	if _, err := dsync.StorePSOs(context.Background(), nil, m, "c1", at, []dsync.PSOFeed{{PSO: psoA, NC: ncZ, Values: &inventory.PSO{}, Add: []inventory.GUID{u1}, DirectoryCount: 1}}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(m.calls, ","); got != "pso,add,read" {
		t.Fatalf("order = %s, want pso,add,read", got)
	}
}

// The marker is recomputed every cycle after removals: a PSO over by one edge clears when the directory count
// drops to the stored edges.
func TestStorePSOsReadsCountAfterRemovals(t *testing.T) {
	m := newPSOModel()
	at := time.Now()
	ctx := context.Background()
	if _, err := dsync.StorePSOs(ctx, nil, m, "c1", at, []dsync.PSOFeed{{PSO: psoA, NC: ncZ, Values: &inventory.PSO{}, Add: []inventory.GUID{u1}, DirectoryCount: 2}}); err != nil {
		t.Fatal(err)
	}
	if !m.over[psoA] {
		t.Fatal("directory holds 2 values, 1 stored: want the marker set")
	}
	m.calls = nil
	if _, err := dsync.StorePSOs(ctx, nil, m, "c1", at, []dsync.PSOFeed{{PSO: psoA, NC: ncZ, Add: []inventory.GUID{u2}, Remove: []inventory.GUID{u1}, DirectoryCount: 1}}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(m.calls, ","); got != "add,remove,read" {
		t.Fatalf("order = %s, want the read last", got)
	}
	if m.over[psoA] {
		t.Fatal("count equals stored edges: want the marker cleared")
	}
}

func TestStorePSOsOtherErrorsFailTheCycle(t *testing.T) {
	boom := errors.New("boom")
	if _, err := dsync.StorePSOs(context.Background(), nil, &recordingPolicies{err: boom}, "c1", time.Now(), []dsync.PSOFeed{{PSO: psoA, NC: ncZ, Values: &inventory.PSO{}}}); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

// An OU move over the ancestry budget commits and raises a health event naming the connection and the count.
func TestFullCycleRaisesAncestryOverBudgetEvent(t *testing.T) {
	const cid = "00000000-0000-4000-8000-0000000000c1"
	var buf bytes.Buffer
	eng := policyEngine(newFake(flatDomain(ncA, 450)), &recordingPolicies{}, &countingIngest{overBudget: 2})
	eng.Log = slog.New(slog.NewTextHandler(&buf, nil))
	rep, err := eng.FullCycle(context.Background(), tenant.New(), cid, policyLease)
	if err != nil || !rep.Domains[0].Completed {
		t.Fatalf("FullCycle: %v", err)
	}
	if rep.Domains[0].AncestryOverBudget != 2*rep.Domains[0].Batches {
		t.Fatalf("AncestryOverBudget = %d over %d batches", rep.Domains[0].AncestryOverBudget, rep.Domains[0].Batches)
	}
	out := buf.String()
	if !strings.Contains(out, "ancestry over budget") || !strings.Contains(out, cid) || !strings.Contains(out, "level=WARN") {
		t.Fatalf("no health event naming the connection and count:\n%s", out)
	}
}
