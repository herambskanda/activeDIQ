package sync

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

type dcRec struct {
	obs []connection.DCObservation
	at  time.Time
	err error
}

func (r *dcRec) RecordDomainControllers(_ context.Context, _ tenant.ID, _ connection.ID, obs []connection.DCObservation, at time.Time) error {
	r.obs, r.at = obs, at
	return r.err
}

func dcInfo(b []byte, reachable bool) *connectorv1.DomainControllerInfo {
	return &connectorv1.DomainControllerInfo{Identity: &connectorv1.DcIdentity{DsaGuid: &connectorv1.Guid{Value: b}}, Reachable: reachable}
}

func TestRecordDCsStoresReachabilityAndSkipsDCsWithoutAGUID(t *testing.T) {
	g1 := dcGUIDBytes(1)
	g2 := dcGUIDBytes(2)
	desc := &connectorv1.DescribeResponse{DomainControllers: []*connectorv1.DomainControllerInfo{dcInfo(g1, true), dcInfo(g2, false), dcInfo([]byte{1, 2}, true), {}}}
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	rec := &dcRec{}
	e := &Engine{DCs: rec, Clock: func() time.Time { return now }}
	e.recordDCs(context.Background(), tenant.ID{}, "c", desc)
	want := []connection.DCObservation{{DSAGUID: "d0000000-0000-4000-8000-000000000001", Reachable: true}, {DSAGUID: "d0000000-0000-4000-8000-000000000002"}}
	if len(rec.obs) != 2 || rec.obs[0] != want[0] || rec.obs[1] != want[1] || !rec.at.Equal(now) {
		t.Fatalf("recorded %+v at %s, want %+v at %s", rec.obs, rec.at, want, now)
	}
}

func TestRecordDCsFailureDoesNotFailTheCycle(t *testing.T) {
	e := &Engine{DCs: &dcRec{err: errors.New("db down")}}
	e.recordDCs(context.Background(), tenant.ID{}, "c", &connectorv1.DescribeResponse{}) // must not panic or return
	(&Engine{}).recordDCs(context.Background(), tenant.ID{}, "c", &connectorv1.DescribeResponse{})
}

// dcGUIDBytes is the 16 bytes of d0000000-0000-4000-8000-00000000000<n>.
func dcGUIDBytes(n byte) []byte {
	return []byte{0xd0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n}
}
