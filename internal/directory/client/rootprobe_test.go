package client

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type probeReads struct {
	Reads
	obj ObjectRead
	err error

	tenant string
	target authority.TargetRef
	tier0  bool
	pins   authority.Pins
}

func (r *probeReads) Object(ctx context.Context, pins authority.Pins, t authority.TargetRef, _ string, needTier0 bool) (ObjectRead, error) {
	r.tenant, _ = authority.TenantFrom(ctx)
	r.target, r.tier0, r.pins = t, needTier0, pins
	return r.obj, r.err
}

func TestRootProbe(t *testing.T) {
	if _, err := NewRootProbe(nil); err == nil {
		t.Fatal("nil reads accepted")
	}
	tid, err := tenant.Parse("11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	conn := connection.Connection{ID: "22222222-2222-4222-8222-222222222222"}
	const guid = "33333333-3333-4333-8333-333333333333"
	for name, tc := range map[string]struct {
		obj  ObjectRead
		want connection.RootState
	}{
		"ou":        {ObjectRead{Exists: true, Class: "organizationalUnit"}, connection.RootState{Exists: true, Container: true}},
		"container": {ObjectRead{Exists: true, Class: "container"}, connection.RootState{Exists: true, Container: true}},
		"tier0":     {ObjectRead{Exists: true, Tier0: true, Class: "container"}, connection.RootState{Exists: true, Tier0: true, Container: true}},
		"user":      {ObjectRead{Exists: true, Class: "user"}, connection.RootState{Exists: true}},
		"group":     {ObjectRead{Exists: true, Class: "group"}, connection.RootState{Exists: true}},
		"no class":  {ObjectRead{Exists: true}, connection.RootState{Exists: true}},
		"missing":   {ObjectRead{}, connection.RootState{}},
	} {
		r := &probeReads{obj: tc.obj}
		p, err := NewRootProbe(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := p.ProbeRoot(context.Background(), tid, conn, guid)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
		// Live read of that connection, under the caller's tenant, with the Tier-0 verdict asked.
		if r.tenant != tid.String() || r.target.Connection != string(conn.ID) || r.target.GUID != guid || !r.tier0 || r.pins != nil {
			t.Fatalf("%s: read = %q %+v %v %v", name, r.tenant, r.target, r.tier0, r.pins)
		}
	}
	boom := errors.New("boom")
	p, err := NewRootProbe(&probeReads{obj: ObjectRead{Exists: true}, err: boom})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ProbeRoot(context.Background(), tid, conn, guid); !errors.Is(err, boom) || got != (connection.RootState{}) {
		t.Fatalf("error: %+v %v", got, err)
	}
}
