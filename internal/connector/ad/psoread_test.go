package ad

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

func TestReadPSOSetListFailureFailsClosed(t *testing.T) {
	domain, err := dn.Parse("DC=corp,DC=example", dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	d := psoDeps{
		readDACL: func(context.Context, dn.ObjectRef) (guid.GUID, sd.SD, error) { return guid.GUID{}, sd.SD{}, nil },
		count: func(context.Context, dn.ObjectRef, uint32) (uint32, bool, error) {
			return 3, false, fail(CodeProtocol, "partial", nil)
		},
		read: func(context.Context, dn.ObjectRef, []string, ReadOptions) (*Entry, error) {
			t.Fatal("token read must not happen after a failed listing")
			return nil, nil
		},
	}
	ev, err := readPSOSet(context.Background(), d, domain, dn.ObjectRef{})
	if err != nil {
		t.Fatal(err)
	}
	if ev.ListProven || ev.Why != PSOWhyListFailed || ev.Returned != 0 {
		t.Fatalf("got %+v", ev)
	}
	d.count = func(context.Context, dn.ObjectRef, uint32) (uint32, bool, error) {
		return 0, false, fail(CodeUnreachable, "down", nil)
	}
	if _, err := readPSOSet(context.Background(), d, domain, dn.ObjectRef{}); err == nil {
		t.Fatal("transport error must be returned")
	}
}
