package client

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"google.golang.org/grpc"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// TestReaderIsReadOnly fixes the method set of the read-only connector port. Widening it (above all with
// Plan or Apply, the directory write RPCs) must fail CI: the write RPC is reachable only through a function
// that takes a step.Clearance (ADR-0005 rule 2, fitness O2).
func TestReaderIsReadOnly(t *testing.T) {
	typ := reflect.TypeOf((*Reader)(nil)).Elem()
	var got []string
	for i := 0; i < typ.NumMethod(); i++ {
		got = append(got, typ.Method(i).Name)
	}
	sort.Strings(got)
	want := []string{"Describe", "DescribeSchema", "Read", "ScopedSearch"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("client.Reader methods = %v, want exactly %v", got, want)
	}
	// The concrete reader must not carry the write RPCs either (no embedding of the generated client).
	ct := reflect.TypeOf(readOnly{})
	for _, m := range []string{"Plan", "Apply"} {
		if _, ok := ct.MethodByName(m); ok {
			t.Fatalf("readOnly has method %s", m)
		}
	}
}

type applyBearing interface {
	Apply(context.Context, *connectorv1.ApplyRequest, ...grpc.CallOption) (*connectorv1.ApplyResponse, error)
}

type planBearing interface {
	Plan(context.Context, *connectorv1.PlanRequest, ...grpc.CallOption) (*connectorv1.PlanResponse, error)
}

type applyHidingSource struct{}

func (applyHidingSource) Connector(context.Context, string) (connectorv1.ConnectorClient, error) {
	return struct{ connectorv1.ConnectorClient }{}, nil
}

// TestReaderDynamicValueHidesWriteRPCs is the structural-assertion guard (T-1502): the dynamic value a
// ReaderSource hands out must not satisfy an Apply- or Plan-bearing interface, so no assertion outside this
// package can recover the write RPCs.
func TestReaderDynamicValueHidesWriteRPCs(t *testing.T) {
	rs, err := NewReaderSource(applyHidingSource{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := rs.Reader(context.Background(), "c1")
	if err != nil {
		t.Fatal(err)
	}
	var v any = r
	if _, ok := v.(applyBearing); ok {
		t.Fatal("Reader's dynamic value satisfies an Apply-bearing interface")
	}
	if _, ok := v.(planBearing); ok {
		t.Fatal("Reader's dynamic value satisfies a Plan-bearing interface")
	}
	if _, ok := v.(connectorv1.ConnectorClient); ok {
		t.Fatal("Reader's dynamic value is the full ConnectorClient")
	}
}
