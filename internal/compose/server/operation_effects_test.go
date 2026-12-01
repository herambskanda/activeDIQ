package server

import (
	"reflect"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

func Test_effectOf_maps_an_applied_step(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	step := func(mod func(*operation.AppliedStep)) operation.AppliedStep {
		a := operation.AppliedStep{Operation: "0b0f0f0f-0000-4000-8000-000000000001", Kind: "ldap.modify", Attributes: []string{"description"},
			Target:    authority.TargetRef{Connection: "AAAAAAAA-0000-4000-8000-000000000001", GUID: "BBBBBBBB-0000-4000-8000-000000000002"},
			Requester: authority.Principal{ID: "p-1"}, StartedAt: at}
		if mod != nil {
			mod(&a)
		}
		return a
	}
	cases := []struct {
		name  string
		mod   func(*operation.AppliedStep)
		want  []string // nil: no effect recorded
		check func(*testing.T, inventory.OperationEffect)
	}{
		{name: "plain attribute", want: []string{"description"}, check: func(t *testing.T, e inventory.OperationEffect) {
			if e.Ref.Connection != "aaaaaaaa-0000-4000-8000-000000000001" || e.Ref.Object != "bbbbbbbb-0000-4000-8000-000000000002" || e.Principal != "p-1" || !e.AppliedAt.Equal(at) {
				t.Errorf("effect = %+v", e)
			}
		}},
		{name: "member diff strips the tilde", mod: func(a *operation.AppliedStep) { a.Attributes = []string{"~member", "description"} }, want: []string{"member", "description"}},
		{name: "unicodePwd is named pwdLastSet", mod: func(a *operation.AppliedStep) { a.Attributes = []string{"unicodePwd"} }, want: []string{"pwdLastSet"}},
		{name: "userPassword is named pwdLastSet", mod: func(a *operation.AppliedStep) { a.Attributes = []string{"userPassword"} }, want: []string{"pwdLastSet"}},
		{name: "delete", mod: func(a *operation.AppliedStep) { a.Kind = writechange.KeyObjectDelete; a.Attributes = nil }, want: []string{inventory.EffectDeleted}},
		{name: "create has no guid to link", mod: func(a *operation.AppliedStep) { a.Kind = writechange.KeyObjectCreate }},
		{name: "no target guid", mod: func(a *operation.AppliedStep) { a.Target.GUID = "" }},
		{name: "store target", mod: func(a *operation.AppliedStep) { a.Target.Connection = "" }},
		{name: "no requester", mod: func(a *operation.AppliedStep) { a.Requester.ID = "" }},
		{name: "no attribute names", mod: func(a *operation.AppliedStep) { a.Attributes = []string{"", "~"} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, ok := effectOf(step(c.mod))
			if c.want == nil {
				if ok {
					t.Fatalf("effect recorded: %+v", e)
				}
				return
			}
			if !ok || !reflect.DeepEqual(e.Attributes, c.want) {
				t.Fatalf("effect = %+v ok=%v, want attributes %v", e, ok, c.want)
			}
			if c.check != nil {
				c.check(t, e)
			}
		})
	}
}
