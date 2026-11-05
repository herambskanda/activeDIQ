package client

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// The ten digest keys of contract §8.10.1: kindTable may hold no other key (§8.10.2 rule 1).
var listedKeys = map[string]bool{
	"ad.object.create": true, "ad.object.update": true, "ad.object.delete": true, "ad.object.move": true,
	"ad.object.rename": true, "ad.object.restore": true, "ad.user.resetPassword": true, "ad.user.unlock": true,
	"ad.account.enable": true, "ad.account.disable": true,
}

// TestKindTableClosed is §8.10.2 rule 3: no key outside the list, no two keys with one value, no row
// without a class or a constructor. The one test-only row is exempt.
func TestKindTableClosed(t *testing.T) {
	seen := map[connectorv1.WriteKind]string{}
	for key, row := range kindTable {
		if key == testKindKey {
			continue
		}
		if !listedKeys[key] {
			t.Errorf("kindTable holds %q, which is not one of the ten keys", key)
		}
		if row.Kind == connectorv1.WriteKind_WRITE_KIND_UNSPECIFIED {
			t.Errorf("%s maps to WRITE_KIND_UNSPECIFIED", key)
		}
		if other, dup := seen[row.Kind]; dup {
			t.Errorf("%s and %s share %s", key, other, row.Kind)
		}
		seen[row.Kind] = key
		if row.Class == "" || row.change == nil {
			t.Errorf("%s has no TM-D28 class or no WriteChange constructor", key)
		}
	}
}

// accountTarget is the digested target of kinds 8 to 10: no class, parent or RDN.
var accountTarget = authority.TargetRef{Connection: "c1", GUID: objGUID, NC: ncGUID}

type kindCase struct {
	key   string
	kind  connectorv1.WriteKind
	class Class
	arm   func(*connectorv1.WriteChange) bool
}

var accountKinds = []kindCase{
	{"ad.user.unlock", connectorv1.WriteKind_WRITE_KIND_USER_UNLOCK, ClassUnlock, func(c *connectorv1.WriteChange) bool { return c.GetUserUnlock() != nil }},
	{"ad.account.enable", connectorv1.WriteKind_WRITE_KIND_ACCOUNT_ENABLE, ClassEnable, func(c *connectorv1.WriteChange) bool { return c.GetAccountEnable() != nil }},
	{"ad.account.disable", connectorv1.WriteKind_WRITE_KIND_ACCOUNT_DISABLE, ClassNone, func(c *connectorv1.WriteChange) bool { return c.GetAccountDisable() != nil }},
}

// Kinds 8 to 10 are wired together: row, class, WriteKind and the typed change on Plan and Apply.
func TestAccountKindsSendTheirChange(t *testing.T) {
	for _, kc := range accountKinds {
		t.Run(kc.key, func(t *testing.T) {
			row, ok := kindTable[kc.key]
			if !ok || row.Kind != kc.kind || row.Class != kc.class {
				t.Fatalf("row %+v", row)
			}
			tr := &transport{}
			c := New(WithTransport(tr), WithFacts(&facts{}), WithTier0Builder(&builder{}))
			pins := authority.Pins{ncGUID: "dc1.corp.example"}
			withStepKind(t, kc.key, nil, accountTarget, pins, dsasFor(pins), func(ctx context.Context, s step.Step) {
				if _, err := c.Write(ctx, s, WriteOp{DigestKind: kc.key, Target: accountTarget}); err != nil {
					t.Fatal(err)
				}
			})
			if tr.planReq.GetKind() != kc.kind || !kc.arm(tr.planReq.GetChange()) {
				t.Errorf("plan: kind %s change %v", tr.planReq.GetKind(), tr.planReq.GetChange())
			}
			if tr.applyReq.GetKind() != kc.kind || !kc.arm(tr.applyReq.GetChange()) {
				t.Errorf("apply: kind %s change %v", tr.applyReq.GetKind(), tr.applyReq.GetChange())
			}
		})
	}
}

// A kind that takes no field refuses attributes and a class the connector would never see.
func TestAccountKindsRefuseWhatTheDigestCannotCarry(t *testing.T) {
	for _, kc := range accountKinds {
		for name, mut := range map[string]func(*WriteOp){
			"attrs":  func(o *WriteOp) { o.Attrs = []step.Attr{{Name: "userAccountControl", Values: []string{"514"}}} },
			"class":  func(o *WriteOp) { o.Target.Class = "user" },
			"parent": func(o *WriteOp) { o.Target.Parent = objGUID },
			"rdn":    func(o *WriteOp) { o.Target.RDN = "cn=x" },
		} {
			tr := &transport{}
			c := New(WithTransport(tr), WithFacts(&facts{}), WithTier0Builder(&builder{}))
			op := WriteOp{DigestKind: kc.key, Target: accountTarget}
			mut(&op)
			if _, err := c.Write(context.Background(), step.Step{}, op); err == nil {
				t.Errorf("%s/%s: accepted a zero step", kc.key, name)
			}
			if _, err := op.derive(); !errors.Is(err, ErrInvalidOp) {
				t.Errorf("%s/%s: derive: %v, want ErrInvalidOp", kc.key, name, err)
			}
			if tr.plans != 0 {
				t.Errorf("%s/%s: transport reached", kc.key, name)
			}
		}
	}
}

// Acceptance 2: a digest naming a kind outside the registered set is ErrUnknownKind before any
// transport call, including keys spelled like listed ones and listed keys with no row yet.
func TestUnknownKindRefusedBeforeTransport(t *testing.T) {
	for _, key := range []string{
		"AD.user.unlock", "ad.user.unlock ", "ad.user.Unlock", "ad.account.enableUser", "ad.account.toggle",
		"ad.object.create", "ad.object.update", "ad.user.resetPassword", "user.unlock", "",
	} {
		tr := &transport{}
		c := New(WithTransport(tr), WithFacts(&facts{}), WithTier0Builder(&builder{}))
		pins := authority.Pins{ncGUID: "dc1.corp.example"}
		withStepKind(t, "ad.user.unlock", nil, accountTarget, pins, dsasFor(pins), func(ctx context.Context, s step.Step) {
			_, err := c.Write(ctx, s, WriteOp{DigestKind: key, Target: accountTarget})
			want := ErrUnknownKind
			if key == "" {
				want = ErrInvalidOp
			}
			if !errors.Is(err, want) {
				t.Errorf("%q: got %v, want %v", key, err, want)
			}
		})
		if tr.plans+tr.applies != 0 {
			t.Errorf("%q: transport reached", key)
		}
	}
}
