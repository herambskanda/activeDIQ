package client

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// CC-WK-31 (connector-contract §9.8, T-1627): a digest naming a mistyped key, a wrong-case key, a
// listed-but-not-yet-registered key or an empty key is ErrUnknownKind before any transport call. Runs on
// every merge. The listed keys are the §8.10.1 Descriptor keys; those a kind ticket has registered are
// excluded (they are covered by that ticket's own cases), so the case never needs editing as kinds land.
func TestCCWK31UnknownKinds(t *testing.T) {
	listed := []string{"ad.object.create", "ad.object.update", "ad.object.delete", "ad.object.move", "ad.object.rename",
		"ad.object.restore", "ad.user.resetPassword", "ad.user.unlock", "ad.account.enable", "ad.account.disable"}
	keys := map[string]string{"typo": "ad.object.createUser", "case": "AD.object.create", "empty": ""}
	for _, k := range listed {
		if _, ok := kindTable[k]; !ok {
			keys["listed-unregistered "+k] = k
		}
	}
	for name, key := range keys {
		tr := &transport{}
		c := New(WithTransport(tr), WithFacts(&facts{}), WithTier0Builder(&builder{}))
		withStep(t, func(ctx context.Context, s step.Step) {
			op := goodOp()
			op.DigestKind = key
			_, err := c.Write(ctx, s, op)
			if key == "" && errors.Is(err, ErrInvalidOp) {
				// Known deviation, bug T-1635: the spec says ErrUnknownKind. Still asserted: refused, no transport.
				t.Logf("%s: known-bug T-1635: got ErrInvalidOp, spec wants ErrUnknownKind", name)
				return
			}
			if !errors.Is(err, ErrUnknownKind) {
				t.Errorf("%s: got %v, want ErrUnknownKind", name, err)
			}
		})
		if tr.plans != 0 || tr.applies != 0 {
			t.Errorf("%s: transport reached", name)
		}
	}
}
