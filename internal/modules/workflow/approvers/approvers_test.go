package approvers

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var errLookup = errors.New("boom")

type status struct{}

// Active: only "ok" is active; "broken" fails while claiming active; every other id is unknown.
func (status) Active(_ context.Context, _ store.Tx, _ tenant.ID, a string) (bool, error) {
	if a == "broken" {
		return true, errLookup
	}
	return a == "ok", nil
}

func Test_disabled_or_unknown_approver_does_not_count(t *testing.T) {
	var tid tenant.ID
	got, err := Counted(context.Background(), status{}, nil, tid, []string{"ok", "disabled", "deleted", "broken", ""})
	if !slices.Equal(got, []string{"ok"}) || !errors.Is(err, errLookup) {
		t.Fatalf("counted %v, err %v", got, err)
	}
	got, err = Counted(context.Background(), nil, nil, tid, []string{"ok"})
	if len(got) != 0 || !errors.Is(err, ErrNoStatus) {
		t.Fatalf("no source: counted %v, err %v", got, err)
	}
}
