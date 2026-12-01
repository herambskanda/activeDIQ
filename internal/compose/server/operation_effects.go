package server

import (
	"context"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// recordOperationEffect is the runner's OnApplied hook (T-2591): it tells the inventory what an applied
// directory step wrote, so the change history can link the change the sync later observes to its operation.
// Only an AD step on an existing object (a GUID) is recorded; a create has no GUID until the sync sees it,
// so its row stays "not recorded". Names only: the member diff pseudo-name "~member" is the attribute
// member, and a password write is named by the attribute that moves with it, pwdLastSet, so the sync's
// pwdLastSet change is covered without any secret name reaching the table.
func recordOperationEffect(ctx context.Context, q store.Tx, a operation.AppliedStep) error {
	e, ok := effectOf(a)
	if !ok {
		return nil
	}
	if err := (inventory.Writer{}).RecordEffect(ctx, q, e); err != nil && err != inventory.ErrInvalid { // an id the inventory cannot key: nothing to link
		return err
	}
	return nil
}

// effectOf maps an applied step to the effect the inventory stores; false when the step has none to link.
func effectOf(a operation.AppliedStep) (inventory.OperationEffect, bool) {
	if a.Target.Connection == "" || a.Target.GUID == "" || a.Kind == writechange.KeyObjectCreate || a.Requester.ID == "" {
		return inventory.OperationEffect{}, false
	}
	var names []string
	if a.Kind == writechange.KeyObjectDelete {
		names = []string{inventory.EffectDeleted}
	}
	for _, n := range a.Attributes {
		n = strings.TrimPrefix(n, "~")
		switch {
		case n == "":
		case strings.EqualFold(n, "unicodePwd"), strings.EqualFold(n, "userPassword"):
			names = append(names, "pwdLastSet")
		default:
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return inventory.OperationEffect{}, false
	}
	return inventory.OperationEffect{
		Ref:       inventory.Ref{Connection: inventory.ConnectionID(strings.ToLower(a.Target.Connection)), Object: inventory.GUID(strings.ToLower(a.Target.GUID))},
		Operation: a.Operation, Principal: string(a.Requester.ID), Attributes: names, AppliedAt: a.StartedAt,
	}, true
}
