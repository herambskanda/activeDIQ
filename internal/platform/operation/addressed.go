package operation

import (
	"context"
	_ "embed"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The objects a directory Action names before Plan (ADR-0005 amendment M2b-F4K P1). The kernel decides
// which of them the requester may touch from the synced inventory alone (preauth.go), before any DC is
// chosen and before any directory read, so a refusal is a uniform not-found and no oracle for what exists.

// Addresser names the objects of an input. A single Action is built by Define from Typed.Addressed (first
// is 0, n is 1); a bulk Action implements it itself.
type Addresser interface {
	Addressed(ctx context.Context, in Input, inv InventoryReader, first, n int) ([]Addressed, error)
}

// Addressed is the objects of one unit (item) of an input.
type Addressed struct {
	Unit int
	Refs []AddressedRef
}

// AddressedRef is one object an input names. Connection and GUID are required; NC may be empty and is
// resolved from the inventory (or a recorded ref). When both name one, the inventory's wins and a caller
// NC that differs from it is a uniform not-found.
type AddressedRef struct {
	Ref authority.TargetRef
	// Member is "" for a single Action (M2c A1).
	Member string
	// AlsoAuthorized marks an object that preauth only requires to be known and does not decide scope on:
	// a group's member (no scope rule exists for it; the pipeline never authorises a member). The zero value
	// is the step target, which preauth decides.
	AlsoAuthorized bool
	// Deleted marks a restore's target: preauth decides it on the object's last known parent and that
	// parent's ancestry (InventoryFacts.LastKnown), from the inventory only, and fails closed.
	Deleted bool
}

// InventoryReader is the read-only inventory handle an Addresser receives. F4K declares it as ScopeReader
// only; bulk adds name resolution.
type InventoryReader interface{ ScopeReader }

// ScopeReader answers scope from the synced inventory in one batched query. It never reads a directory.
// The answers are in the order of qs; a query for an unknown object answers Found false.
type ScopeReader interface {
	InventoryFacts(ctx context.Context, tx store.Tx, t tenant.ID, qs []authority.FactsQuery) ([]InventoryFacts, error)
}

// InventoryFacts is what the inventory knows about one object. Its Facts are INVENTORY-observed, not live:
// they decide only preauth, never a write (rule 7 reads the pinned DC again). AncestorsComplete is the
// stored ancestry_complete flag AND state = 'live'; false decides nothing and fails closed.
type InventoryFacts struct {
	Found      bool
	NC         authority.NamingContextID // from the row: the carrier of a GUID's naming context
	Facts      authority.Facts
	ObservedAt time.Time
	// Deleted is true for a row in state deleted (restorable). LastKnown is then the object judged by its last
	// known parent: Ancestors are that parent and its chain, complete only when the parent is live and its own
	// chain is complete. It is the zero value for every other row, and only a Deleted ref reads it.
	Deleted   bool
	LastKnown authority.Facts
}

// DirectoryRef is one verified create, move or restore by an earlier operation (operation_directory_refs):
// the object, its container and the naming context, which preauth uses for an object the inventory has
// not synced yet.
type DirectoryRef struct {
	Object, Container, Class, Kind, Connection string
	NC                                         authority.NamingContextID
	RecordedAt                                 time.Time
}

// addressedNoneJSON is the data behind the one escape from a directory Action's duty to name its objects
// (Typed.NoRefs): the registry accepts it only for an Action id listed here, one reason per row;
// security-architect reviews a new row. It is embedded because the registry runs at boot.
//
//go:embed addressed-none.json
var addressedNoneJSON []byte

// addressedNone is the set of Action ids allowed to declare NoRefs.
func addressedNone() (map[ActionID]string, error) {
	var f struct {
		Actions []struct {
			ID     ActionID `json:"id"`
			Reason string   `json:"reason"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(addressedNoneJSON, &f, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: addressed-none.json does not decode", ErrInvalid)
	}
	out := make(map[ActionID]string, len(f.Actions))
	for _, a := range f.Actions {
		if a.ID == "" || a.Reason == "" {
			return nil, fmt.Errorf("%w: addressed-none.json rows need an id and a reason", ErrInvalid)
		}
		out[a.ID] = a.Reason
	}
	return out, nil
}

// noRefsAction is implemented by a defined Action that declared NoRefs.
type noRefsAction interface{ declaresNoRefs() bool }

// checkAddresser is the registry's refusal for a directory Action that names no objects.
func checkAddresser(a Action, d Descriptor, none map[ActionID]string) error {
	// A composite names no object of its own: its members do (submit refuses it until it is authorised per member).
	if d.Target == TargetStore || d.Target == TargetComposite {
		return nil
	}
	if nr, ok := a.(noRefsAction); ok && nr.declaresNoRefs() {
		if _, listed := none[d.ID]; !listed {
			return fmt.Errorf("%w: directory action %q declares NoRefs but is not listed in addressed-none.json", ErrInvalid, d.ID)
		}
		return nil
	}
	if _, ok := a.(Addresser); !ok {
		return fmt.Errorf("%w: directory action %q does not implement Addresser", ErrInvalid, d.ID)
	}
	return nil
}
