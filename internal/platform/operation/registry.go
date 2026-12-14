package operation

import (
	"fmt"
	"sort"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// validate checks the Descriptor fields every Action must carry (O5 "lacks a Descriptor field").
func (d Descriptor) validate() error {
	switch {
	case strings.Count(string(d.ID), ".") < 2 || strings.ContainsAny(string(d.ID), " \t\n/"):
		return fmt.Errorf("%w: id %q is not <owner>.<noun>.<verb>", ErrInvalid, d.ID)
	case d.Version < 1:
		return fmt.Errorf("%w: %q has no version", ErrInvalid, d.ID)
	case d.Permission == "":
		return fmt.Errorf("%w: %q has no permission", ErrInvalid, d.ID)
	case !d.ScopeClass.Valid():
		return fmt.Errorf("%w: %q declares no scope class for %q", ErrInvalid, d.ID, d.Permission)
	case d.ScopeClass == authz.ScopePlatform && !d.StepUp:
		// A platform Action changes the installation: it needs a fresh step-up (ADR-0009 fitness 2).
		return fmt.Errorf("%w: platform action %q must require step-up", ErrInvalid, d.ID)
	case d.Input == "":
		return fmt.Errorf("%w: %q has no input schema", ErrInvalid, d.ID)
	case d.AuditKind == "":
		return fmt.Errorf("%w: %q has no audit kind", ErrInvalid, d.ID)
	case d.Reversibility.rank() < 0:
		return fmt.Errorf("%w: %q has no reversibility class", ErrInvalid, d.ID)
	case d.StepUp && d.StepUpWhen != nil:
		return fmt.Errorf("%w: %q sets both StepUp and StepUpWhen; they are mutually exclusive", ErrInvalid, d.ID)
	case d.PlatformAudit && !d.StepUp:
		return fmt.Errorf("%w: %q is a platform Action and needs StepUp (ADR-0009 §5)", ErrInvalid, d.ID)
	case d.PlatformAudit && d.Target != TargetStore:
		// A directory target takes the job path, which writes neither the platform chain nor its alert.
		return fmt.Errorf("%w: platform action %q must target the store", ErrInvalid, d.ID)
	case d.RequiresTenantConsent && !d.PlatformAudit:
		return fmt.Errorf("%w: %q requires tenant consent and so must be a PlatformAudit Action", ErrInvalid, d.ID)
	}
	switch d.Target {
	case TargetAD, TargetEntra, TargetStore, TargetComposite:
		return d.validateComposite()
	}
	return fmt.Errorf("%w: %q has no target kind", ErrInvalid, d.ID)
}

// maxItemsPerSubject bounds Descriptor.MaxItemsPerSubject (ADR-0005 A1).
const maxItemsPerSubject = 64

// validateComposite checks what one Descriptor alone can say about composite planning (ADR-0005 A1).
// What a composite's Members resolve to is checked by NewRegistry, once every Action is known.
func (d Descriptor) validateComposite() error {
	composite := d.Target == TargetComposite
	// An authority tokens and automation may never hold, which a composite must not carry.
	reserved := d.ControlPlane || d.PlatformAudit || d.RequiresTenantConsent || d.ScopeClass == authz.ScopePlatform
	switch {
	case d.Composable && (composite || d.Target == TargetStore):
		return fmt.Errorf("%w: %q is a %s action and cannot be Composable", ErrInvalid, d.ID, d.Target)
	case (composite || d.Composable) && reserved:
		return fmt.Errorf("%w: %q carries a control-plane or platform authority and cannot be part of a composite", ErrInvalid, d.ID)
	case !composite && (len(d.Members) > 0 || d.MaxItemsPerSubject != 0):
		return fmt.Errorf("%w: %q declares Members or MaxItemsPerSubject but is not a composite", ErrInvalid, d.ID)
	case composite && len(d.Members) == 0:
		return fmt.Errorf("%w: composite %q has no Members", ErrInvalid, d.ID)
	case composite && (d.MaxItemsPerSubject < 1 || d.MaxItemsPerSubject > maxItemsPerSubject):
		return fmt.Errorf("%w: composite %q needs MaxItemsPerSubject from 1 to %d", ErrInvalid, d.ID, maxItemsPerSubject)
	case composite && (d.Creates || d.SubjectAttr != ""):
		return fmt.Errorf("%w: composite %q declares Creates or SubjectAttr, which only a member has", ErrInvalid, d.ID)
	}
	if d.SubjectAttr != "" {
		if _, err := step.UseValue(d.SubjectAttr); err != nil {
			return fmt.Errorf("%w: %q has a SubjectAttr that is not an attribute name", ErrInvalid, d.ID)
		}
	}
	return nil
}

// checkMembers resolves one composite's allow-list against the registered Actions (ADR-0005 A1). A
// member that passes is Composable, so validateComposite has already refused a composite, a Store
// target and a reserved authority.
func (r *Registry) checkMembers(d Descriptor) error {
	worstClass, secretInput := Reversible, false
	seen := make(map[ActionID]bool, len(d.Members))
	for _, id := range d.Members {
		a, ok := r.byID[id]
		if !ok {
			return fmt.Errorf("%w: composite %q names member %q, which is not registered", ErrInvalid, d.ID, id)
		}
		m := a.Describe()
		if !m.Composable {
			return fmt.Errorf("%w: composite %q names member %q, which is not Composable", ErrInvalid, d.ID, id)
		}
		if seen[id] {
			return fmt.Errorf("%w: composite %q names member %q twice", ErrInvalid, d.ID, id)
		}
		seen[id] = true
		if m.Reversibility.rank() > worstClass.rank() {
			worstClass = m.Reversibility
		}
		secretInput = secretInput || m.SecretInput
	}
	if d.Reversibility != worstClass {
		return fmt.Errorf("%w: composite %q declares Reversibility %q, the worst of its members is %q", ErrInvalid, d.ID, d.Reversibility, worstClass)
	}
	if secretInput && !d.SecretInput {
		return fmt.Errorf("%w: composite %q has a member with SecretInput and must declare SecretInput", ErrInvalid, d.ID)
	}
	return nil
}

// bindComposite checks a composite's Members and hands it the member Actions they resolve to.
func (r *Registry) bindComposite(d Descriptor) error {
	c, ok := r.byID[d.ID].(compositeAction)
	if !ok || !c.complete() {
		return fmt.Errorf("%w: composite %q is not built with DefineComposite or has no plan function", ErrInvalid, d.ID)
	}
	if err := r.checkMembers(d); err != nil {
		return err
	}
	members := make(map[ActionID]Action, len(d.Members))
	for _, id := range d.Members {
		members[id] = r.byID[id]
	}
	r.byID[d.ID] = c.bind(members)
	return nil
}

// Registry is the set of registered Actions, built once at boot from module.Contributions.Actions()
// and the kernel packages' actions subpackages. It is immutable after NewRegistry.
type Registry struct {
	byID map[ActionID]Action
	ids  []ActionID
}

// NewRegistry validates every Descriptor and refuses a duplicate ID.
func NewRegistry(actions ...Action) (*Registry, error) {
	r := &Registry{byID: make(map[ActionID]Action, len(actions))}
	none, err := addressedNone()
	if err != nil {
		return nil, err
	}
	for _, a := range actions {
		if a == nil {
			return nil, fmt.Errorf("%w: nil action", ErrInvalid)
		}
		d := a.Describe()
		if err := d.validate(); err != nil {
			return nil, err
		}
		// A composite has no step of its own to read back: reconciliation observes through the member.
		if _, ok := a.(Observer); !ok && d.Target != TargetStore && d.Target != TargetComposite {
			// Reconciliation needs to read the target back (rule 6); a Directory Action without it
			// would leave a crashed step applying.
			return nil, fmt.Errorf("%w: directory action %q does not implement Observer", ErrInvalid, d.ID)
		}
		if err := checkAddresser(a, d, none); err != nil {
			return nil, err
		}
		if _, dup := r.byID[d.ID]; dup {
			return nil, fmt.Errorf("%w: action %q registered twice", ErrInvalid, d.ID)
		}
		if err := authz.RegisterScopeClass(d.Permission, d.ScopeClass); err != nil {
			return nil, fmt.Errorf("%w: action %q: %w", ErrInvalid, d.ID, err)
		}
		r.byID[d.ID] = a
		r.ids = append(r.ids, d.ID)
	}
	for _, id := range r.ids {
		if d := r.byID[id].Describe(); d.Target == TargetComposite {
			if err := r.bindComposite(d); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(r.ids, func(i, j int) bool { return r.ids[i] < r.ids[j] })
	return r, nil
}

// Lookup returns the Action with the given ID.
func (r *Registry) Lookup(id ActionID) (Action, bool) {
	if r == nil {
		return nil, false
	}
	a, ok := r.byID[id]
	return a, ok
}

// Catalogue lists the registered Descriptors in ID order, for search and the command palette
// (ADR-0003 F4). It is read-only: a Descriptor is a value.
func (r *Registry) Catalogue() []Descriptor {
	if r == nil {
		return nil
	}
	out := make([]Descriptor, 0, len(r.ids))
	for _, id := range r.ids {
		out = append(out, r.byID[id].Describe())
	}
	return out
}
