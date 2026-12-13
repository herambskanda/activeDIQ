package operation

import "fmt"

// Bind fills a registry built empty, once. The composition root builds the Runner before the modules
// boot (their services take it), so it binds module.Contributions.Actions() here after Boot and before
// anything is served. The same checks as NewRegistry apply; a second bind is refused.
func (r *Registry) Bind(actions ...Action) error {
	if len(r.byID) != 0 {
		return fmt.Errorf("%w: the registry is already bound", ErrInvalid)
	}
	n, err := NewRegistry(actions...)
	if err != nil {
		return err
	}
	*r = *n
	return nil
}
