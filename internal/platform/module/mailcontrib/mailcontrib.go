// Package mailcontrib is the mail renderer contribution a module registers with Registrar.Mail.
//
// Like jobcontrib it sits above platform/module so that platform/module imports neither the Delivery
// store nor store (ADR-0005 rule 13): module sees only the module.Mail interface.
package mailcontrib

import (
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
)

// Renderer renders the Deliveries of one purpose. Purpose must start with "<moduleID>.".
type Renderer struct {
	Purpose  string
	Renderer delivery.Renderer
}

// MailPurpose implements module.Mail.
func (r Renderer) MailPurpose() string { return r.Purpose }

// All returns the renderers the loaded modules registered, by purpose. It fails when a contribution is
// not a Renderer from this package or has no renderer, which Boot cannot check.
func All(c *module.Contributions) (map[string]delivery.Renderer, error) {
	out := map[string]delivery.Renderer{}
	for _, m := range c.Mails() {
		r, ok := m.(Renderer)
		if !ok || r.Renderer == nil {
			return nil, fmt.Errorf("mailcontrib: mail purpose %q (%T) is not a mailcontrib.Renderer with a renderer", m.MailPurpose(), m)
		}
		out[r.Purpose] = r.Renderer
	}
	return out, nil
}
