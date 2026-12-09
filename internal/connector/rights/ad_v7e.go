package rights

import (
	"errors"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// v7e: the connector's own account must lie outside every managed root, or the rights delegated on
// the root apply to the account itself. Its object is found by SID, then it and each ancestor up to
// the domain head is matched with the roots by objectGUID, so no DN text is ever compared and a
// root that no longer exists contains nothing. An answer that cannot be had is COULD_NOT_VERIFY,
// never a plain block an override could acknowledge.
func (c *adCheck) v7e() {
	if len(c.in.ManagedRoots) == 0 {
		return
	}
	roots := map[adguid.GUID]bool{}
	for _, g := range c.in.ManagedRoots {
		roots[g] = true
	}
	// The domain heads this run knows, by objectGUID.
	heads := map[adguid.GUID]bool{}
	for _, h := range c.in.ManagedDomains {
		heads[h] = true
	}
	if c.in.RootNC != nil {
		heads[*c.in.RootNC] = true
	}
	var at dn.DN
	read := func(ref dn.ObjectRef) (*ad.Entry, adguid.GUID, error) {
		e, err := c.d.Read(c.ctx, ref, []string{"objectGUID"}, ad.ReadOptions{})
		if err != nil {
			return nil, adguid.GUID{}, err
		}
		g, err := e.GUID()
		return e, g, err
	}
	e, g, err := read(dn.SIDRef(c.idSID))
	if err == nil {
		at, err = dn.Parse(e.DN, dn.Strict)
	}
	for err == nil {
		if at.Len() == 0 {
			err = errors.New("rights: the connector identity has no domain head ancestor")
			break
		}
		if roots[g] {
			c.add(&v1.RightsFinding{Check: v7, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT,
				Severity: v1.FindingSeverity_FINDING_SEVERITY_BLOCK, Code: CodeIdentityInRoot}, g, c.idGUID.String())
		}
		// The walk ends on a known head, not on DN text; with none known, on the first DC= RDN.
		if heads[g] || len(heads) == 0 && at.RDNs()[0].Type() == dn.DC {
			return
		}
		at = at.Parent()
		_, g, err = read(dn.DNRef(at))
	}
	c.cannot(v7, nil, err)
}
