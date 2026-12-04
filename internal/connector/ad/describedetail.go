package ad

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad/scope"
	"github.com/skenzeriq/activediq/internal/directory/dn"
)

// Tri is a fact the directory may not expose: never a default of false or zero (contract rule 10).
type Tri uint8

const (
	TriUnknown Tri = iota
	TriFalse
	TriTrue
)

func triOf(b bool) Tri {
	if b {
		return TriTrue
	}
	return TriFalse
}

// DCFacts are the facts one DC reports about itself on a session bound to it (connector-contract §4).
// Fields the DC does not expose stay unknown or unset.
type DCFacts struct {
	Identity DCIdentity
	// Functionality is rootDSE domainControllerFunctionality; HasFunctionality is false when absent.
	Functionality    uint32
	HasFunctionality bool
	GlobalCatalog    Tri
	// PDC is TRUE only when the DC's own validFSMOs names the domain head; FALSE when it does not;
	// unknown when the DC does not return validFSMOs.
	PDC Tri
	// HighestCommittedUSN is zero when the DC did not return a positive value.
	HighestCommittedUSN int64
	// DCTime is the DC's clock; zero when it does not say.
	DCTime time.Time
	// SupportsDirSync and SupportsShowDeleted come from supportedControl.
	SupportsDirSync, SupportsShowDeleted bool
}

// DCFacts reads the bound DC's own facts. domainHead is the DN of the domain NC the DC serves
// (the PDC role is the domain head's FSMO), empty to leave PDC unknown.
func (s *Session) DCFacts(ctx context.Context, domainHead string) (DCFacts, error) {
	id, err := s.DCIdentity(ctx)
	if err != nil {
		return DCFacts{}, err
	}
	rd, err := s.RootDSE(ctx)
	if err != nil {
		return DCFacts{}, err
	}
	f := DCFacts{Identity: id, DCTime: rd.CurrentTime}
	f.SupportsDirSync, f.SupportsShowDeleted = scope.Advertised(rd.SupportedControls)
	if rd.DomainControllerFunctionality > 0 {
		f.Functionality, f.HasFunctionality = uint32(rd.DomainControllerFunctionality), true
	}
	if rd.HasGCReady {
		f.GlobalCatalog = triOf(rd.IsGlobalCatalogReady)
	}
	if rd.HighestCommittedUSN > 0 {
		f.HighestCommittedUSN = rd.HighestCommittedUSN
	}
	if domainHead != "" {
		if f.PDC, err = s.pdcRole(ctx, rd, domainHead); err != nil {
			return DCFacts{}, err
		}
	}
	return f, nil
}

// ForestSettings are the forest-wide deletion settings (DM-10.I6). A nil pointer means the attribute
// is absent; the caller applies the documented default, this never does.
type ForestSettings struct {
	RecycleBin               Tri
	TombstoneDays            *uint32
	DeletedObjectLifetimeDay *uint32
	ForestFunctionality      *uint32
}

// ForestSettings reads the settings on the bound session.
func (s *Session) ForestSettings(ctx context.Context) (ForestSettings, error) {
	rd, err := s.RootDSE(ctx)
	if err != nil {
		return ForestSettings{}, err
	}
	var out ForestSettings
	if v := rd.ForestFunctionality; v > 0 {
		u := uint32(v)
		out.ForestFunctionality = &u
	}
	d, err := dn.Parse(rd.ConfigurationNamingContext, dn.Strict)
	if err != nil {
		return out, fail(CodeProtocol, "configuration naming context is not a DN", err)
	}
	for _, name := range []string{"Services", "Windows NT", "Directory Service"} {
		if d, err = dn.Child(d, dn.CN, name); err != nil {
			return out, fail(CodeProtocol, "directory service object", err)
		}
	}
	e, err := s.Read(ctx, dn.DNRef(d), []string{"tombstoneLifetime", "msDS-DeletedObjectLifetime"}, ReadOptions{})
	if err != nil {
		return out, err
	}
	days := func(name string) (*uint32, error) {
		v := e.Raw(name)
		if len(v) == 0 {
			return nil, nil
		}
		n, perr := strconv.ParseUint(string(v[0]), 10, 32)
		if perr != nil || n == 0 {
			return nil, fail(CodeProtocol, "deletion lifetime is not a positive number of days", nil)
		}
		u := uint32(n)
		return &u, nil
	}
	if out.TombstoneDays, err = days("tombstoneLifetime"); err != nil {
		return out, err
	}
	// msDS-DeletedObjectLifetime is in days too; an absent value stays unset.
	if out.DeletedObjectLifetimeDay, err = days("msDS-DeletedObjectLifetime"); err != nil {
		return out, err
	}
	// Samba has no optional-feature object, so RecycleBin answers false there; that is a read answer,
	// not a guess. A read that fails leaves it unknown.
	if on, rerr := s.RecycleBin(ctx); rerr == nil {
		out.RecycleBin = triOf(on)
	}
	return out, nil
}

// Servers is the configured DC list, in the order it is tried (host or host:port). It names where an
// unreachable answer's attempts went; it carries no credential.
func (s *Session) Servers() []string {
	out := make([]string, 0, len(s.cfg.Servers))
	for _, v := range s.cfg.Servers {
		h, _ := splitHostPort(v)
		out = append(out, strings.ToLower(h))
	}
	return out
}

// pdcRole is whether this DC holds the PDC emulator role. The DC's own validFSMOs is the authority
// (a DC that has not replicated a role move still reports the old fSMORoleOwner). Samba answers a
// validFSMOs request with an operations error: there the DC's own copy of the domain head's
// fSMORoleOwner is the only evidence, and the stale-owner cross-check is a Windows-lab case
// (CC-DESC-09). With neither, the answer is unknown.
func (s *Session) pdcRole(ctx context.Context, rd *RootDSE, domainHead string) (Tri, error) {
	head, err := dn.Parse(domainHead, dn.Strict)
	if err != nil {
		return TriUnknown, nil
	}
	res, err := s.searchOnce(ctx, "", ldap.ScopeBaseObject, objectClassPresent, []string{"validFSMOs"}, nil)
	var valid []string
	if err == nil && len(res.Entries) == 1 {
		valid = res.Entries[0].GetAttributeValues("validFSMOs")
	}
	switch pdcPath(err, CodeOf(err)) {
	case pdcByValid:
		return pdcFromValid(valid, head), nil
	case pdcFail:
		return TriUnknown, err
	}
	e, err := s.Read(ctx, dn.DNRef(head), []string{"fSMORoleOwner"}, ReadOptions{})
	if err != nil {
		if CodeOf(err) == CodeProtocol || CodeOf(err) == CodeObjectNotFound || CodeOf(err) == CodeInsufficientRights {
			return TriUnknown, nil
		}
		return TriUnknown, err
	}
	v := e.Strings("fSMORoleOwner")
	own, oerr := dn.Parse(rd.DSServiceName, dn.Strict)
	if len(v) != 1 || oerr != nil {
		return TriUnknown, nil
	}
	owner, perr := dn.Parse(v[0], dn.Strict)
	if perr != nil {
		return TriUnknown, nil
	}
	return triOf(owner.Equal(own)), nil
}

type pdcRoute int

const (
	pdcByValid pdcRoute = iota // validFSMOs answered: it alone decides
	pdcByOwner                 // Samba refused the request: fall back to the DC's fSMORoleOwner copy
	pdcFail                    // any other error
)

// pdcPath picks the evidence. The fSMORoleOwner fallback is only for the Samba refusal (a protocol
// error on the validFSMOs request); an answered request, even an empty one, never consults it: a DC
// that holds no valid roles must not be reported as PDC from its own stale copy (CC-DESC-09).
func pdcPath(searchErr error, code Code) pdcRoute {
	switch {
	case searchErr == nil:
		return pdcByValid
	case code == CodeProtocol:
		return pdcByOwner
	}
	return pdcFail
}

// pdcFromValid is TRUE when validFSMOs names the domain head, FALSE when it answers without it. An
// empty answer is FALSE: the DC holds no valid role.
func pdcFromValid(valid []string, head dn.DN) Tri {
	for _, v := range valid {
		if d, perr := dn.Parse(v, dn.Strict); perr == nil && d.Equal(head) {
			return TriTrue
		}
	}
	return TriFalse
}
