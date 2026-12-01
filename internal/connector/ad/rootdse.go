package ad

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// RootDSE is the subset of the DC's rootDSE the connector uses.
type RootDSE struct {
	DNSHostName                   string
	ServerName                    string
	DSServiceName                 string
	DefaultNamingContext          string
	RootDomainNamingContext       string
	ConfigurationNamingContext    string
	SchemaNamingContext           string
	NamingContexts                []string
	SupportedControls             []string
	SupportedCapabilities         []string
	DomainFunctionality           int
	ForestFunctionality           int
	DomainControllerFunctionality int
	HighestCommittedUSN           int64
	IsSynchronized                bool
	IsGlobalCatalogReady          bool
	// VendorName is set by Samba ("Samba Team (https://www.samba.org)") and not by Windows [UNVERIFIED:
	// confirm on the Windows lab]; it only labels a capability, nothing is gated on it.
	VendorName string
	// ValidFSMOs is the DC's own list of the FSMO role objects it holds (DNs); HasValidFSMOs is false
	// when the DC does not return the attribute at all, so "holds no role" is never guessed.
	ValidFSMOs    []string
	HasValidFSMOs bool
	// CurrentTime is the DC's clock (rootDSE currentTime); zero when absent or unparseable.
	CurrentTime time.Time
	// HasGCReady is true when the DC returned isGlobalCatalogReady at all (Samba may not).
	HasGCReady bool
}

// SupportsControl reports whether the DC advertises the control OID.
func (r RootDSE) SupportsControl(oid string) bool {
	for _, c := range r.SupportedControls {
		if c == oid {
			return true
		}
	}
	return false
}

var rootDSEAttrs = []string{
	"dnsHostName", "serverName", "dsServiceName", "defaultNamingContext", "rootDomainNamingContext",
	"configurationNamingContext", "schemaNamingContext", "namingContexts", "supportedControl",
	"supportedCapabilities", "domainFunctionality", "forestFunctionality",
	"domainControllerFunctionality", "highestCommittedUSN", "isSynchronized", "isGlobalCatalogReady",
	"vendorName", "validFSMOs", "currentTime",
}

// RootDSE reads the rootDSE of the bound DC (anonymous-readable, but read on the bound session so
// the answer is the same DC the later requests use).
func (s *Session) RootDSE(ctx context.Context) (*RootDSE, error) {
	res, err := s.searchOnce(ctx, "", ldap.ScopeBaseObject, objectClassPresent, rootDSEAttrs, nil)
	if err != nil {
		return nil, err
	}
	if len(res.Entries) != 1 {
		return nil, fail(CodeProtocol, "rootDSE not returned", nil)
	}
	e := res.Entries[0]
	one := func(n string) string { return e.GetAttributeValue(n) }
	num := func(n string) int { v, _ := strconv.Atoi(one(n)); return v }
	usn, _ := strconv.ParseInt(one("highestCommittedUSN"), 10, 64)
	return &RootDSE{
		DNSHostName:                   one("dnsHostName"),
		ServerName:                    one("serverName"),
		DSServiceName:                 one("dsServiceName"),
		DefaultNamingContext:          one("defaultNamingContext"),
		RootDomainNamingContext:       one("rootDomainNamingContext"),
		ConfigurationNamingContext:    one("configurationNamingContext"),
		SchemaNamingContext:           one("schemaNamingContext"),
		NamingContexts:                e.GetAttributeValues("namingContexts"),
		SupportedControls:             e.GetAttributeValues("supportedControl"),
		SupportedCapabilities:         e.GetAttributeValues("supportedCapabilities"),
		DomainFunctionality:           num("domainFunctionality"),
		ForestFunctionality:           num("forestFunctionality"),
		DomainControllerFunctionality: num("domainControllerFunctionality"),
		HighestCommittedUSN:           usn,
		IsSynchronized:                one("isSynchronized") == "TRUE",
		IsGlobalCatalogReady:          one("isGlobalCatalogReady") == "TRUE",
		VendorName:                    one("vendorName"),
		ValidFSMOs:                    e.GetAttributeValues("validFSMOs"),
		HasValidFSMOs:                 len(e.GetAttributeValues("validFSMOs")) > 0,
		CurrentTime:                   parseGeneralized(one("currentTime")),
		HasGCReady:                    one("isGlobalCatalogReady") != "",
	}, nil
}

// IsSamba reports whether the rootDSE names Samba as its vendor.
func (r RootDSE) IsSamba() bool { return strings.Contains(strings.ToLower(r.VendorName), "samba") }

// parseGeneralized reads a rootDSE currentTime ("20261201101500.0Z"); zero when it is not one.
func parseGeneralized(v string) time.Time {
	for _, layout := range []string{"20060102150405.0Z", "20060102150405Z", "20060102150405.000000Z"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
