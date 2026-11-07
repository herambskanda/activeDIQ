package ad

import (
	"context"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
)

// This file holds function (b2) of TM-F-RIGHTS case (b) (TM-D33, threat-model §6.3 R15 (b)): the
// container-descriptor read of CN=Deleted Objects. The show-deleted control is constructed here and
// nowhere else in this package until the kind-6 deleted-target read (b1, T-1624) adds the second
// allow-listed use; T-1737 turns "exactly two functions, each with an allow list of callers" into a
// CI analyser check. Nothing here can list the container, page, or write it.

const (
	// oidShowDeleted is LDAP_SERVER_SHOW_DELETED_OID (MS-ADTS 3.1.1.3.4.1.14).
	oidShowDeleted = "1.2.840.113556.1.4.417"
	// wkguidDeletedObjects is GUID_DELETED_OBJECTS_CONTAINER_W as it appears in wellKnownObjects
	// (https://learn.microsoft.com/en-us/windows/win32/ad/binding-to-well-known-objects-using-wkguid).
	wkguidDeletedObjects = "18E2EA80684F11D2B9AA00C04F79F805"
	// deletedObjectsSDParts is owner and DACL: SD_FLAGS 0x5, never the group, never the SACL.
	deletedObjectsSDParts = uint8(SDOwner) | uint8(SDDACL)
)

// showDeleted is the show-deleted control, sent critical and without a value. It is unexported and
// built only by ReadDeletedObjectsDescriptor.
type showDeleted struct{}

func (showDeleted) GetControlType() string { return oidShowDeleted }
func (showDeleted) String() string         { return "Show deleted control" }
func (showDeleted) Encode() *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Control")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oidShowDeleted, "Control Type (Show Deleted)"))
	p.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, "Criticality"))
	return p
}

// DeletedObjectsRDN is the relative name of the container; the resolved DN must be exactly this
// child of the domain head, or the read is refused.
const deletedObjectsRDN = "Deleted Objects"

// ReadDeletedObjectsDescriptor is function (b2): it resolves CN=Deleted Objects of the given domain
// head through the head's wellKnownObjects (GUID_DELETED_OBJECTS_CONTAINER_W), then reads the
// container's nTSecurityDescriptor, owner and DACL only (SD_FLAGS 0x5), with one base-scope search
// that carries the show-deleted control and no paged-results control. The attribute list is the
// single literal nTSecurityDescriptor: not a parameter, never "*", never empty.
//
// Allowed callers (TM-D33 rules 4 and 5): kind 6 step 7's grant check and VerifyConnection's R15 (b)
// findings. The head is a domain NC head the caller already holds by GUID.
//
// A container the identity cannot read answers INSUFFICIENT_RIGHTS: the DC either refuses the
// search or returns the entry with no attribute, and neither is "the container has no descriptor".
// A head with no Deleted Objects wellKnownObjects value, or a value that is not the container's DN
// directly under the head, is a protocol error.
func (s *Session) ReadDeletedObjectsDescriptor(ctx context.Context, head dn.ObjectRef) (sd.Raw, error) {
	headEntry, err := s.Read(ctx, head, []string{"wellKnownObjects"}, ReadOptions{})
	if err != nil {
		return nil, err
	}
	headDN, err := dn.Parse(headEntry.DN, dn.Strict)
	if err != nil {
		return nil, fail(CodeProtocol, "domain head name", err)
	}
	container, ok := deletedObjectsDN(headEntry.Strings("wellKnownObjects"), headDN)
	if !ok {
		return nil, fail(CodeProtocol, "deleted objects container not advertised", nil)
	}
	base, err := dn.DNRef(container).ForRequest()
	if err != nil {
		return nil, fail(CodeProtocol, "deleted objects container name", err)
	}
	flags := SDFlags{bits: deletedObjectsSDParts}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil, fail(CodeUnreachable, "session closed", nil)
	}
	stop := s.watch(ctx, s.conn)
	defer stop()
	res, err := s.searchOnceLocked(ctx, base, ldap.ScopeBaseObject, objectClassPresent,
		[]string{"nTSecurityDescriptor"}, []ldap.Control{flags.control(), showDeleted{}})
	if err != nil {
		return nil, err
	}
	if len(res.Entries) != 1 {
		return nil, fail(CodeObjectNotFound, "", nil)
	}
	vals := res.Entries[0].GetRawAttributeValues("nTSecurityDescriptor")
	if len(vals) != 1 {
		// A descriptor the caller may not read comes back as an entry with zero attributes, not as an
		// error (TM-D33, measured T-1633): absence is "not readable", never "no descriptor".
		return nil, fail(CodeInsufficientRights, "descriptor not returned", nil)
	}
	return sd.Raw(vals[0]), nil
}

// deletedObjectsDN picks the container DN out of the head's wellKnownObjects values
// ("B:32:<hex guid>:<DN>") and accepts it only as CN=Deleted Objects directly under the head.
func deletedObjectsDN(values []string, head dn.DN) (dn.DN, bool) {
	prefix := "B:32:" + wkguidDeletedObjects + ":"
	for _, v := range values {
		if len(v) <= len(prefix) || !strings.EqualFold(v[:len(prefix)], prefix) {
			continue
		}
		c, err := dn.Parse(v[len(prefix):], dn.Strict)
		if err != nil || c.Len() != head.Len()+1 || !dn.Equal(c.Parent(), head) {
			return dn.DN{}, false
		}
		first := c.RDNs()[0]
		if first.Type() != dn.CN || !strings.EqualFold(first.Value(), deletedObjectsRDN) {
			return dn.DN{}, false
		}
		return c, true
	}
	return dn.DN{}, false
}
