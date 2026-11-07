// Package scope is the escape-control named-operation table of the AD connector (safe-primitives
// §3.5, LF-30, rule escape-control-oid): the only place a search-widening control OID (show-deleted,
// show-recycled, ASQ, phantom root) may be spelled. Each named operation owns its control, its
// scope, its attribute list and the way it is used; a caller selects an operation by name and cannot
// choose a control. It is a leaf package: connector/ad imports it, never the reverse.
package scope

import (
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// oidShowDeleted is LDAP_SERVER_SHOW_DELETED_OID (MS-ADTS 3.1.1.3.4.1.14).
const oidShowDeleted = "1.2.840.113556.1.4.417"

// DeletedObjectsDescriptorRead is the named operation behind TM-F-RIGHTS case (b2) (TM-D33,
// threat-model §6.3 R15 (b)): one base-scope read of the CN=Deleted Objects container's
// nTSecurityDescriptor, with the show-deleted control sent critical, no paged-results control and
// no other attribute. The operation is fixed: the attribute list is not a parameter.
var DeletedObjectsDescriptorRead = Operation{
	name:       "DeletedObjectsDescriptorRead",
	attributes: []string{"nTSecurityDescriptor"},
	controls:   []ldap.Control{showDeleted{}},
}

// Operation is a named, fixed escape-control search shape. Its zero value carries nothing.
type Operation struct {
	name       string
	attributes []string
	controls   []ldap.Control
}

// Name is the operation's name for logs and the audit trail.
func (o Operation) Name() string { return o.name }

// Attributes returns a copy of the operation's fixed attribute list.
func (o Operation) Attributes() []string { return append([]string(nil), o.attributes...) }

// Controls returns the operation's escape controls, to be sent with the caller's own non-escape
// controls (SD flags).
func (o Operation) Controls() []ldap.Control { return append([]ldap.Control(nil), o.controls...) }

// showDeleted is the show-deleted control, sent critical and without a value.
type showDeleted struct{}

func (showDeleted) GetControlType() string { return oidShowDeleted }
func (showDeleted) String() string         { return "Show deleted control" }
func (showDeleted) Encode() *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Control")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oidShowDeleted, "Control Type (Show Deleted)"))
	p.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, "Criticality"))
	return p
}
