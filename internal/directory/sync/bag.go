package sync

import (
	"slices"

	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// This file is the one definition of what a sync stores in the generic attribute bag, and in what encoding.
// The full-read Mapper and the feed ChangeMapper both work from bagAttrs, so an attribute stored by one is
// stored, changed and cleared by the other. Add a bag attribute here and on the closed list, nowhere else.

// bagScope says which objects an attribute is stored for.
type bagScope uint8

const (
	anyObject bagScope = iota
	// printQueueOnly keeps a computer's own location and the like out of its bag.
	printQueueOnly
	// goneOnly is a deleted or recycled object.
	goneOnly
)

type bagAttr struct {
	// attr is the directory attribute, key the bag key.
	attr, key string
	scope     bagScope
	// encode reads an attribute that is in set and returns what to store, or nil when there is nothing to
	// store (no value, an empty value): the full read then leaves the key out and the feed removes it.
	encode func(set attrSet, name string) (any, error)
}

// maxSearchValues bounds how many values of a multi-valued search attribute are kept (proxyAddresses,
// servicePrincipalName, sIDHistory). The first values are kept; the rest are not searchable, so one
// object with thousands of SPNs cannot push its attribute bag over the store's size limit.
const maxSearchValues = 64

// logonHoursLen is the size of the logonHours schedule: 168 bits, one per hour of the week.
const logonHoursLen = 21

// The bounds of the search identifiers (T-1129, ADR-0011 rule 9) allow a little more than each schema
// rangeUpper, and bound the stored size, not the schema. No secret or confidential attribute is listed
// here (Test_closed_list_* pin the list).
var bagAttrs = []bagAttr{
	// dNSHostName's rangeUpper is 2048 (a computer's creator writes it); the others are at most 256.
	{"mail", "mail", anyObject, textValue(maxDNSHostName)},
	{"company", "company", anyObject, textValue(maxDNSHostName)},
	{"dNSHostName", "dNSHostName", anyObject, textValue(maxDNSHostName)},
	{"operatingSystem", "operatingSystem", anyObject, textValue(maxDNSHostName)},
	{"operatingSystemVersion", "operatingSystemVersion", anyObject, textValue(maxDNSHostName)},
	{"givenName", "givenName", anyObject, firstValue(256)},
	{"sn", "sn", anyObject, firstValue(256)},
	{"title", "title", anyObject, firstValue(256)},
	{"department", "department", anyObject, firstValue(256)},
	{"physicalDeliveryOfficeName", "physicalDeliveryOfficeName", anyObject, firstValue(256)},
	{"employeeID", "employeeID", anyObject, firstValue(256)},
	{"employeeNumber", "employeeNumber", anyObject, firstValue(512)},
	{"mailNickname", "mailNickname", anyObject, firstValue(256)},
	{"proxyAddresses", "proxyAddresses", anyObject, searchList},
	{"servicePrincipalName", "servicePrincipalName", anyObject, searchList},
	{"sIDHistory", "sIDHistory", anyObject, sidList},
	// The user-attribute reports (T-1111, reports-2-second-slice D11). Binary values are never stored: a photo
	// becomes a flag, and logonHours its bits.
	{"msNPAllowDialin", "msNPAllowDialin", anyObject, boolValue},
	{"msRTCSIP-UserEnabled", "msRTCSIP-UserEnabled", anyObject, boolValue},
	{"scriptPath", "scriptPath", anyObject, textValue(260)},
	{"telephoneNumber", "telephoneNumber", anyObject, textValue(64)},
	{"mobile", "mobile", anyObject, textValue(64)},
	{"manager", "manager", anyObject, dnText},
	{"thumbnailPhoto", "hasThumbnailPhoto", anyObject, hasValue},
	{"jpegPhoto", "hasJpegPhoto", anyObject, hasValue},
	{"logonHours", "logonHours", anyObject, logonBits},
	// Published printers (T-1719, reports-2-second-slice 7.2 and D13). printColor and printDuplexSupported are
	// tri-state (true, false, absent).
	{"printerName", "printerName", printQueueOnly, textValue(512)},
	{"serverName", "serverName", printQueueOnly, textValue(512)},
	{"uNCName", "uNCName", printQueueOnly, textValue(1024)},
	{"printShareName", "printShareName", printQueueOnly, textValue(512)},
	{"location", "location", printQueueOnly, textValue(512)},
	{"driverName", "driverName", printQueueOnly, textValue(512)},
	{"printColor", "printColor", printQueueOnly, boolValue},
	{"printDuplexSupported", "printDuplexSupported", printQueueOnly, boolValue},
	{"description", "description", anyObject, firstValue(4096)},
	{"managedBy", "managedBy", anyObject, dnText},
	{"msDS-AllowedToDelegateTo", "msDS-AllowedToDelegateTo", anyObject, delegateList},
	{"lastKnownParent", "lastKnownParent", goneOnly, dnText},
}

func textValue(max int) func(attrSet, string) (any, error) {
	return func(set attrSet, name string) (any, error) {
		s, _, err := text(set, name, max)
		return nonEmpty(s), err
	}
}

func firstValue(max int) func(attrSet, string) (any, error) {
	return func(set attrSet, name string) (any, error) {
		s, _, err := firstText(set, name, max)
		return nonEmpty(s), err
	}
}

func nonEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func dnText(set attrSet, name string) (any, error) {
	d, _, err := dnValue(set, name)
	if err != nil || d == nil {
		return nil, err
	}
	s, err := cleanText(name, d.DisplayDn, maxDN)
	return nonEmpty(s), err
}

func delegateList(set attrSet, name string) (any, error) {
	list, _, err := texts(set, name, 1024)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list, nil
}

func searchList(set attrSet, name string) (any, error) {
	list, _, err := texts(set, name, 1024)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(v string) bool { return v == "" })
	if len(list) == 0 {
		return nil, nil
	}
	return list[:min(len(list), maxSearchValues)], nil
}

func sidList(set attrSet, name string) (any, error) {
	a, _ := set.get(name)
	vs, err := values(a, name)
	if err != nil {
		return nil, err
	}
	var list []string
	for _, v := range vs {
		t, isSID := v.GetValue().(*connectorv1.AttributeValue_Sid)
		if !isSID {
			return nil, refuse(name, CodeType)
		}
		b, err := sidBytes(t.Sid, name)
		if err != nil {
			return nil, err
		}
		parsed, err := sid.FromBytes(b)
		if err != nil {
			return nil, refuse(name, CodeBadSID)
		}
		list = append(list, parsed.String())
	}
	if len(list) == 0 {
		return nil, nil
	}
	return list[:min(len(list), maxSearchValues)], nil
}

func boolValue(set attrSet, name string) (any, error) {
	b, _, err := boolean(set, name)
	if a, _ := set.get(name); err != nil || len(a.GetValues()) == 0 {
		return nil, err
	}
	return b, nil
}

// hasValue says only whether a value exists: the bytes are dropped here and never leave this function.
func hasValue(set attrSet, name string) (any, error) {
	a, _ := set.get(name)
	vs, err := values(a, name)
	if err != nil {
		return nil, err
	}
	var found any
	for _, v := range vs {
		o, isOctets := v.GetValue().(*connectorv1.AttributeValue_Octets)
		if !isOctets {
			return nil, refuse(name, CodeType)
		}
		if len(o.Octets) > 0 {
			found = true
		}
	}
	return found, nil
}

// logonBits is the schedule as text, bit 0 first (Sunday 00:00 UTC), '1' for an hour the account may log on.
func logonBits(set attrSet, name string) (any, error) {
	a, _ := set.get(name)
	v, err := one(a, name)
	if err != nil || v == nil {
		return nil, err
	}
	o, isOctets := v.GetValue().(*connectorv1.AttributeValue_Octets)
	if !isOctets {
		return nil, refuse(name, CodeType)
	}
	if len(o.Octets) != logonHoursLen {
		return nil, refuse(name, CodeRange)
	}
	bits := make([]byte, 0, logonHoursLen*8)
	for _, b := range o.Octets {
		for i := 0; i < 8; i++ {
			bits = append(bits, '0'+(b>>i)&1)
		}
	}
	return string(bits), nil
}
