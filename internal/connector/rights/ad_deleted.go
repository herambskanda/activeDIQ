package rights

import (
	"strings"

	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/attr/sid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/sd"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// R15 (b) findings (TM-D33 rule 5, threat-model §6.3; contract §8.4 row "TM §6.3 R15 (b)").
//
// For each managed domain the container CN=Deleted Objects is read once, owner and DACL, through the
// shared (b2) function (ADDirectory.ReadDeletedObjectsDescriptor) and decoded by the typed
// security-descriptor primitive. The grant is proven from that descriptor, never inferred from
// another read. Every finding is a V9 warning, so none closes the write gate: the grant is the
// customer's optional choice.
//
// The finding's object is the domain NC head the container belongs to: the (b2) read requests
// nTSecurityDescriptor alone, so the container's own objectGUID is not available to it.
const (
	// CodeDeletedGrantUnused: the identity holds List Contents on the container while restore is off.
	CodeDeletedGrantUnused = "over.deleted_objects_grant_unused"
	// CodeDeletedBeyondLC: the identity holds, or owns, more on the container than List Contents and
	// Read Control.
	CodeDeletedBeyondLC = "over.deleted_objects_beyond_list_contents"
	// CodeDeletedOwner: the container's owner is not SYSTEM.
	CodeDeletedOwner = "over.deleted_objects_owner_not_system"
	// CodeDeletedBroadPrincipal: Everyone, Authenticated Users, Domain Users, Domain Computers or
	// Pre-Windows 2000 Compatible Access holds List Contents (the customer's own ACL).
	CodeDeletedBroadPrincipal = "exposure.deleted_objects_broad_principal"
)

const (
	sidSystem         = "S-1-5-18"
	sidPreWin2000     = "S-1-5-32-554"
	maskSynchronize   = 0x00100000
	maskGenericRead   = 0x80000000
	listContentsAndRC = sd.MaskListContents | sd.MaskReadControl
	rightListContents = v1.AdRightKind_AD_RIGHT_KIND_LIST_CONTENTS
)

// r15b judges the Deleted Objects container of every managed domain.
func (c *adCheck) r15b() {
	restore := c.famSet[v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE]
	for _, dg := range c.in.ManagedDomains {
		raw, err := c.d.ReadDeletedObjectsDescriptor(c.ctx, dn.GUIDRef(dg))
		if err != nil {
			if isDeniedRead(err) {
				// The identity cannot read the container's descriptor: List Contents is not proven. With restore
				// off that is the default posture and nothing to report.
				if restore {
					c.deletedMissing(dg)
				}
				continue
			}
			c.cannot(v9, &dg, err)
			continue
		}
		s, err := sd.Decode(raw)
		if err != nil {
			c.cannot(v9, &dg, err)
			continue
		}
		// R9 evidence is both checks together: the head DACL (v9) and this container.
		if c.deletedFindings(dg, s, restore) && c.headJudged[dg] {
			c.evidence = append(c.evidence, &v1.FamilyEvidence{Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE, Root: pbGuid(dg)})
		}
	}
}

func (c *adCheck) deletedMissing(dg adguid.GUID) {
	fam := v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE
	c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_MISSING_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
		Code: CodeMissingFamily, Family: fam, Right: adRight(rightListContents, nil, sd.MaskListContents, ""),
		Source: &v1.RightSource{Source: &v1.RightSource_ExpectedBy{ExpectedBy: fam}}}, dg, "")
}

// principal builds the typed token of the identity from the SIDs in set (the user SID is always in it).
func (c *adCheck) principal(set map[string]bool) sd.Principal {
	var groups []sid.SID
	for t := range set {
		if t == c.idSID.String() {
			continue
		}
		if s, err := sid.Parse(t); err == nil {
			groups = append(groups, s)
		}
	}
	return sd.PrincipalFromToken(c.idSID, groups)
}

// deletedFindings reports whether the restore grant was judged: restore on and a definite answer.
func (c *adCheck) deletedFindings(dg adguid.GUID, s sd.SD, restore bool) (judged bool) {
	lc := sd.Right{Mask: sd.MaskListContents}
	// 1. restore on, List Contents not proven (an Unknown answer is not proof).
	if restore {
		d := sd.Grants(c.principal(c.tokens), lc, s).Decision
		judged = d == sd.Yes || d == sd.No
		if d != sd.Yes {
			c.deletedMissing(dg)
		}
	}
	// 2. restore off, the identity's own grant is present. "Own" drops the universal SIDs, so an ACE for
	// Everyone is reported as a broad principal below and not as the identity's grant.
	if !restore {
		if r := sd.Grants(c.principal(c.own), lc, s); r.Decision == sd.Yes {
			for _, src := range r.Sources {
				a := s.DACL.ACEs[src.ACEIndex]
				c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
					Code: CodeDeletedGrantUnused, Right: adRight(rightListContents, nil, sd.MaskListContents, ""),
					Source: deletedACESource(dg, a), Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE}, dg, "trustee:"+a.Trustee.String())
			}
		}
	}
	// 3. the identity holds more than List Contents and Read Control.
	for _, a := range s.DACL.ACEs {
		if !deletedAllow(a) || a.InheritOnly() || !c.own[a.Trustee.String()] {
			continue
		}
		if extra := a.Mask &^ (listContentsAndRC | maskSynchronize); extra != 0 {
			c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
				Code: CodeDeletedBeyondLC, Right: adRight(deletedExcessKind(extra), nil, extra, ""),
				Source: deletedACESource(dg, a), Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE}, dg, "trustee:"+a.Trustee.String())
		}
	}
	if s.HasOwner && c.own[s.Owner.String()] {
		c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
			Code: CodeDeletedBeyondLC, Right: adRight(v1.AdRightKind_AD_RIGHT_KIND_WRITE_DAC, nil, maskWriteDAC, ""),
			Source: deletedOwnerSource(dg, s.Owner), Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE}, dg, "owner:"+s.Owner.String())
	}
	// 4. a broad principal holds List Contents: the customer's own ACL, a deleted object's name and GUID
	// to every authenticated user.
	for _, a := range s.DACL.ACEs {
		if !deletedAllow(a) || a.InheritOnly() || !(c.broadPrincipal(a.Trustee) || accountDomainBroad(a.Trustee) || a.Trustee.String() == sidPreWin2000) {
			continue
		}
		if a.Mask&(sd.MaskListContents|maskGenericAll|maskGenericRead) != 0 {
			c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
				Code: CodeDeletedBroadPrincipal, Right: adRight(rightListContents, nil, sd.MaskListContents, ""),
				Source: deletedACESource(dg, a), Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE}, dg, "trustee:"+a.Trustee.String())
		}
	}
	// 5. the owner is not SYSTEM: an owner keeps implicit Read Control and Write DAC whatever the DACL says.
	if !s.HasOwner || s.Owner.String() != sidSystem {
		o := s.Owner
		q := "owner:none"
		if s.HasOwner {
			q = "owner:" + o.String()
		}
		c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
			Code: CodeDeletedOwner, Right: adRight(v1.AdRightKind_AD_RIGHT_KIND_WRITE_OWNER, nil, maskWriteOwner, ""),
			Source: deletedOwnerSource(dg, o), Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE}, dg, q)
	}
	return judged
}

func deletedAllow(a sd.ACE) bool {
	return a.Kind != sd.Opaque && a.Kind != sd.Callback &&
		(a.Type == sd.TypeAccessAllowed || a.Type == sd.TypeAccessAllowedObject)
}

// deletedExcessKind names the most dangerous right in extra, for display; the raw mask is carried too.
func deletedExcessKind(extra uint32) v1.AdRightKind {
	switch {
	case extra&maskGenericAll != 0 || extra&dsFullControl == dsFullControl&^listContentsAndRC:
		return v1.AdRightKind_AD_RIGHT_KIND_GENERIC_ALL
	case extra&maskWriteDAC != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_WRITE_DAC
	case extra&maskWriteOwner != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_WRITE_OWNER
	case extra&maskGenericWr != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_GENERIC_WRITE
	case extra&dsWriteProp != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_WRITE_PROPERTY
	case extra&dsCreateChild != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_CREATE_CHILD
	case extra&dsDeleteChild != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_DELETE_CHILD
	case extra&dsDeleteTree != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_DELETE_TREE
	case extra&sd.MaskDelete != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_DELETE
	case extra&dsControlAccess != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_CONTROL_ACCESS
	case extra&dsSelf != 0:
		return v1.AdRightKind_AD_RIGHT_KIND_VALIDATED_WRITE
	}
	return v1.AdRightKind_AD_RIGHT_KIND_READ_PROPERTY
}

func deletedACESource(on adguid.GUID, a sd.ACE) *v1.RightSource {
	return &v1.RightSource{Source: &v1.RightSource_Ace{Ace: &v1.AceSource{
		OnObject: pbGuid(on), Inherited: a.Inherited(), Trustee: &v1.Sid{Value: a.Trustee.Bytes()}}}}
}

func deletedOwnerSource(on adguid.GUID, owner sid.SID) *v1.RightSource {
	src := &v1.AceSource{OnObject: pbGuid(on)}
	if owner != (sid.SID{}) {
		src.Trustee = &v1.Sid{Value: owner.Bytes()}
	}
	return &v1.RightSource{Source: &v1.RightSource_Ace{Ace: src}}
}

// accountDomainBroad reports Domain Users (513) and Domain Computers (515) of any account domain.
// c.broadPrincipal only knows the connector identity's own domain; R15 (b) judges every managed
// domain's container, and a child or second domain's Domain Users holding List Contents on its own
// Deleted Objects is the same exposure.
func accountDomainBroad(s sid.SID) bool {
	t := s.String()
	if !strings.HasPrefix(t, "S-1-5-21-") || strings.Count(t, "-") != 7 {
		return false
	}
	rid, ok := s.RID()
	return ok && (rid == 513 || rid == 515)
}
