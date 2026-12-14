package rights

import (
	"errors"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"slices"
	"sort"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

var errNoRootNC = errors.New("rights: no managed domain and no bound root NC to verify read access on")

func isDeniedRead(err error) bool {
	return notFound(err) || ad.CodeOf(err) == ad.CodeInsufficientRights
}

// v8: R1 and R2 on every managed domain NC. A head the identity cannot read means it lacks the
// read right every feature needs (block, never overridable). Other errors are COULD_NOT_VERIFY.
// Not checked here (Windows lab, T-0096 note): tokenGroupsGlobalAndUniversal readability via the
// Windows Authorization Access Group.
//
// With no managed domain (first run, before V5 records the identity) V8 judges the connector's
// bound root NC instead of passing vacuously; with none resolvable it is COULD_NOT_VERIFY.
func (c *adCheck) v8() {
	doms := c.in.ManagedDomains
	if len(doms) == 0 {
		if c.in.RootNC == nil {
			c.cannot(v8, nil, errNoRootNC)
			return
		}
		doms = []adguid.GUID{*c.in.RootNC}
	}
	for _, dg := range doms {
		_, err := c.d.Read(c.ctx, dn.GUIDRef(dg), []string{"objectSid"}, ad.ReadOptions{})
		switch {
		case err == nil:
		case isDeniedRead(err):
			c.add(&v1.RightsFinding{Check: v8, Kind: v1.FindingKind_FINDING_KIND_MISSING_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_BLOCK,
				Code: CodeMissingRead, Right: adRight(v1.AdRightKind_AD_RIGHT_KIND_READ_PROPERTY, nil, dsReadProp, ""),
				Source: &v1.RightSource{Source: &v1.RightSource_ExpectedBy{ExpectedBy: v1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY}},
				Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY}, dg, "")
		default:
			c.cannot(v8, &dg, err)
		}
	}
	c.v8Reports()
}

// reportAttrs are the attributes whose absence from a read hides a relationship: directReports is
// the back-link OBJECT_DELETE checks as CLEAR_MANAGER, manager its forward link (T-1749).
var reportAttrs = []string{"directReports", "manager"}

// reportClasses are the classes that carry them.
var reportClasses = []string{"user", "contact", "computer"}

// v8Reports: Read on directReports and manager for user, contact and computer in the managed
// scope. LDAP leaves out an attribute the bound identity cannot read, so without the right a
// manager looks like it has no reports and the delete check passes when it must refuse. The scope
// roots' DACLs are judged: an inheritable allow for the identity's token, with no applicable deny,
// per attribute and class. A DACL that cannot be read or parsed is COULD_NOT_VERIFY, never a pass.
// With no managed root nothing is read in their place and the run says so (v8.reports_not_checked,
// INFO: visible, and closes neither the write gate nor activation).
func (c *adCheck) v8Reports() {
	if len(c.in.ManagedRoots) == 0 {
		f := &v1.RightsFinding{Check: v8, Kind: v1.FindingKind_FINDING_KIND_COULD_NOT_VERIFY,
			Severity: v1.FindingSeverity_FINDING_SEVERITY_INFO, Code: CodeReportsNotChecked}
		f.Fingerprint = Fingerprint(f, "no_managed_root")
		c.out = append(c.out, Finding{RightsFinding: f})
		return
	}
	type target struct {
		attr  *provider.SchemaObject
		class *provider.SchemaObject
	}
	var ts []target
	for _, an := range reportAttrs {
		a, err := c.attrByName(an)
		if err != nil {
			c.cannot(v8, nil, err)
			return
		}
		if a == nil {
			continue // the forest's schema has no such attribute: nothing to read
		}
		for _, cn := range reportClasses {
			cl, err := c.classByName(cn)
			if err != nil {
				c.cannot(v8, nil, err)
				return
			}
			if cl != nil {
				ts = append(ts, target{a, cl})
			}
		}
	}
	for _, sg := range c.in.ManagedRoots {
		if _, isT0 := c.set[sg.String()]; isT0 {
			continue // a tier0 root is judged in V7, as V9 does
		}
		e, err := c.d.Read(c.ctx, dn.GUIDRef(sg), []string{"nTSecurityDescriptor"}, ad.ReadOptions{SD: ad.DefaultSDFlags()})
		if err != nil {
			if isDeniedRead(err) {
				continue // the head's own read failure is reported above (domains) or by V9 (roots)
			}
			c.cannot(v8, &sg, err)
			continue
		}
		raw := e.Raw("nTSecurityDescriptor")
		if len(raw) != 1 {
			c.cannot(v8, &sg, errors.New("nTSecurityDescriptor not returned"))
			continue
		}
		d, err := parseSD(raw[0])
		if err != nil {
			c.cannot(v8, &sg, err)
			continue
		}
		for _, t := range ts {
			if readsChildProp(d, c.tokens, t.attr, t.class.ID) {
				continue
			}
			c.add(&v1.RightsFinding{Check: v8, Kind: v1.FindingKind_FINDING_KIND_MISSING_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_BLOCK,
				Code: CodeMissingReports, Right: adRight(v1.AdRightKind_AD_RIGHT_KIND_READ_PROPERTY, &t.attr.ID, dsReadProp, t.attr.Name),
				Source: &v1.RightSource{Source: &v1.RightSource_ExpectedBy{ExpectedBy: v1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY}},
				Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY}, sg, t.attr.Name+"|"+t.class.Name)
		}
	}
}

// readsChildProp reports whether the DACL, as inherited by a child of the given class, lets the
// token read the attribute: an allow with Read Property (all properties, the attribute, or its
// property set; GenericAll too) that is inheritable to the class, and no deny of it. A deny
// anywhere wins here, the safe direction for a read-sufficiency check.
func readsChildProp(d *descriptor, tokens map[string]bool, attr *provider.SchemaObject, class adguid.GUID) bool {
	allowed := false
	for _, a := range d.aces {
		if !tokens[a.trustee.String()] || a.flags&aceFlagContainerInherit == 0 {
			continue
		}
		if a.hasInh && a.inhType != class {
			continue
		}
		if a.hasType && a.objType != attr.ID && (attr.PropSet == nil || a.objType != *attr.PropSet) {
			continue
		}
		if a.deny {
			if a.mask&(dsReadProp|maskGenericAll) != 0 {
				return false
			}
			continue
		}
		if a.mask&dsReadProp != 0 || a.mask&maskGenericAll != 0 || a.mask&dsFullControl == dsFullControl {
			allowed = true
		}
	}
	return allowed
}

// lowestWriteFamily is the family an excess finding is reported against: the first enabled write
// family, or unset.
func (c *adCheck) lowestWriteFamily() v1.RightsFamily {
	var fs []int
	for f := range c.famSet {
		if f >= v1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE && f <= v1.RightsFamily_RIGHTS_FAMILY_AD_R12_HOME_FOLDERS {
			fs = append(fs, int(f))
		}
	}
	if len(fs) == 0 {
		return 0
	}
	sort.Ints(fs)
	return v1.RightsFamily(fs[0])
}

func (c *adCheck) v9() {
	// Every managed root gets exactly one outcome, UNREADABLE until its DACL was judged, so an early
	// return leaves no root looking checked.
	roots := make([]*v1.RootEvaluation, len(c.in.ManagedRoots))
	for i, rg := range c.in.ManagedRoots {
		roots[i] = &v1.RootEvaluation{Root: pbGuid(rg), Outcome: v1.RootOutcome_ROOT_OUTCOME_UNREADABLE}
		if _, isT0 := c.set[rg.String()]; isT0 {
			roots[i].Outcome = v1.RootOutcome_ROOT_OUTCOME_TIER0_SKIPPED
			c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_COULD_NOT_VERIFY,
				Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN, Code: CodeRootTier0Skipped}, rg, "")
		}
	}
	c.roots = roots
	// Resolve the never-delegate attributes and the dMSA class once.
	never := map[adguid.GUID]string{}
	for _, n := range neverDelegateAttrs {
		o, err := c.attrByName(n)
		if err != nil {
			c.cannot(v9, nil, err)
			return
		}
		if o != nil {
			never[o.ID] = o.Name
		}
	}
	var dsa *provider.SchemaObject
	if o, err := c.classByName(dsaClass); err != nil {
		c.cannot(v9, nil, err)
		return
	} else {
		dsa = o
	}
	fam := c.lowestWriteFamily()
	for i, rg := range c.in.ManagedRoots {
		if roots[i].Outcome == v1.RootOutcome_ROOT_OUTCOME_TIER0_SKIPPED {
			continue // a tier0 object is judged, and blocks, in V7
		}
		d, outcome := c.readDACL(rg)
		if d == nil {
			roots[i].Outcome = outcome
			continue
		}
		for _, g := range d.grants(c.own, true) {
			for _, k := range c.ouExcess(g, never, dsa) {
				name := ""
				if k.typ != nil {
					if o, err := c.byID(*k.typ); err == nil && o != nil {
						name = o.Name
					}
				}
				c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_EXCESSIVE_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
					Code: CodeExcessOU + k.slug, Right: adRight(k.kind, k.typ, k.mask, name), Source: aceSource(rg, g.ace), Family: fam}, rg, aceQualifier(g.ace))
			}
		}
		judged := c.missing(rg, d, false)
		// Without the tier0 set nothing says this root is not tier0: it stays unevaluated.
		if !c.setKnown {
			continue
		}
		roots[i].Outcome = outcome
		for _, f := range judged {
			c.evidence = append(c.evidence, &v1.FamilyEvidence{Family: f, Root: pbGuid(rg)})
		}
	}
	// R9 is held on the domain NC head, with no tier0 skip. Its evidence needs the Deleted Objects
	// check too, so r15b writes it.
	for _, dg := range c.in.ManagedDomains {
		if c.famSet[v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE] {
			if d, _ := c.readDACL(dg); d != nil {
				c.headJudged[dg] = slices.Contains(c.missing(dg, d, true), v1.RightsFamily_RIGHTS_FAMILY_AD_R9_RECYCLE_BIN_RESTORE)
			}
		}
	}
}

// readDACL reads an object's DACL. A denied or missing object is a V9 warning; any other error is
// COULD_NOT_VERIFY. The descriptor is nil unless the outcome is EVALUATED.
func (c *adCheck) readDACL(g adguid.GUID) (*descriptor, v1.RootOutcome) {
	e, err := c.d.Read(c.ctx, dn.GUIDRef(g), []string{"nTSecurityDescriptor"}, ad.ReadOptions{SD: ad.DefaultSDFlags()})
	if err != nil {
		if isDeniedRead(err) {
			c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_MISSING_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
				Code: CodeMissingRead, Right: adRight(v1.AdRightKind_AD_RIGHT_KIND_READ_PROPERTY, nil, dsReadProp, ""),
				Source: &v1.RightSource{Source: &v1.RightSource_ExpectedBy{ExpectedBy: v1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY}},
				Family: v1.RightsFamily_RIGHTS_FAMILY_AD_R1_INVENTORY}, g, "")
			if notFound(err) {
				return nil, v1.RootOutcome_ROOT_OUTCOME_NOT_FOUND
			}
			return nil, v1.RootOutcome_ROOT_OUTCOME_UNREADABLE
		}
		c.cannot(v9, &g, err)
		return nil, v1.RootOutcome_ROOT_OUTCOME_UNREADABLE
	}
	raw := e.Raw("nTSecurityDescriptor")
	if len(raw) != 1 {
		c.cannot(v9, &g, errors.New("nTSecurityDescriptor not returned"))
		return nil, v1.RootOutcome_ROOT_OUTCOME_UNREADABLE
	}
	d, err := parseSD(raw[0])
	if err != nil {
		c.cannot(v9, &g, err)
		return nil, v1.RootOutcome_ROOT_OUTCOME_UNREADABLE
	}
	return d, v1.RootOutcome_ROOT_OUTCOME_EVALUATED
}

type ouKind struct {
	aceKind
	slug string
}

// ouExcess lists what an ACE grants beyond the §6.3 mask: GenericAll, GenericWrite, WRITE_DAC,
// WRITE_OWNER, Delete-Tree, write of every property or a never-delegate one, create of every child
// class or of a dMSA, every extended right or Get-Changes(-All), and the never-delegate validated
// writes.
func (c *adCheck) ouExcess(g grant, never map[adguid.GUID]string, dsa *provider.SchemaObject) []ouKind {
	a := g.ace
	var typ *adguid.GUID
	if a.hasType {
		t := a.objType
		typ = &t
	}
	mk := func(kind v1.AdRightKind, slug string, mask uint32, t *adguid.GUID) ouKind {
		return ouKind{aceKind{kind: kind, mask: mask, typ: t}, slug}
	}
	if g.genericAll() {
		return []ouKind{mk(v1.AdRightKind_AD_RIGHT_KIND_GENERIC_ALL, "generic_all", a.mask, nil)}
	}
	var out []ouKind
	if g.genericWrite() {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_GENERIC_WRITE, "generic_write", a.mask, nil))
	}
	if g.has(maskWriteDAC) {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_WRITE_DAC, "write_dacl", maskWriteDAC, nil))
	}
	if g.has(maskWriteOwner) {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_WRITE_OWNER, "write_owner", maskWriteOwner, nil))
	}
	if g.has(dsDeleteTree) {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_DELETE_TREE, "delete_tree", dsDeleteTree, nil))
	}
	if g.has(dsWriteProp) && !g.genericWrite() {
		if !a.hasType {
			out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_WRITE_PROPERTY, "write_all_properties", dsWriteProp, nil))
		} else if _, bad := never[a.objType]; bad || neverDelegateRights[a.objType] {
			out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_WRITE_PROPERTY, "write_never_delegate", dsWriteProp, typ))
		}
	}
	if g.has(dsSelf) && !g.genericWrite() && (!a.hasType || neverDelegateRights[a.objType]) {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_VALIDATED_WRITE, "validated_write", dsSelf, typ))
	}
	if g.has(dsCreateChild) && (!a.hasType || (dsa != nil && a.objType == dsa.ID)) {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_CREATE_CHILD, "create_child", dsCreateChild, typ))
	}
	if g.has(dsControlAccess) && (!a.hasType || a.objType == rightGetChanges || a.objType == rightGetChangesAll) {
		out = append(out, mk(v1.AdRightKind_AD_RIGHT_KIND_CONTROL_ACCESS, "control_access", dsControlAccess, typ))
	}
	return out
}

// proves reports whether the DACL shows that the token can exercise e: on the judged object itself
// (e.target empty), or on the objects of class e.target anywhere below it. It is the access check for one
// right (MS-ADTS 5.1.3.3): ACEs in stored order, and the first one that reaches those objects and names
// the right decides. It is stricter than grants, which looks for excess rights and widens: here an allow
// must reach all the objects (inherited by every level, and no other inheritedObjectType), a deny needs to
// reach only some of them, and a typed deny (the attribute or its property set) takes from an untyped
// allow. class is the target class, nil if the schema has none. Descendants' own explicit ACEs and
// blocked inheritance are not read.
func proves(d *descriptor, tokens map[string]bool, e expectation, typ adguid.GUID, propSet, class *adguid.GUID) bool {
	for _, a := range d.aces {
		if !tokens[a.trustee.String()] {
			continue
		}
		// A property set counts against the right only: an allow on one is not taken as proof.
		if a.hasType && a.objType != typ && (!a.deny || propSet == nil || a.objType != *propSet) {
			continue
		}
		ofTarget := !a.hasInh || (class != nil && a.inhType == *class)
		var reaches bool
		switch {
		case e.target == "":
			reaches = !a.inheritOnly()
		case a.flags&aceFlagContainerInherit == 0:
			reaches = false
		case a.deny:
			reaches = ofTarget || class == nil
		default:
			reaches = ofTarget && a.flags&aceFlagNoPropagate == 0
		}
		mask := a.mask
		if mask&maskGenericAll != 0 {
			mask |= dsFullControl
		}
		if a.deny && mask&maskGenericWr != 0 {
			mask |= dsGenericWrite
		}
		if reaches && mask&e.bit != 0 {
			return !a.deny
		}
	}
	return false
}

// missing reports, per enabled family, each expected right the object's DACL does not prove.
// The token (baseline SIDs included) decides: what the identity effectively has. It returns the
// families it judged here: at least one expectation compared and none left unanswered.
func (c *adCheck) missing(obj adguid.GUID, d *descriptor, domain bool) (judged []v1.RightsFamily) {
	var fams []int
	for f := range c.famSet {
		fams = append(fams, int(f))
	}
	sort.Ints(fams)
	for _, fi := range fams {
		f := v1.RightsFamily(fi)
		compared, unanswered := false, false
		for _, e := range expectations[f] {
			if e.onDomain != domain {
				continue
			}
			var typ adguid.GUID
			var propSet, class *adguid.GUID
			name := ""
			if e.target != "" {
				o, err := c.classByName(e.target)
				if err != nil {
					c.cannot(v9, &obj, err)
					unanswered = true
					continue
				}
				if o != nil {
					class = &o.ID
				}
			}
			switch {
			case e.ext != nil:
				typ = *e.ext
			case e.attr != "" || e.class != "":
				var o *provider.SchemaObject
				var err error
				if e.attr != "" {
					o, err = c.attrByName(e.attr)
				} else {
					o, err = c.classByName(e.class)
				}
				if err != nil {
					c.cannot(v9, &obj, err)
					unanswered = true
					continue
				}
				if o == nil {
					continue // the forest's schema has no such object: nothing to expect
				}
				typ, name, propSet = o.ID, o.Name, o.PropSet
			}
			compared = true
			if proves(d, c.tokens, e, typ, propSet, class) {
				continue
			}
			c.add(&v1.RightsFinding{Check: v9, Kind: v1.FindingKind_FINDING_KIND_MISSING_RIGHT, Severity: v1.FindingSeverity_FINDING_SEVERITY_WARN,
				Code: CodeMissingFamily, Family: f, Right: adRight(e.kind, &typ, e.bit, name),
				Source: &v1.RightSource{Source: &v1.RightSource_ExpectedBy{ExpectedBy: f}}}, obj, "")
		}
		if compared && !unanswered {
			judged = append(judged, f)
		}
	}
	return judged
}
