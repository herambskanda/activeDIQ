package rights

import (
	"slices"
	"strings"
	"testing"

	adguid "github.com/skenzeriq/activediq/internal/directory/attr/guid"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// H1 (M2b-F11 S3 security review): a right is proven present only by an ACE that grants it on the
// objects concerned.

const (
	famR4  = v1.RightsFamily_RIGHTS_FAMILY_AD_R4_ACCOUNT_STATE
	famR6  = v1.RightsFamily_RIGHTS_FAMILY_AD_R6_GROUPS
	famR8  = v1.RightsFamily_RIGHTS_FAMILY_AD_R8_CONTACTS_OUS_MOVE
	ciIO   = aceFlagContainerInherit | aceFlagInheritOnly
	subAll = aceFlagContainerInherit
)

var r4Attrs = []string{"userAccountControl", "accountExpires", "lockoutTime", "pwdLastSet"}

type proofWorld struct {
	*world
	class map[string]*adguid.GUID
	attr  map[string]*adguid.GUID
	set   adguid.GUID // the property set of userAccountControl
}

func newProofWorld(t *testing.T) *proofWorld {
	t.Helper()
	p := &proofWorld{world: newWorld(t), class: map[string]*adguid.GUID{}, attr: map[string]*adguid.GUID{}}
	p.set = p.f.gid()
	for _, n := range []string{"user", "group", "computer", "contact", "organizationalUnit"} {
		g := p.f.schemaClass(n)
		p.class[n] = &g
	}
	for _, n := range append([]string{"member"}, r4Attrs...) {
		if n != "member" {
			p.f.schemaAttr(n, 0)
		}
		o := p.f.attrs[strings.ToLower(n)]
		if n == "userAccountControl" {
			o.PropSet = &p.set
			p.f.attrs[strings.ToLower(n)] = o
		}
		p.attr[n] = &o.ID
	}
	return p
}

func (p *proofWorld) typed(mask uint32, flags byte, obj, inh *adguid.GUID) tace {
	return tace{mask: mask, flags: flags, objType: obj, inh: inh, trustee: idSIDt}
}

// r4 is the per-attribute delegation of TM §6.3, with the given flags and inherited object type.
func (p *proofWorld) r4(flags byte, inh *adguid.GUID) []tace {
	var out []tace
	for _, n := range r4Attrs {
		out = append(out, p.typed(dsWriteProp, flags, p.attr[n], inh))
	}
	return out
}

func (p *proofWorld) judge(t *testing.T, families []v1.RightsFamily, aces ...tace) (missing []string) {
	t.Helper()
	g := p.root("Managed", aces...)
	r := p.run(t, ADInput{ManagedRoots: []adguid.GUID{g}, EnabledFamilies: families})
	for _, f := range missingFamily(r) {
		missing = append(missing, f.Family.String()+"/"+guidText(f.Right.GetAd().GetObjectType()))
	}
	slices.Sort(missing)
	return missing
}

func right(f v1.RightsFamily, g adguid.GUID) string { return f.String() + "/" + g.String() }

func TestMissingRightNeedsAnACEThatReachesTheObjects(t *testing.T) {
	for name, tc := range map[string]struct {
		aces    func(*proofWorld) []tace
		missing int // of the four R4 attributes
	}{
		"per attribute on users":             {func(p *proofWorld) []tace { return p.r4(ciIO, p.class["user"]) }, 0},
		"any class below":                    {func(p *proofWorld) []tace { return p.r4(subAll, nil) }, 0},
		"this object only":                   {func(p *proofWorld) []tace { return p.r4(0, nil) }, 4},
		"contacts only":                      {func(p *proofWorld) []tace { return p.r4(ciIO, p.class["contact"]) }, 4},
		"computers only":                     {func(p *proofWorld) []tace { return p.r4(ciIO, p.class["computer"]) }, 4},
		"direct children only":               {func(p *proofWorld) []tace { return p.r4(ciIO|aceFlagNoPropagate, p.class["user"]) }, 4},
		"inherit only, no container inherit": {func(p *proofWorld) []tace { return p.r4(aceFlagInheritOnly, p.class["user"]) }, 4},
		"full control this object only":      {func(p *proofWorld) []tace { return []tace{p.typed(dsFullControl, 0, nil, nil)} }, 4},
		"full control of users":              {func(p *proofWorld) []tace { return []tace{p.typed(maskGenericAll, ciIO, nil, p.class["user"])} }, 0},
		"full control typed to another attribute": {func(p *proofWorld) []tace {
			return []tace{p.typed(maskGenericAll, ciIO, p.attr["member"], nil)}
		}, 4},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProofWorld(t)
			if got := p.judge(t, []v1.RightsFamily{famR4}, tc.aces(p)...); len(got) != tc.missing {
				t.Fatalf("missing %v, want %d", got, tc.missing)
			}
		})
	}
}

// A deny of the attribute takes it from an untyped allow; the other three stay granted.
func TestTypedDenyBeatsUntypedAllow(t *testing.T) {
	deny := func(a tace) tace { a.deny = true; return a }
	for name, tc := range map[string]struct {
		aces    func(*proofWorld) []tace
		missing bool // userAccountControl
	}{
		"deny the attribute": {func(p *proofWorld) []tace {
			return []tace{deny(p.typed(dsWriteProp, ciIO, p.attr["userAccountControl"], p.class["user"])),
				p.typed(dsWriteProp, ciIO, nil, p.class["user"])}
		}, true},
		"deny its property set": {func(p *proofWorld) []tace {
			return []tace{deny(p.typed(dsWriteProp, subAll, &p.set, nil)), p.typed(dsWriteProp, subAll, nil, nil)}
		}, true},
		"deny generic write": {func(p *proofWorld) []tace {
			return []tace{deny(p.typed(maskGenericWr, subAll, p.attr["userAccountControl"], nil)), p.typed(dsWriteProp, subAll, nil, nil)}
		}, true},
		"deny on direct children only": {func(p *proofWorld) []tace {
			return []tace{deny(p.typed(dsWriteProp, ciIO|aceFlagNoPropagate, p.attr["userAccountControl"], nil)),
				p.typed(dsWriteProp, subAll, nil, nil)}
		}, true},
		"deny on the root itself": {func(p *proofWorld) []tace {
			return []tace{deny(p.typed(dsWriteProp, 0, p.attr["userAccountControl"], nil)), p.typed(dsWriteProp, subAll, nil, nil)}
		}, false},
		"deny on contacts": {func(p *proofWorld) []tace {
			return []tace{deny(p.typed(dsWriteProp, ciIO, p.attr["userAccountControl"], p.class["contact"])),
				p.typed(dsWriteProp, subAll, nil, nil)}
		}, false},
		// Stored order decides, as in the access check: an explicit allow before an inherited deny.
		"deny after the allow": {func(p *proofWorld) []tace {
			return []tace{p.typed(dsWriteProp, subAll, nil, nil),
				deny(p.typed(dsWriteProp, subAll|aceFlagInherited, p.attr["userAccountControl"], nil))}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProofWorld(t)
			var want []string
			if tc.missing {
				want = []string{right(famR4, *p.attr["userAccountControl"])}
			}
			if got := p.judge(t, []v1.RightsFamily{famR4}, tc.aces(p)...); !slices.Equal(got, want) {
				t.Fatalf("missing %v, want %v", got, want)
			}
		})
	}
}

// Create and delete child are exercised on the root itself.
func TestChildRightsMustApplyToTheRoot(t *testing.T) {
	for name, tc := range map[string]struct {
		flags   byte
		missing int
	}{"this object": {0, 0}, "this object and below": {subAll, 0}, "below only": {ciIO, 2}} {
		t.Run(name, func(t *testing.T) {
			p := newProofWorld(t)
			got := p.judge(t, []v1.RightsFamily{famR3}, p.typed(dsCreateChild|dsDeleteChild, tc.flags, p.class["user"], nil))
			if len(got) != tc.missing {
				t.Fatalf("missing %v, want %d", got, tc.missing)
			}
		})
	}
}

// The delegations we publish still verify: the per-family shape of TM §6.3, beside the deny that
// "protect from accidental deletion" puts on the OU itself.
func TestDocumentedDelegationVerifies(t *testing.T) {
	p := newProofWorld(t)
	aces := []tace{{deny: true, mask: 0x00010000 | dsDeleteTree, trustee: "S-1-1-0"}}
	for _, c := range []string{"user", "group", "computer", "contact", "organizationalUnit"} {
		aces = append(aces, p.typed(dsCreateChild|dsDeleteChild, subAll, p.class[c], nil))
	}
	aces = append(aces, p.r4(ciIO, p.class["user"])...)
	aces = append(aces, p.typed(dsControlAccess, ciIO, &rightResetPassword, p.class["user"]),
		p.typed(dsControlAccess, ciIO, &rightResetPassword, p.class["computer"]),
		p.typed(dsWriteProp, ciIO, p.attr["member"], p.class["group"]))
	all := []v1.RightsFamily{famR3, famR4, famR5, famR6, famR7, famR8}
	if got := p.judge(t, all, aces...); len(got) != 0 {
		t.Fatalf("missing %v", got)
	}
}

// The shape lab/windows/guest/dc.ps1 applies with dsacls. It grants no Reset-Password on computers and
// no create of contacts, so exactly those two are missing.
func TestLabScriptDelegationVerifies(t *testing.T) {
	p := newProofWorld(t)
	var aces []tace
	for _, c := range []string{"user", "group", "computer", "organizationalUnit"} { // /I:T CCDC;<class>
		aces = append(aces, p.typed(dsCreateChild|dsDeleteChild, subAll, p.class[c], nil))
	}
	aces = append(aces, p.typed(dsFullControl, ciIO, nil, p.class["user"])) // /I:S GA;;user
	for _, c := range []string{"user", "group", "computer"} {               // /I:S RPWP;;<class>
		aces = append(aces, p.typed(dsReadProp|dsWriteProp, ciIO, nil, p.class[c]))
	}
	got := p.judge(t, []v1.RightsFamily{famR3, famR4, famR5, famR6, famR7, famR8}, aces...)
	want := []string{right(famR7, rightResetPassword), right(famR8, *p.class["contact"])}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("missing %v, want %v", got, want)
	}
}
