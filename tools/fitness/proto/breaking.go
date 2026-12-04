package main

// ADR-0002 U3, the contract-namespace half (T-1467). Two rules on the two proto namespaces that
// are not operation contracts' internals: `skenzeriq.*` (the host contract shared with UEM) and
// `activediq.*` (ours).
//
//	NS1 a file in a `skenzeriq.*` package imports an `activediq/…` proto, or any field, RPC type
//	    or extension in it names an `activediq.*` type. The shared contract must compile on its
//	    own, because UEM compiles it without ours.
//	BC1 a message, enum, service, extension or whole package recorded in the golden descriptor is gone.
//	BC2 a field or enum value is removed or renumbered (a field is found by its number; the same
//	    name on another number is a renumber, another name on the same number is a rename).
//	BC3 a field's type, cardinality or explicit JSON name changed, or it moved into or out of a oneof.
//	BC4 an RPC was removed, or its request type, response type or streaming shape changed.
//	BC5 a number or name that the golden reserves is used by a field or value, or the reservation
//	    was dropped (which would allow reuse later).
//	BC6 a `skenzeriq.*`/`activediq.*` package has no golden descriptor: a contract with no
//	    baseline cannot be checked, so recording one is part of adding the package.
//	BC7 the golden is stale: the tree holds something its package's golden does not record (a new
//	    field, value, message, enum, service, RPC, extension or reservation). What is not recorded has
//	    no baseline, so changing it again would pass BC1 to BC5; recording it is part of adding it.
//
// The baseline is a golden descriptor per package (`golden/<package>.json`), written from the
// compiled descriptors by this tool (`-update-golden`) with the pure-Go toolchain Compile already
// uses: no buf, no protoc, no new module. Adding fields, messages, enums, values, services and RPCs
// is allowed, with the golden refreshed in the same change (BC7). A package whose version suffix
// changed (a.b.v1 gone, a.b.v2 present) is not compared with its predecessor: that is what the suffix
// is for. Refreshing a golden is a reviewed change; the diff the tool prints on refresh (and the git
// diff of the JSON) shows every removal and every addition it accepts. Options other than an explicit
// json_name are not recorded.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bufbuild/protocompile/linker"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// contractNamespaces are the package prefixes under breaking-change control.
var contractNamespaces = []string{"skenzeriq.", "activediq."}

func inContractNamespace(pkg protoreflect.FullName) bool {
	for _, ns := range contractNamespaces {
		if strings.HasPrefix(string(pkg), ns) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------------------------
// NS1

// lintNamespace applies NS1 to every package of the shared `skenzeriq.*` namespace.
func lintNamespace(files linker.Files) []Violation {
	var vs []Violation
	foreign := func(n protoreflect.FullName) bool { return strings.HasPrefix(string(n), "activediq.") }
	for _, f := range files {
		if !strings.HasPrefix(string(f.Package()), "skenzeriq.") {
			continue
		}
		for i := 0; i < f.Imports().Len(); i++ {
			imp := f.Imports().Get(i)
			if strings.HasPrefix(imp.Path(), "activediq/") || (imp.FileDescriptor != nil && foreign(imp.Package())) {
				vs = append(vs, Violation{"NS1", f.Path(), "imports " + imp.Path() + ", a proto of the activediq namespace; the skenzeriq contract is shared with UEM and must compile without it"})
			}
		}
		var msgs []protoreflect.MessageDescriptor
		collectMessages(f.Messages(), &msgs)
		for _, m := range msgs {
			fields := m.Fields()
			for i := 0; i < fields.Len(); i++ {
				fd := fields.Get(i)
				for _, t := range fieldTypeNames(fd) {
					if foreign(t) {
						vs = append(vs, Violation{"NS1", string(m.FullName()) + "." + string(fd.Name()), "field has type " + string(t) + ", of the activediq namespace; the skenzeriq contract is shared with UEM"})
					}
				}
			}
		}
		for i := 0; i < f.Services().Len(); i++ {
			svc := f.Services().Get(i)
			for j := 0; j < svc.Methods().Len(); j++ {
				m := svc.Methods().Get(j)
				for _, t := range []protoreflect.FullName{m.Input().FullName(), m.Output().FullName()} {
					if foreign(t) {
						vs = append(vs, Violation{"NS1", string(m.FullName()), "RPC uses " + string(t) + ", of the activediq namespace; the skenzeriq contract is shared with UEM"})
					}
				}
			}
		}
		var exts []protoreflect.ExtensionDescriptor
		collectExtensions(f, &exts)
		for _, x := range exts {
			if foreign(x.ContainingMessage().FullName()) {
				vs = append(vs, Violation{"NS1", string(x.FullName()), "extends " + string(x.ContainingMessage().FullName()) + ", of the activediq namespace"})
			}
		}
	}
	return vs
}

// fieldTypeNames lists the message and enum types a field names, including a map's value.
func fieldTypeNames(fd protoreflect.FieldDescriptor) []protoreflect.FullName {
	var out []protoreflect.FullName
	one := func(d protoreflect.FieldDescriptor) {
		if d.Message() != nil && !d.IsMap() {
			out = append(out, d.Message().FullName())
		}
		if d.Enum() != nil {
			out = append(out, d.Enum().FullName())
		}
	}
	if fd.IsMap() {
		one(fd.MapKey())
		one(fd.MapValue())
		return out
	}
	one(fd)
	return out
}

// ---------------------------------------------------------------------------------------------
// The golden model. Slices, not maps, so the JSON is ordered and a refresh diffs line by line.

type goldenPkg struct {
	Format   int         `json:"format"`
	Package  string      `json:"package"`
	Messages []goldenMsg `json:"messages,omitempty"`
	Enums    []goldenEnu `json:"enums,omitempty"`
	Services []goldenSvc `json:"services,omitempty"`
	// Extensions are the extension fields the package declares, whatever message they extend.
	Extensions []goldenExt `json:"extensions,omitempty"`
}

type goldenExt struct {
	Name     string `json:"name"`
	Extendee string `json:"extendee"`
	Number   int32  `json:"number"`
	Type     string `json:"type"`
	Card     string `json:"card"`
}

type goldenMsg struct {
	Name           string        `json:"name"`
	Fields         []goldenField `json:"fields,omitempty"`
	ReservedRanges [][2]int32    `json:"reservedRanges,omitempty"` // inclusive
	ReservedNames  []string      `json:"reservedNames,omitempty"`
}

type goldenField struct {
	Number int32  `json:"number"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Card   string `json:"card"`
	Oneof  string `json:"oneof,omitempty"`
	// JSONName is set only when it differs from the name derived from Name.
	JSONName string `json:"jsonName,omitempty"`
}

type goldenEnu struct {
	Name           string        `json:"name"`
	Values         []goldenValue `json:"values,omitempty"`
	ReservedRanges [][2]int32    `json:"reservedRanges,omitempty"` // inclusive
	ReservedNames  []string      `json:"reservedNames,omitempty"`
}

type goldenValue struct {
	Number int32  `json:"number"`
	Name   string `json:"name"`
}

type goldenSvc struct {
	Name    string      `json:"name"`
	Methods []goldenRPC `json:"methods,omitempty"`
}

type goldenRPC struct {
	Name         string `json:"name"`
	Input        string `json:"input"`
	Output       string `json:"output"`
	ClientStream bool   `json:"clientStream,omitempty"`
	ServerStream bool   `json:"serverStream,omitempty"`
}

const goldenFormat = 1

// describeType renders a field's type: a scalar kind, `message pkg.M`, `enum pkg.E` or a map.
func describeType(fd protoreflect.FieldDescriptor) string {
	if fd.IsMap() {
		return "map<" + describeType(fd.MapKey()) + "," + describeType(fd.MapValue()) + ">"
	}
	switch {
	case fd.Message() != nil:
		return "message " + string(fd.Message().FullName())
	case fd.Enum() != nil:
		return "enum " + string(fd.Enum().FullName())
	}
	return fd.Kind().String()
}

func describeCard(fd protoreflect.FieldDescriptor) string {
	switch {
	case fd.IsMap():
		return "map"
	case fd.Cardinality() == protoreflect.Repeated:
		return "repeated"
	case fd.Cardinality() == protoreflect.Required:
		return "required"
	case fd.HasOptionalKeyword():
		return "optional"
	}
	return "singular"
}

// explicitJSONName is the field's JSON name when it is not the lowerCamel form protobuf derives.
func explicitJSONName(fd protoreflect.FieldDescriptor) string {
	var b strings.Builder
	up := false
	for _, r := range string(fd.Name()) {
		switch {
		case r == '_':
			up = true
		case up && r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
			up = false
		default:
			b.WriteRune(r)
			up = false
		}
	}
	if fd.JSONName() == b.String() {
		return ""
	}
	return fd.JSONName()
}

func messageRanges(r protoreflect.FieldRanges) [][2]int32 {
	var out [][2]int32
	for i := 0; i < r.Len(); i++ {
		x := r.Get(i)
		out = append(out, [2]int32{int32(x[0]), int32(x[1]) - 1}) // message ranges end exclusive
	}
	return out
}

func enumRanges(r protoreflect.EnumRanges) [][2]int32 {
	var out [][2]int32
	for i := 0; i < r.Len(); i++ {
		x := r.Get(i)
		out = append(out, [2]int32{int32(x[0]), int32(x[1])}) // enum ranges end inclusive
	}
	return out
}

func names(n protoreflect.Names) []string {
	var out []string
	for i := 0; i < n.Len(); i++ {
		out = append(out, string(n.Get(i)))
	}
	sort.Strings(out)
	return out
}

func sortRanges(r [][2]int32) {
	sort.Slice(r, func(i, j int) bool { return r[i][0] < r[j][0] || r[i][0] == r[j][0] && r[i][1] < r[j][1] })
}

// buildGolden describes every contract package among files, keyed by package name.
func buildGolden(files linker.Files) map[string]*goldenPkg {
	out := map[string]*goldenPkg{}
	for _, f := range files {
		if !inContractNamespace(f.Package()) {
			continue
		}
		g := out[string(f.Package())]
		if g == nil {
			g = &goldenPkg{Format: goldenFormat, Package: string(f.Package())}
			out[g.Package] = g
		}
		var msgs []protoreflect.MessageDescriptor
		collectMessages(f.Messages(), &msgs)
		for _, m := range msgs {
			gm := goldenMsg{Name: string(m.FullName()), ReservedRanges: messageRanges(m.ReservedRanges()), ReservedNames: names(m.ReservedNames())}
			for i := 0; i < m.Fields().Len(); i++ {
				fd := m.Fields().Get(i)
				gf := goldenField{Number: int32(fd.Number()), Name: string(fd.Name()), Type: describeType(fd), Card: describeCard(fd), JSONName: explicitJSONName(fd)}
				if o := fd.ContainingOneof(); o != nil && !o.IsSynthetic() {
					gf.Oneof = string(o.Name())
				}
				gm.Fields = append(gm.Fields, gf)
			}
			sort.Slice(gm.Fields, func(i, j int) bool { return gm.Fields[i].Number < gm.Fields[j].Number })
			sortRanges(gm.ReservedRanges)
			g.Messages = append(g.Messages, gm)
		}
		var enums []protoreflect.EnumDescriptor
		collectEnums(f.Enums(), f.Messages(), &enums)
		for _, e := range enums {
			ge := goldenEnu{Name: string(e.FullName()), ReservedRanges: enumRanges(e.ReservedRanges()), ReservedNames: names(e.ReservedNames())}
			for i := 0; i < e.Values().Len(); i++ {
				v := e.Values().Get(i)
				ge.Values = append(ge.Values, goldenValue{Number: int32(v.Number()), Name: string(v.Name())})
			}
			sort.Slice(ge.Values, func(i, j int) bool {
				return ge.Values[i].Number < ge.Values[j].Number || ge.Values[i].Number == ge.Values[j].Number && ge.Values[i].Name < ge.Values[j].Name
			})
			sortRanges(ge.ReservedRanges)
			g.Enums = append(g.Enums, ge)
		}
		for i := 0; i < f.Services().Len(); i++ {
			s := f.Services().Get(i)
			gs := goldenSvc{Name: string(s.FullName())}
			for j := 0; j < s.Methods().Len(); j++ {
				m := s.Methods().Get(j)
				gs.Methods = append(gs.Methods, goldenRPC{Name: string(m.Name()), Input: string(m.Input().FullName()), Output: string(m.Output().FullName()), ClientStream: m.IsStreamingClient(), ServerStream: m.IsStreamingServer()})
			}
			g.Services = append(g.Services, gs)
		}
		var exts []protoreflect.ExtensionDescriptor
		collectExtensions(f, &exts)
		for _, x := range exts {
			g.Extensions = append(g.Extensions, goldenExt{Name: string(x.FullName()), Extendee: string(x.ContainingMessage().FullName()), Number: int32(x.Number()), Type: describeType(x), Card: describeCard(x)})
		}
	}
	for _, g := range out {
		sort.Slice(g.Messages, func(i, j int) bool { return g.Messages[i].Name < g.Messages[j].Name })
		sort.Slice(g.Enums, func(i, j int) bool { return g.Enums[i].Name < g.Enums[j].Name })
		sort.Slice(g.Services, func(i, j int) bool { return g.Services[i].Name < g.Services[j].Name })
		sort.Slice(g.Extensions, func(i, j int) bool { return g.Extensions[i].Name < g.Extensions[j].Name })
	}
	return out
}

func collectEnums(top protoreflect.EnumDescriptors, ms protoreflect.MessageDescriptors, out *[]protoreflect.EnumDescriptor) {
	for i := 0; i < top.Len(); i++ {
		*out = append(*out, top.Get(i))
	}
	for i := 0; i < ms.Len(); i++ {
		if ms.Get(i).IsMapEntry() {
			continue
		}
		collectEnums(ms.Get(i).Enums(), ms.Get(i).Messages(), out)
	}
}

// ---------------------------------------------------------------------------------------------
// The diff

// diffGolden compares the current description of a package with its golden. breaking are the
// changes BC1 to BC5 refuse; added are the additions that are allowed and not yet in the golden.
func diffGolden(old, cur *goldenPkg) (breaking []Violation, added []string) {
	br := func(rule, pos, msg string) { breaking = append(breaking, Violation{rule, pos, msg}) }

	curMsg := map[string]goldenMsg{}
	for _, m := range cur.Messages {
		curMsg[m.Name] = m
	}
	oldMsg := map[string]bool{}
	for _, om := range old.Messages {
		oldMsg[om.Name] = true
		cm, ok := curMsg[om.Name]
		if !ok {
			br("BC1", om.Name, "message was removed")
			continue
		}
		curByNum := map[int32]goldenField{}
		curByName := map[string]goldenField{}
		for _, f := range cm.Fields {
			curByNum[f.Number] = f
			curByName[f.Name] = f
		}
		oldByNum := map[int32]bool{}
		for _, of := range om.Fields {
			oldByNum[of.Number] = true
			pos := fmt.Sprintf("%s.%s", om.Name, of.Name)
			cf, ok := curByNum[of.Number]
			if !ok {
				if moved, renumbered := curByName[of.Name]; renumbered {
					br("BC2", pos, fmt.Sprintf("field was renumbered: %d -> %d", of.Number, moved.Number))
				} else {
					br("BC2", pos, fmt.Sprintf("field %d was removed", of.Number))
				}
				continue
			}
			if cf.Name != of.Name {
				br("BC2", pos, fmt.Sprintf("field %d was renamed to %s", of.Number, cf.Name))
			}
			if cf.Type != of.Type {
				br("BC3", pos, fmt.Sprintf("field type changed: %s -> %s", of.Type, cf.Type))
			}
			if cf.Card != of.Card {
				br("BC3", pos, fmt.Sprintf("field cardinality changed: %s -> %s", of.Card, cf.Card))
			}
			if cf.JSONName != of.JSONName {
				br("BC3", pos, fmt.Sprintf("field JSON name changed: %q -> %q", of.JSONName, cf.JSONName))
			}
			if cf.Oneof != of.Oneof {
				br("BC3", pos, fmt.Sprintf("field moved between oneofs: %q -> %q", of.Oneof, cf.Oneof))
			}
		}
		for _, f := range cm.Fields {
			if !oldByNum[f.Number] {
				added = append(added, fmt.Sprintf("field %s.%s = %d", om.Name, f.Name, f.Number))
			}
			// BC5: a golden-reserved number or name is back in use.
			for _, r := range om.ReservedRanges {
				if f.Number >= r[0] && f.Number <= r[1] {
					br("BC5", om.Name+"."+f.Name, fmt.Sprintf("field uses number %d, reserved by the golden", f.Number))
				}
			}
			for _, n := range om.ReservedNames {
				if f.Name == n {
					br("BC5", om.Name+"."+f.Name, fmt.Sprintf("field reuses the name %q, reserved by the golden", n))
				}
			}
		}
		for _, r := range om.ReservedRanges {
			if !covered(r, cm.ReservedRanges) {
				br("BC5", om.Name, fmt.Sprintf("reservation of %s was dropped", fmtRange(r)))
			}
		}
		for _, n := range om.ReservedNames {
			if !contains(cm.ReservedNames, n) && curByName[n].Name == "" {
				br("BC5", om.Name, fmt.Sprintf("reservation of the name %q was dropped", n))
			}
		}
	}
	for _, m := range cur.Messages {
		if !oldMsg[m.Name] {
			added = append(added, "message "+m.Name)
		}
	}

	curEnum := map[string]goldenEnu{}
	for _, e := range cur.Enums {
		curEnum[e.Name] = e
	}
	oldEnum := map[string]bool{}
	for _, oe := range old.Enums {
		oldEnum[oe.Name] = true
		ce, ok := curEnum[oe.Name]
		if !ok {
			br("BC1", oe.Name, "enum was removed")
			continue
		}
		byNum := map[int32][]string{}
		byName := map[string]int32{}
		for _, v := range ce.Values {
			byNum[v.Number] = append(byNum[v.Number], v.Name)
			byName[v.Name] = v.Number
		}
		oldNums := map[int32]bool{}
		for _, ov := range oe.Values {
			oldNums[ov.Number] = true
			pos := oe.Name + "." + ov.Name
			if n, ok := byName[ov.Name]; ok {
				if n != ov.Number {
					br("BC2", pos, fmt.Sprintf("enum value was renumbered: %d -> %d", ov.Number, n))
				}
			} else if len(byNum[ov.Number]) == 0 {
				br("BC2", pos, fmt.Sprintf("enum value %d was removed", ov.Number))
			} else {
				br("BC2", pos, fmt.Sprintf("enum value %d was renamed to %s", ov.Number, strings.Join(byNum[ov.Number], ", ")))
			}
		}
		for _, v := range ce.Values {
			if !oldNums[v.Number] {
				added = append(added, fmt.Sprintf("enum value %s.%s = %d", oe.Name, v.Name, v.Number))
			}
			for _, r := range oe.ReservedRanges {
				if v.Number >= r[0] && v.Number <= r[1] {
					br("BC5", oe.Name+"."+v.Name, fmt.Sprintf("enum value uses number %d, reserved by the golden", v.Number))
				}
			}
			for _, n := range oe.ReservedNames {
				if v.Name == n {
					br("BC5", oe.Name+"."+v.Name, fmt.Sprintf("enum value reuses the name %q, reserved by the golden", n))
				}
			}
		}
		for _, r := range oe.ReservedRanges {
			if !covered(r, ce.ReservedRanges) {
				br("BC5", oe.Name, fmt.Sprintf("reservation of %s was dropped", fmtRange(r)))
			}
		}
		for _, n := range oe.ReservedNames {
			if !contains(ce.ReservedNames, n) {
				br("BC5", oe.Name, fmt.Sprintf("reservation of the name %q was dropped", n))
			}
		}
	}
	for _, e := range cur.Enums {
		if !oldEnum[e.Name] {
			added = append(added, "enum "+e.Name)
		}
	}

	curSvc := map[string]goldenSvc{}
	for _, s := range cur.Services {
		curSvc[s.Name] = s
	}
	oldSvc := map[string]bool{}
	for _, osv := range old.Services {
		oldSvc[osv.Name] = true
		cs, ok := curSvc[osv.Name]
		if !ok {
			br("BC1", osv.Name, "service was removed")
			continue
		}
		curRPC := map[string]goldenRPC{}
		for _, m := range cs.Methods {
			curRPC[m.Name] = m
		}
		oldRPC := map[string]bool{}
		for _, om := range osv.Methods {
			oldRPC[om.Name] = true
			pos := osv.Name + "." + om.Name
			cm, ok := curRPC[om.Name]
			if !ok {
				br("BC4", pos, "RPC was removed")
				continue
			}
			if cm.Input != om.Input {
				br("BC4", pos, fmt.Sprintf("RPC request type changed: %s -> %s", om.Input, cm.Input))
			}
			if cm.Output != om.Output {
				br("BC4", pos, fmt.Sprintf("RPC response type changed: %s -> %s", om.Output, cm.Output))
			}
			if cm.ClientStream != om.ClientStream || cm.ServerStream != om.ServerStream {
				br("BC4", pos, fmt.Sprintf("RPC streaming changed: client %v -> %v, server %v -> %v", om.ClientStream, cm.ClientStream, om.ServerStream, cm.ServerStream))
			}
		}
		for _, m := range cs.Methods {
			if !oldRPC[m.Name] {
				added = append(added, "RPC "+osv.Name+"."+m.Name)
			}
		}
	}
	for _, s := range cur.Services {
		if !oldSvc[s.Name] {
			added = append(added, "service "+s.Name)
		}
	}

	curExt := map[string]goldenExt{}
	for _, x := range cur.Extensions {
		curExt[x.Name] = x
	}
	oldExt := map[string]bool{}
	for _, ox := range old.Extensions {
		oldExt[ox.Name] = true
		cx, ok := curExt[ox.Name]
		if !ok {
			br("BC1", ox.Name, "extension was removed")
			continue
		}
		if cx.Number != ox.Number {
			br("BC2", ox.Name, fmt.Sprintf("extension was renumbered: %d -> %d", ox.Number, cx.Number))
		}
		if cx.Type != ox.Type {
			br("BC3", ox.Name, fmt.Sprintf("extension type changed: %s -> %s", ox.Type, cx.Type))
		}
		if cx.Card != ox.Card {
			br("BC3", ox.Name, fmt.Sprintf("extension cardinality changed: %s -> %s", ox.Card, cx.Card))
		}
		if cx.Extendee != ox.Extendee {
			br("BC3", ox.Name, fmt.Sprintf("extension extends another message: %s -> %s", ox.Extendee, cx.Extendee))
		}
	}
	for _, x := range cur.Extensions {
		if !oldExt[x.Name] {
			added = append(added, "extension "+x.Name)
		}
	}
	return breaking, added
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func fmtRange(r [2]int32) string {
	if r[0] == r[1] {
		return fmt.Sprint(r[0])
	}
	return fmt.Sprintf("%d to %d", r[0], r[1])
}

// covered reports whether every number of r lies inside the union of cur.
func covered(r [2]int32, cur [][2]int32) bool {
	rs := append([][2]int32(nil), cur...)
	sortRanges(rs)
	next := int64(r[0])
	for _, c := range rs {
		if int64(c[0]) > next {
			break
		}
		if int64(c[1])+1 > next {
			next = int64(c[1]) + 1
		}
	}
	return next > int64(r[1])
}

// ---------------------------------------------------------------------------------------------
// The golden directory

var versionSuffix = regexp.MustCompile(`\.v[0-9]+$`)

func packageBase(pkg string) string { return versionSuffix.ReplaceAllString(pkg, "") }

func goldenPath(dir, pkg string) string { return filepath.Join(dir, pkg+".json") }

func loadGolden(dir string) (map[string]*goldenPkg, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]*goldenPkg{}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var g goldenPkg
		if err := json.Unmarshal(b, &g); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if g.Format != goldenFormat || g.Package == "" || e.Name() != g.Package+".json" {
			return nil, fmt.Errorf("%s: not a format-%d golden descriptor for the package named by the file", e.Name(), goldenFormat)
		}
		out[g.Package] = &g
	}
	return out, nil
}

// sameRecord reports whether the two descriptions record the same contract. RPCs are kept in
// declaration order in the file, which is not part of the contract.
func sameRecord(a, b *goldenPkg) bool {
	canon := func(g *goldenPkg) []byte {
		c := *g
		c.Services = append([]goldenSvc(nil), g.Services...)
		for i := range c.Services {
			m := append([]goldenRPC(nil), c.Services[i].Methods...)
			sort.Slice(m, func(x, y int) bool { return m[x].Name < m[y].Name })
			c.Services[i].Methods = m
		}
		return marshalGolden(&c)
	}
	return bytes.Equal(canon(a), canon(b))
}

func marshalGolden(g *goldenPkg) []byte {
	b, _ := json.MarshalIndent(g, "", "  ")
	return append(b, '\n')
}

// CheckBreaking compares the compiled tree with the golden descriptors in dir (BC1 to BC7) and
// returns the violations, plus version successions as notes.
func CheckBreaking(files linker.Files, dir string) (vs []Violation, notes []string, err error) {
	golden, err := loadGolden(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("golden descriptors: %w", err)
	}
	cur := buildGolden(files)
	pkgs := make([]string, 0, len(golden))
	for p := range golden {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	for _, p := range pkgs {
		c, ok := cur[p]
		if !ok {
			var succ []string
			for q := range cur {
				if q != p && packageBase(q) == packageBase(p) {
					succ = append(succ, q)
				}
			}
			sort.Strings(succ)
			if len(succ) > 0 {
				notes = append(notes, fmt.Sprintf("package %s is gone and %s carries a different version suffix: not compared; retire %s with -update-golden", p, strings.Join(succ, ", "), filepath.Base(goldenPath(dir, p))))
				continue
			}
			vs = append(vs, Violation{"BC1", p, "package is gone, and no package with the same name and another version suffix replaces it"})
			continue
		}
		b, added := diffGolden(golden[p], c)
		vs = append(vs, b...)
		// BC7 only for a package with nothing breaking, so the refresh it asks for accepts no break.
		if len(b) == 0 && !sameRecord(golden[p], c) {
			if len(added) == 0 {
				added = []string{"a change that breaks nothing, such as a new reservation"}
			}
			for _, a := range added {
				vs = append(vs, Violation{"BC7", p, "the golden is stale, it does not record " + a + "; refresh it in this change: go run ./tools/fitness/proto -golden " + dir + " -update-golden proto"})
			}
		}
	}
	var missing []string
	for p := range cur {
		if golden[p] == nil {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		vs = append(vs, Violation{"BC6", p, "package has no golden descriptor in " + dir + "; record its baseline with -update-golden (a reviewed change)"})
	}
	return vs, notes, nil
}

// UpdateGolden rewrites dir from the compiled tree and returns what the refresh accepts: every
// breaking change against the previous golden (printed so the reviewer sees it) and every
// addition. A golden whose package is gone is deleted.
func UpdateGolden(files linker.Files, dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	old, err := loadGolden(dir)
	if err != nil {
		return nil, err
	}
	cur := buildGolden(files)
	var report []string
	pkgs := make([]string, 0, len(cur))
	for p := range cur {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	for _, p := range pkgs {
		if o, ok := old[p]; ok {
			b, added := diffGolden(o, cur[p])
			for _, v := range b {
				report = append(report, "ACCEPTED BREAKING "+v.String())
			}
			for _, a := range added {
				report = append(report, p+": added "+a)
			}
		} else {
			report = append(report, p+": new golden")
		}
		if err := os.WriteFile(goldenPath(dir, p), marshalGolden(cur[p]), 0o644); err != nil {
			return nil, err
		}
	}
	var gone []string
	for p := range old {
		if cur[p] == nil {
			gone = append(gone, p)
		}
	}
	sort.Strings(gone)
	for _, p := range gone {
		report = append(report, "ACCEPTED BREAKING "+p+": package removed from the golden")
		if err := os.Remove(goldenPath(dir, p)); err != nil {
			return nil, err
		}
	}
	return report, nil
}
