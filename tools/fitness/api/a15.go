package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	sharedOperationFile = "shared/operation.yaml"
	opIDHeader          = "ActiveDIQ-Operation-Id"
	refPreview          = "shared/operation.yaml#/components/schemas/OperationPreview"
	refOpRef            = "shared/operation.yaml#/components/schemas/OperationRef"
	refUndoRequest      = "shared/operation.yaml#/components/schemas/OperationUndoRequest"
	refOperationIDParam = "shared/operation.yaml#/components/parameters/OperationId"
)

var (
	actionIDRe    = regexp.MustCompile(`^[a-z][a-z0-9]*\.[a-z][a-z0-9]*\.[a-z][a-z0-9_]*$`)
	undoOpIDRe    = regexp.MustCompile(`^undo([A-Z][A-Za-z0-9]*)Operation$`)
	lastParamSegs = regexp.MustCompile(`\{[^/}]+\}`)
)

// checkA15 is ADR-0004 A15 (rule 14, the Action surface), document half. For every operation that
// names its Action in x-activediq-action: the preview twin exists and matches the write; the write
// answers ActiveDIQ-Operation-Id on every 2xx and declares 202 OperationRef; and the Action family's
// tag serves one undo pair bound to the family's base permission with the shared schemas. A schema
// named Operation* is declared only in shared/operation.yaml. The runtime half (the ID is in
// operation.Catalogue(), its Descriptor permission) needs the kernel catalogue and is reported inactive.
func checkA15(t *tree) []Violation {
	var vs []Violation
	add := func(o operation, f string, a ...any) {
		vs = append(vs, Violation{"A15", o.where(), fmt.Sprintf(f, a...) + " (ADR-0004 rule 14, A15)"})
	}
	byRoute := map[string]operation{}
	for _, o := range t.ops {
		byRoute[o.method+" "+o.path] = o
	}

	type family struct {
		tag, key string
		writes   []operation
		actions  map[string]operation // verb -> write
	}
	families := map[string]*family{}
	seenAction := map[string]operation{}

	for _, o := range t.ops {
		if o.node == nil {
			continue
		}
		an := get(o.node, "x-activediq-action")
		if an == nil {
			continue
		}
		id := scalar(an)
		if an.Kind != yaml.ScalarNode || !actionIDRe.MatchString(id) {
			add(o, "%s: x-activediq-action %q is not an Action ID, <owner>.<noun>.<verb>", o.label(), id)
			continue
		}
		if prev, dup := seenAction[id]; dup {
			add(o, "%s: Action %s is already submitted by %s: one Action, one write", o.label(), id, prev.label())
			continue
		}
		seenAction[id] = o
		if o.method == "get" || o.method == "head" {
			add(o, "%s: x-activediq-action %s on a %s: an Action-backed operation is a write", o.label(), id, strings.ToUpper(o.method))
			continue
		}
		parts := strings.Split(id, ".")
		verb := parts[2]
		fk := o.tagOrEmpty() + "|" + parts[0] + "." + parts[1]
		fam := families[fk]
		if fam == nil {
			fam = &family{tag: o.tagOrEmpty(), key: parts[0] + "." + parts[1], actions: map[string]operation{}}
			families[fk] = fam
		}
		fam.writes = append(fam.writes, o)
		fam.actions[verb] = o

		t.a15Write(o, id, verb, byRoute, add)
	}

	// One undo pair per family, on the family's tag.
	var keys []string
	for k := range families {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.a15Family(families[k].key, families[k].tag, families[k].writes, families[k].actions, byRoute, add)
	}

	// Per-module copies of the pipeline's shapes.
	for _, c := range t.comps {
		if c.section == "schemas" && strings.HasPrefix(c.name, "Operation") && c.file.rel != sharedOperationFile {
			vs = append(vs, Violation{"A15", fmt.Sprintf("%s:%d", c.file.pos, c.line),
				fmt.Sprintf("schema %s is declared outside shared/operation.yaml: the pipeline's shapes are shared, a module does not define its own (ADR-0004 rule 14, A15)", c.name)})
		}
	}
	return vs
}

func (o operation) tagOrEmpty() string {
	if len(o.tags) == 1 {
		return o.tags[0]
	}
	return ""
}

// previewPath is the twin's path for a write: its path up to and including its last path
// parameter, or the whole path of a write with none (a create), then /previews/<verb>.
func previewPath(path, verb string) string {
	r := path
	if locs := lastParamSegs.FindAllStringIndex(path, -1); len(locs) > 0 {
		r = path[:locs[len(locs)-1][1]]
	}
	return r + "/previews/" + verb
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// a15Write checks one Action-backed write and its preview twin.
func (t *tree) a15Write(w operation, id, verb string, byRoute map[string]operation, add func(operation, string, ...any)) {
	// The submit answers the undo handle.
	has2xx, has202 := false, false
	for _, r := range t.responses(w) {
		if len(r.status) != 3 || r.status[0] != '2' {
			continue
		}
		has2xx = true
		if r.status == "202" {
			has202 = true
			if !schemaRefIs(r, refOpRef) {
				add(w, "%s: its 202 does not answer the shared OperationRef (%s)", w.label(), refOpRef)
			}
		}
		if !t.headerRequired(r, opIDHeader) {
			add(w, "%s: its %s response lacks the required %s header, the undo handle", w.label(), r.status, opIDHeader)
		}
	}
	if !has2xx {
		add(w, "%s: an Action-backed write declares a 2xx answer carrying %s", w.label(), opIDHeader)
	}
	if !has202 {
		add(w, "%s: an Action-backed write declares 202 OperationRef, for when a hold or the gate holds it", w.label())
	}

	// The preview twin.
	twPath := previewPath(w.path, verb)
	tw, ok := byRoute["post "+twPath]
	if !ok {
		add(w, "%s: Action %s has no preview twin POST %s", w.label(), id, twPath)
		return
	}
	tl := tw.label()
	if wantID := "preview" + upperFirst(w.id); tw.id != wantID {
		add(tw, "%s: the preview twin of %s is named %s", tl, w.id, wantID)
	}
	if tw.tagOrEmpty() != w.tagOrEmpty() {
		add(tw, "%s: preview twin tag %v differs from the write's %v", tl, tw.tags, w.tags)
	}
	if tw.perm != w.perm {
		add(tw, "%s: preview twin x-permission %q differs from the write's %q", tl, tw.perm, w.perm)
	}
	if a, b := t.paramsOf(w, "path"), t.paramsOf(tw, "path"); a != b {
		add(tw, "%s: preview twin path parameters differ from the write's %s", tl, w.id)
	}
	if a, b := t.paramsOf(w, "header:If-Match"), t.paramsOf(tw, "header:If-Match"); a != b {
		add(tw, "%s: preview twin If-Match differs from the write's: the twin declares it when and only when the write does", tl)
	}
	if a, b := t.bodyOf(w), t.bodyOf(tw); a != b {
		add(tw, "%s: preview twin request body schema differs from the write's %s", tl, w.id)
	}
	if lim(tw, "class") != "read" {
		add(tw, "%s: preview twin class is %q, it is read (it writes nothing)", tl, lim(tw, "class"))
	}
	if lim(tw, "maxBodyBytes") != lim(w, "maxBodyBytes") {
		add(tw, "%s: preview twin maxBodyBytes %q differs from the write's %q", tl, lim(tw, "maxBodyBytes"), lim(w, "maxBodyBytes"))
	}
	t.a15Answers(tw, "200", refPreview, "OperationPreview", add)
}

// a15Answers requires that status of o answers the shared schema ref.
func (t *tree) a15Answers(o operation, status, ref, name string, add func(operation, string, ...any)) {
	for _, r := range t.responses(o) {
		if r.status == status {
			if !schemaRefIs(r, ref) {
				add(o, "%s: its %s does not answer the shared %s (%s)", o.label(), status, name, ref)
			}
			return
		}
	}
	add(o, "%s: it does not answer %s with the shared %s (%s)", o.label(), status, name, ref)
}

// a15Family checks the undo pair of one Action family on its tag.
func (t *tree) a15Family(fam, tag string, writes []operation, actions map[string]operation, byRoute map[string]operation, add func(operation, string, ...any)) {
	anchor := writes[0]
	base, ok := actions["create"]
	if !ok {
		base, ok = actions["update"]
	}
	if !ok {
		add(anchor, "Action family %s has neither a create nor an update Action, so its base permission (the one the undo pair binds) is undefined", fam)
		return
	}
	coll := base.path
	if _, isCreate := actions["create"]; !isCreate {
		// The collection of an update is its path without the last parameter segment.
		if locs := lastParamSegs.FindAllStringIndex(coll, -1); len(locs) > 0 {
			coll = strings.TrimSuffix(coll[:locs[len(locs)-1][0]], "/")
		}
	}
	basePerm := base.perm

	undoPath := coll + "/operations/{operationId}/undo"
	prevPath := coll + "/operations/{operationId}/previews/undo"
	undo, hasUndo := byRoute["post "+undoPath]
	prev, hasPrev := byRoute["post "+prevPath]
	if !hasUndo {
		add(anchor, "Action family %s (tag %s) has no undo POST %s", fam, tag, undoPath)
	}
	if !hasPrev {
		add(anchor, "Action family %s (tag %s) has no undo preview POST %s", fam, tag, prevPath)
	}
	var stem string
	if hasUndo {
		if m := undoOpIDRe.FindStringSubmatch(undo.id); m == nil {
			add(undo, "%s: the undo is named undo<Family>Operation, found %q", undo.label(), undo.id)
		} else {
			stem = m[1]
		}
		t.a15Pair(undo, tag, basePerm, fam, add)
		if got := t.bodyOf(undo); !strings.Contains(got, refUndoRequest) {
			add(undo, "%s: the undo body is not the shared OperationUndoRequest (%s)", undo.label(), refUndoRequest)
		}
		if lim(undo, "class") != "write" {
			add(undo, "%s: the undo class is %q, it is write", undo.label(), lim(undo, "class"))
		}
		hasOK := false
		for _, r := range t.responses(undo) {
			if r.status != "200" && r.status != "202" {
				continue
			}
			hasOK = hasOK || r.status == "200"
			if !schemaRefIs(r, refOpRef) {
				add(undo, "%s: its %s does not answer the shared OperationRef (%s)", undo.label(), r.status, refOpRef)
			}
			if !t.headerRequired(r, opIDHeader) {
				add(undo, "%s: its %s response lacks the required %s header: an undo can itself be undone", undo.label(), r.status, opIDHeader)
			}
		}
		if !hasOK {
			add(undo, "%s: the undo answers 200 OperationRef", undo.label())
		}
		if !t.hasStatus(undo, "202") {
			add(undo, "%s: the undo declares 202 OperationRef, for when a hold holds it", undo.label())
		}
	}
	if hasPrev {
		t.a15Pair(prev, tag, basePerm, fam, add)
		if want := "previewUndo" + stem + "Operation"; stem != "" && prev.id != want {
			add(prev, "%s: the undo preview is named %s", prev.label(), want)
		}
		if t.bodyOf(prev) != "" {
			add(prev, "%s: the undo preview has no request body", prev.label())
		}
		if lim(prev, "class") != "read" {
			add(prev, "%s: the undo preview class is %q, it is read", prev.label(), lim(prev, "class"))
		}
		t.a15Answers(prev, "200", refPreview, "OperationPreview", add)
	}
}

// a15Pair checks what both halves of an undo pair share: tag, base permission, operationId parameter.
func (t *tree) a15Pair(o operation, tag, basePerm, fam string, add func(operation, string, ...any)) {
	if o.tagOrEmpty() != tag {
		add(o, "%s: the undo pair of family %s is served by tag %s, found %v", o.label(), fam, tag, o.tags)
	}
	if o.perm != basePerm {
		add(o, "%s: x-permission %q is not the base permission of family %s, %q (the permission of its create or update Action)", o.label(), o.perm, fam, basePerm)
	}
	found := false
	for _, p := range t.paramNodes(o) {
		if refStr(p.raw) == refOperationIDParam {
			found = true
		}
	}
	if !found {
		add(o, "%s: the operationId path parameter is not the shared %s", o.label(), refOperationIDParam)
	}
}

// ---- document reading helpers ----------------------------------------------------------------

type paramNode struct {
	raw, res *yaml.Node
	in, name string
}

func refStr(n *yaml.Node) string { return scalar(get(n, "$ref")) }

func lim(o operation, key string) string { return scalar(get(get(o.node, "x-activediq-limits"), key)) }

func (t *tree) paramNodes(o operation) []paramNode {
	var out []paramNode
	ps := get(o.node, "parameters")
	if ps == nil || ps.Kind != yaml.SequenceNode {
		return nil
	}
	for _, e := range ps.Content {
		res, _, ok := t.resolve(o.file, e)
		if !ok || res == nil {
			continue
		}
		out = append(out, paramNode{raw: deref(e), res: res, in: scalar(get(res, "in")), name: scalar(get(res, "name"))})
	}
	return out
}

// paramsOf is a canonical string of the parameters selected by sel: "path" for every path parameter,
// "header:Name" for one header (case-insensitive). A $ref parameter is compared by its resolved content.
func (t *tree) paramsOf(o operation, sel string) string {
	var items []string
	for _, p := range t.paramNodes(o) {
		match := false
		switch {
		case sel == "path":
			match = p.in == "path"
		case strings.HasPrefix(sel, "header:"):
			match = p.in == "header" && strings.EqualFold(p.name, strings.TrimPrefix(sel, "header:"))
		}
		if match {
			items = append(items, p.in+":"+p.name+"="+canon(p.res))
		}
	}
	sort.Strings(items)
	return strings.Join(items, "\n")
}

// bodyOf is a canonical string of the request body's content schemas, "" when there is none.
func (t *tree) bodyOf(o operation) string {
	rb, _, ok := t.resolve(o.file, get(o.node, "requestBody"))
	if !ok || rb == nil || rb.Kind != yaml.MappingNode {
		return ""
	}
	var items []string
	for _, m := range mediaSchemas(get(rb, "content")) {
		items = append(items, m.name+"="+canon(m.schema))
	}
	sort.Strings(items)
	if len(items) == 0 {
		return ""
	}
	return fmt.Sprintf("required=%s;%s", scalar(get(rb, "required")), strings.Join(items, ";"))
}

func canon(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	var v any
	if err := deref(n).Decode(&v); err != nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func schemaRefIs(r response, ref string) bool {
	for _, m := range mediaSchemas(get(r.node, "content")) {
		if m.name == "application/json" && refStr(m.schema) == ref {
			return true
		}
	}
	return false
}

func (t *tree) hasStatus(o operation, status string) bool {
	for _, r := range t.responses(o) {
		if r.status == status {
			return true
		}
	}
	return false
}

// headerRequired reports whether the response declares the header with required: true.
func (t *tree) headerRequired(r response, name string) bool {
	hs := get(r.node, "headers")
	if hs == nil || hs.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(hs.Content); i += 2 {
		if !strings.EqualFold(hs.Content[i].Value, name) {
			continue
		}
		h, _, ok := t.resolve(r.file, hs.Content[i+1])
		return ok && h != nil && scalar(get(h, "required")) == "true"
	}
	return false
}
