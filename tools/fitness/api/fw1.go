package main

import (
	"fmt"
	"slices"
	"sort"

	"go.yaml.in/yaml/v3"
)

const (
	fw1Tag = "workflow"
	fw1Ref = "TM-WF-PARTY"
)

// fw1Operations are the only workflow operations that may be `authenticated` (C8 ruling). Each enters the
// contract and policy.yaml together, with the slice that adds it.
var fw1Operations = []string{
	"approveRequest", "rejectRequest", "passRequestReview", "runRequest",
	"listRequests", "getRequest", "listRequestItems", "getRequestCounts",
	"acknowledgeRequestAlert", // S6 (security-architect ruling 2026-12-09): the ninth and last
}

// fw1AllLanded turns on the exact-nine rule. The slice that adds the last two operations (M2d-F1 S3)
// sets it; until then the two sets must be equal and inside fw1Operations.
var fw1AllLanded = false

// checkFW1 is M2d-F1 FW-1: the workflow operations with x-permission authenticated, the policy.yaml
// authenticated rows with ref TM-WF-PARTY and the named operationIds are one set, and each operation
// is session only.
func checkFW1(t *tree) []Violation {
	var vs []Violation
	add := func(pos, f string, a ...any) {
		vs = append(vs, Violation{"FW-1", pos, fmt.Sprintf(f, a...) + " (M2d-F1 FW-1)"})
	}
	rows := map[string]string{} // operationId -> position of its TM-WF-PARTY row
	if pf := t.byRel["policy.yaml"]; pf != nil {
		if l := get(pf.doc, "authenticated"); l != nil {
			for _, e := range l.Content {
				if scalar(get(e, "ref")) == fw1Ref {
					rows[scalar(get(e, "operation"))] = fmt.Sprintf("%s:%d", pf.pos, e.Line)
				}
			}
		}
	}
	ops := map[string]operation{}
	for _, o := range t.ops {
		if o.perm == "authenticated" && slices.Contains(o.tags, fw1Tag) {
			ops[o.id] = o
		}
	}

	for id, o := range ops {
		if _, ok := rows[id]; !ok {
			add(o.where(), "%s: an authenticated %s operation needs a policy.yaml authenticated row with ref %s", o.label(), fw1Tag, fw1Ref)
		}
		if !slices.Contains(fw1Operations, id) {
			add(o.where(), "%s: only the named party operations may be authenticated under tag %s", o.label(), fw1Tag)
		}
		if !sessionOnly(get(o.node, "security")) {
			add(o.where(), "%s: security must be exactly one requirement of sessionCookie and csrfToken", o.label())
		}
	}
	for id, pos := range rows {
		if _, ok := ops[id]; !ok {
			add(pos, "the %s row for %q names no authenticated %s operation in the contract", fw1Ref, id, fw1Tag)
		}
	}
	if fw1AllLanded {
		for _, id := range fw1Operations {
			if _, ok := ops[id]; !ok {
				add(specDir+"/policy.yaml", "party operation %q is missing", id)
			}
		}
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].Msg < vs[j].Msg })
	return vs
}

// sessionOnly reports whether security is the single requirement {sessionCookie, csrfToken}.
func sessionOnly(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.SequenceNode || len(n.Content) != 1 {
		return false
	}
	req := n.Content[0]
	return req.Kind == yaml.MappingNode && len(req.Content) == 4 &&
		get(req, "sessionCookie") != nil && get(req, "csrfToken") != nil
}
