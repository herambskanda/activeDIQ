package main

import (
	"fmt"
	"strings"
	"testing"
)

const fw1File = "api/openapi/modules/workflow.yaml"

// fw1Tree is the base contract with the given workflow operations, each authenticated and session only,
// and a TM-WF-PARTY row for each id in rows.
func fw1Tree(ops, rows []string) map[string]string {
	f := base()
	var b, p strings.Builder
	b.WriteString("paths:\n")
	for _, id := range ops {
		fmt.Fprintf(&b, "  /workflow/%s:\n    post:\n      operationId: %s\n      tags: [workflow]\n      x-permission: authenticated\n      security:\n        - sessionCookie: []\n          csrfToken: []\n      responses:\n        \"204\":\n          description: ok\n", id, id)
	}
	f[fw1File] = b.String()
	p.WriteString("authenticated:\n")
	for _, id := range rows {
		fmt.Fprintf(&p, "  - operation: %s\n    reason: party operation\n    ref: TM-WF-PARTY\n", id)
	}
	repl(f, pol, "authenticated:\n", p.String())
	return f
}

func fw1(t *testing.T, f map[string]string) []string {
	t.Helper()
	var got []string
	for _, v := range run(t, f) {
		if v.Check == "FW-1" {
			got = append(got, v.Msg)
		}
	}
	return got
}

func Test_fw1_workflow_party_operations(t *testing.T) {
	two := []string{"approveRequest", "listRequests"}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string // empty: passes
	}{
		{"two empty sets", base(), ""},
		{"operations and rows equal", fw1Tree(two, two), ""},
		{"dropped row", fw1Tree(two, two[:1]), "needs a policy.yaml authenticated row"},
		{"orphan row", fw1Tree(two[:1], two), "names no authenticated workflow operation"},
		{"ninth operation", fw1Tree([]string{"deleteRequest"}, []string{"deleteRequest"}), "only the named party operations"},
		{"bearer scheme", func() map[string]string {
			f := fw1Tree(two[:1], two[:1])
			repl(f, fw1File, "          csrfToken: []\n", "          csrfToken: []\n        - bearerAuth: []\n")
			return f
		}(), "security must be exactly"},
		{"inherited security", func() map[string]string {
			f := fw1Tree(two[:1], two[:1])
			repl(f, fw1File, "      security:\n        - sessionCookie: []\n          csrfToken: []\n", "")
			return f
		}(), "security must be exactly"},
	} {
		got := fw1(t, c.files)
		if c.want == "" && len(got) != 0 {
			t.Errorf("%s: want no violation, got %v", c.name, got)
		}
		if c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)) {
			t.Errorf("%s: want one violation containing %q, got %v", c.name, c.want, got)
		}
	}
}

// From S3 the set is exactly the eight.
func Test_fw1_requires_all_eight_once_landed(t *testing.T) {
	old := fw1AllLanded
	fw1AllLanded = true
	t.Cleanup(func() { fw1AllLanded = old })
	if got := fw1(t, fw1Tree(fw1Operations, fw1Operations)); len(got) != 0 {
		t.Errorf("all eight: %v", got)
	}
	if got := fw1(t, fw1Tree(fw1Operations[:7], fw1Operations[:7])); len(got) != 1 {
		t.Errorf("seven of eight: %v", got)
	}
}
