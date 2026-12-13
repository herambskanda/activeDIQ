package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/skenzeriq/activediq/tools/fitness/internal/boundtest"
)

// binding ties an EX rule to the test that proves the behaviour, as in fitness-search: a landed binding fails
// when its test is missing, failed or skipped or a listed subtest did not run; one that is not landed is
// pending, and fails once its test is declared.
type binding struct {
	Check, What, Name, Pkg string
	Subtests               []string
	Landed                 bool
	Owner                  string
}

// pg is the subtest set of a test that runs on every PostgreSQL version, with inner subtests below each.
func pg(inner ...string) []string {
	out := []string{"pg16", "pg18"}
	for _, v := range []string{"pg16", "pg18"} {
		for _, i := range inner {
			out = append(out, v+"/"+i)
		}
	}
	return out
}

const (
	inv = "./internal/directory/inventory"
	mdl = "./internal/modules/directory"
)

var defaultBindings = []binding{
	{Check: "EX2", Name: "Test_explorer_walk_matches_read_oracle", Pkg: inv, Landed: true, Subtests: pg(),
		What: "over random forests and scopes a walk from roots reaches exactly what AuthorizeRead admits, with no duplicate and none missing (EX2)"},
	{Check: "EX3", Name: "TestExplorerSchemasCarryNoDN", Pkg: mdl, Landed: true, What: "no Explorer response schema carries a DN (EX3)"},
	{Check: "EX3", Name: "TestExplorerParametersAreUUIDsAndTypedOnly", Pkg: mdl, Landed: true, What: "path identifiers are uuids (EX3)"},
	{Check: "EX3", Name: "TestExplorerServicePagesLongNamesAndBindsTheCursor", Pkg: mdl, Landed: true, What: "the cursor is sealed and bound, it decodes to no DN (EX3)"},
	{Check: "EX4", Name: "Test_explorer_move_in_flight", Pkg: inv, Landed: true, Subtests: pg(),
		What: "a move between two pages yields no row under the wrong parent and no stale name path (EX4)"},
	{Check: "EX5", Name: "TestExplorerHiddenEqualsMissingInInventory", Pkg: inv, Landed: true, Subtests: pg(),
		What: "a deleted, Entra or unplaced object is not found by GUID (EX5)"},
	{Check: "EX5", Name: "TestExplorerWalkReachesTheAdmittedObjects", Pkg: inv, Landed: true, Subtests: pg(),
		What: "roots and children reach exactly the live admitted objects of the fixed forest (EX5)"},
	{Check: "EX5", Name: "Test_explorer_only_live_AD_rows", Pkg: inv, Landed: true, Subtests: pg("roots", "children", "node", "orphan_not_named_in_path", "orphan_by_guid"),
		What: "no recycled, purged, soft_deleted, out_of_scope or orphan row is returned or becomes a root (EX5)"},
	{Check: "EX6", Name: "Test_CompileTree_work_is_bounded", Pkg: inv, Landed: true, Subtests: pg("H=0", "H=90", "H=110", "H=20000"),
		What: "no Seq Scan, tenant-led indexes and rows examined within W_e for every count of hidden siblings (EX6)"},
	{Check: "EX7", Name: "TestExplorerUnclassifiedIsTier0", Pkg: inv, Landed: true, Subtests: pg(), What: "no classifier result reads as tier0 (EX7)"},
	{Check: "EX7", Name: "TestExplorerTier0IsFalseOnlyForAFreshFalseCorrelation", Pkg: inv, Landed: true, Subtests: pg(),
		What: "only a fresh false classification reads as not tier0 (EX7)"},
	{Check: "EX8", Name: "TestExplorerHiddenEqualsMissing404", Pkg: mdl, Landed: true, What: "the handler answers every miss with one 404 (EX8)"},
	{Check: "EX8", Name: "TestExplorerServiceHiddenMissingAndOtherTenantAreOneAnswer", Pkg: mdl, Landed: true,
		What: "hidden, missing and other-tenant GUIDs are one answer (EX8)"},
	{Check: "EX10", Name: "Test_explorer_hidden_ancestor_never_disclosed", Pkg: inv, Landed: true, Subtests: pg("roots", "node", "path", "children"),
		What: "a hidden ancestor is in no response (EX10, ADR-0011 E3)"},
	{Check: "EX10", Name: "Test_explorer_out_of_scope_child_never_returned", Pkg: inv, Landed: true, Subtests: pg("node", "children", "path"),
		What: "an out-of-scope child is not returned, counted or addressable (EX10, ADR-0011 E3)"},
}

func runBindings(ctx context.Context, o Options, res *Result) error {
	bs, run := o.Bindings, o.Runner
	if bs == nil {
		bs = defaultBindings
	}
	if run == nil {
		run = boundtest.GoTest
	}
	declared, err := boundtest.Declared(o.Root)
	if err != nil {
		return err
	}
	var tests []boundtest.Test
	for _, b := range bs {
		if !b.Landed {
			if pkgs := declared[b.Name]; len(pkgs) > 0 {
				res.Violations = append(res.Violations, Violation{b.Check, "binding-not-landed", strings.Join(pkgs, ", ") + " " + b.Name,
					"the bound test is declared but its binding is not marked Landed in tools/fitness/explorer/bindings.go"})
			}
			res.Pending = append(res.Pending, fmt.Sprintf("%s %s (%s has not landed it): %s", b.Check, b.Name, b.Owner, b.What))
			continue
		}
		tests = append(tests, boundtest.Test{Check: b.Check, What: b.What, Name: b.Name, Pkgs: []string{b.Pkg}, Subtests: b.Subtests})
		res.Ran = append(res.Ran, b.Check+" "+b.Name+" ("+b.Pkg+")")
	}
	fails, err := boundtest.Run(ctx, o.Root, tests, run)
	if err != nil {
		return err
	}
	for _, f := range fails {
		res.Violations = append(res.Violations, Violation{f.Check, f.Kind, f.Where, f.Msg})
	}
	return nil
}
