package client

import (
	"maps"
	"testing"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// productionKindTable is kindTable as the non-test build defines it. A package-level initialiser
// runs before every init(), so write_test.go's fixture row ("user.set") is not in it.
var productionKindTable = maps.Clone(kindTable)

// listedKinds is the closed set of digest keys of connector-contract.md §8.10.1. Adding a kind is a
// deliberate multi-file change (§8.10.2 rule 3); this list is one of the files.
var listedKinds = map[string]bool{
	"ad.object.create": true, "ad.object.update": true, "ad.object.delete": true,
	"ad.object.move": true, "ad.object.rename": true, "ad.object.restore": true,
	"ad.user.resetPassword": true, "ad.user.unlock": true,
	"ad.account.enable": true, "ad.account.disable": true,
}

var validClasses = map[KindClass]bool{
	KindClassNone: true, KindClassMove: true, KindClassResetPassword: true, KindClassUnlock: true, KindClassEnable: true,
}

// closedKindTableViolations returns one message per breach of §8.10.2 rules 1 and 2.
func closedKindTableViolations(table map[string]kindRow) []string {
	var out []string
	owner := map[connectorv1.WriteKind]string{}
	for key, row := range table {
		if !listedKinds[key] {
			out = append(out, "key "+key+" is not one of the ten keys of §8.10.1")
		}
		if row.Kind == connectorv1.WriteKind_WRITE_KIND_UNSPECIFIED {
			out = append(out, "key "+key+" maps to WRITE_KIND_UNSPECIFIED")
		}
		if prev, dup := owner[row.Kind]; dup {
			a, b := prev, key
			if b < a {
				a, b = b, a
			}
			out = append(out, "keys "+a+" and "+b+" share WriteKind "+row.Kind.String())
		}
		owner[row.Kind] = key
		if !validClasses[row.Class] {
			out = append(out, "key "+key+" has no valid TM-D28 class (got \""+string(row.Class)+"\"); use an explicit class or none")
		}
	}
	return out
}

// TestKindTableClosed pins connector-contract.md §8.10.2: the real table holds only listed keys,
// maps them one to one, and classes every row.
func TestKindTableClosed(t *testing.T) {
	for _, v := range closedKindTableViolations(productionKindTable) {
		t.Error(v)
	}
}

// TestKindTableClosedCatchesViolations proves the check fails on each breach (T-1622 criterion 2).
func TestKindTableClosedCatchesViolations(t *testing.T) {
	good := map[string]kindRow{
		"ad.object.create": {Kind: connectorv1.WriteKind(1), Class: KindClassNone},
		"ad.object.move":   {Kind: connectorv1.WriteKind(4), Class: KindClassMove},
	}
	if v := closedKindTableViolations(good); len(v) != 0 {
		t.Fatalf("clean table flagged: %v", v)
	}
	cases := map[string]map[string]kindRow{
		"unlisted key":      {"ad.object.createUser": {Kind: connectorv1.WriteKind(1), Class: KindClassNone}},
		"wrong case key":    {"AD.object.create": {Kind: connectorv1.WriteKind(1), Class: KindClassNone}},
		"shared value":      {"ad.object.create": {Kind: connectorv1.WriteKind(1), Class: KindClassNone}, "ad.object.update": {Kind: connectorv1.WriteKind(1), Class: KindClassNone}},
		"unclassed row":     {"ad.object.create": {Kind: connectorv1.WriteKind(1)}},
		"unknown class":     {"ad.object.create": {Kind: connectorv1.WriteKind(1), Class: "other"}},
		"unspecified value": {"ad.object.create": {Class: KindClassNone}},
	}
	for name, table := range cases {
		if len(closedKindTableViolations(table)) == 0 {
			t.Errorf("%s: want a violation, got none", name)
		}
	}
}
