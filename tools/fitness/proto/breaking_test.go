package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufbuild/protocompile/linker"
)

// writeTree writes name -> source below a fresh directory and compiles it.
func writeTree(t *testing.T, srcs map[string]string) linker.Files {
	t.Helper()
	dir := t.TempDir()
	for name, src := range srcs {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := Compile(dir)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// ruleCount counts violations of one rule.
func ruleCount(vs []Violation, rule string) int {
	n := 0
	for _, v := range vs {
		if v.Rule == rule {
			n++
		}
	}
	return n
}

// ---- NS1: namespace purity ------------------------------------------------------------------

const actThing = `syntax = "proto3";
package activediq.thing.v1;
message Thing { string id = 1; }
enum Colour { COLOUR_UNSPECIFIED = 0; }
`

func TestNS1ImportAndTypeReferenceFail(t *testing.T) {
	cases := map[string]string{
		"a field of an activediq message type": `syntax = "proto3";
package skenzeriq.agent.v1;
import "activediq/thing/v1/thing.proto";
message Status { activediq.thing.v1.Thing thing = 1; }
`,
		"a repeated field of an activediq enum": `syntax = "proto3";
package skenzeriq.agent.v1;
import "activediq/thing/v1/thing.proto";
message Status { repeated activediq.thing.v1.Colour colours = 1; }
`,
		"a map value of an activediq type": `syntax = "proto3";
package skenzeriq.agent.v1;
import "activediq/thing/v1/thing.proto";
message Status { map<string, activediq.thing.v1.Thing> things = 1; }
`,
		"an RPC request type": `syntax = "proto3";
package skenzeriq.agent.v1;
import "activediq/thing/v1/thing.proto";
message Status {}
service Host { rpc GetStatus(activediq.thing.v1.Thing) returns (Status); }
`,
		"an import that is never used": `syntax = "proto3";
package skenzeriq.agent.v1;
import "activediq/thing/v1/thing.proto";
message Status {}
`,
	}
	for name, agent := range cases {
		t.Run(name, func(t *testing.T) {
			files := writeTree(t, map[string]string{
				"activediq/thing/v1/thing.proto": actThing,
				"skenzeriq/agent/v1/agent.proto": agent,
			})
			vs := lintNamespace(files)
			if ruleCount(vs, "NS1") == 0 {
				t.Fatalf("want NS1, got %v", vs)
			}
			if !strings.Contains(rules(Lint(files)), "NS1") {
				t.Fatalf("Lint does not run NS1: %v", Lint(files))
			}
		})
	}
}

func TestNS1PureSkenzeriqAndActivediqImportsPass(t *testing.T) {
	files := writeTree(t, map[string]string{
		"activediq/thing/v1/thing.proto": actThing,
		// The reverse direction is allowed: activediq may use the shared contract.
		"activediq/user/v1/user.proto": `syntax = "proto3";
package activediq.user.v1;
import "skenzeriq/agent/v1/agent.proto";
import "google/protobuf/timestamp.proto";
message U { skenzeriq.agent.v1.Status s = 1; google.protobuf.Timestamp at = 2; }
`,
		"skenzeriq/agent/v1/agent.proto": `syntax = "proto3";
package skenzeriq.agent.v1;
import "google/protobuf/timestamp.proto";
message Status { google.protobuf.Timestamp at = 1; }
`,
	})
	if vs := lintNamespace(files); len(vs) != 0 {
		t.Fatalf("want clean, got %v", vs)
	}
}

// ---- BC: breaking-change check ---------------------------------------------------------------

const bcBase = `syntax = "proto3";
package activediq.bc.v1;
enum Kind { KIND_UNSPECIFIED = 0; KIND_A = 1; KIND_B = 2; reserved 9; reserved "KIND_OLD"; }
message Item {
  reserved 7, 20 to 29;
  reserved "legacy";
  string id = 1;
  int64 size = 2;
  repeated string tags = 3;
  Kind kind = 4;
  optional string note = 5;
  oneof pick { string a = 10; string b = 11; }
}
message Req { string id = 1; }
message Res { Item item = 1; }
message Other { string id = 1; }
service Svc {
  rpc Get(Req) returns (Res);
  rpc Watch(Req) returns (stream Res);
}
`

// checkAgainst records bcBase as the golden and checks mutated against it.
func checkAgainst(t *testing.T, mutated string) ([]Violation, []string) {
	t.Helper()
	gdir := t.TempDir()
	if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": bcBase}), gdir); err != nil {
		t.Fatal(err)
	}
	vs, notes, err := CheckBreaking(writeTree(t, map[string]string{"bc.proto": mutated}), gdir)
	if err != nil {
		t.Fatal(err)
	}
	return vs, notes
}

func TestBreakingChangesFailNamingTheChange(t *testing.T) {
	const withKind = "enum Kind { KIND_UNSPECIFIED = 0; KIND_A = 1; KIND_B = 2; reserved 9; reserved \"KIND_OLD\"; }\n"
	cases := []struct {
		name, rule, want string
		repl             []string // from, to, from, to...
	}{
		{"removed field", "BC2", "field 2 was removed", []string{"  int64 size = 2;\n", "  reserved 2;\n"}},
		{"renumbered field", "BC2", "renumbered: 2 -> 12", []string{"int64 size = 2;", "int64 size = 12;"}},
		{"renamed field", "BC2", "renamed to length", []string{"int64 size = 2;", "int64 length = 2;"}},
		{"field type changed", "BC3", "int64 -> string", []string{"int64 size = 2;", "string size = 2;"}},
		{"field message type changed", "BC3", "enum activediq.bc.v1.Kind -> message activediq.bc.v1.Req", []string{"Kind kind = 4;", "Req kind = 4;"}},
		{"singular to repeated", "BC3", "singular -> repeated", []string{"int64 size = 2;", "repeated int64 size = 2;"}},
		{"repeated to singular", "BC3", "repeated -> singular", []string{"repeated string tags = 3;", "string tags = 3;"}},
		{"explicit presence dropped", "BC3", "optional -> singular", []string{"optional string note = 5;", "string note = 5;"}},
		{"moved into a oneof", "BC3", "oneofs", []string{"repeated string tags = 3;", "oneof t { string tags = 3; }"}},
		{"removed message", "BC1", "message was removed", []string{"message Other { string id = 1; }\n", ""}},
		{"removed enum value", "BC2", "enum value 2 was removed", []string{"KIND_B = 2; ", ""}},
		{"renumbered enum value", "BC2", "renumbered: 2 -> 3", []string{"KIND_B = 2;", "KIND_B = 3;"}},
		{"removed enum", "BC1", "enum was removed", []string{withKind, "", "Kind kind = 4;", "int32 kind = 4;"}},
		{"removed RPC", "BC4", "RPC was removed", []string{"  rpc Get(Req) returns (Res);\n", ""}},
		{"changed request type", "BC4", "request type changed: activediq.bc.v1.Req -> activediq.bc.v1.Other", []string{"rpc Get(Req) returns (Res);", "rpc Get(Other) returns (Res);"}},
		{"changed response type", "BC4", "response type changed", []string{"rpc Get(Req) returns (Res);", "rpc Get(Req) returns (Other);"}},
		{"streaming changed", "BC4", "streaming changed", []string{"rpc Get(Req) returns (Res);", "rpc Get(Req) returns (stream Res);"}},
		{"removed service", "BC1", "service was removed", []string{"service Svc {\n  rpc Get(Req) returns (Res);\n  rpc Watch(Req) returns (stream Res);\n}\n", ""}},
		// The compiler refuses a field on a number the current file reserves, so a reuse reaches the
		// breaking check only together with a dropped reservation: that is the case that matters.
		{"reused reserved number", "BC5", "uses number 7, reserved", []string{"reserved 7, 20 to 29;", "reserved 20 to 29;", "  string id = 1;\n", "  string id = 1;\n  string revived = 7;\n"}},
		{"reused number in a reserved range", "BC5", "uses number 25, reserved", []string{"reserved 7, 20 to 29;", "reserved 7;", "  string id = 1;\n", "  string id = 1;\n  string revived = 25;\n"}},
		{"reused reserved name", "BC5", `reuses the name "legacy"`, []string{"  reserved \"legacy\";\n", "", "  string id = 1;\n", "  string id = 1;\n  string legacy = 30;\n"}},
		{"dropped reservation", "BC5", "reservation of 7 was dropped", []string{"reserved 7, 20 to 29;", "reserved 20 to 29;"}},
		{"narrowed reserved range", "BC5", "reservation of 20 to 29 was dropped", []string{"reserved 7, 20 to 29;", "reserved 7, 20 to 24;"}},
		{"dropped reserved name", "BC5", `name "legacy" was dropped`, []string{"  reserved \"legacy\";\n", ""}},
		{"reused enum reserved number", "BC5", "enum value uses number 9", []string{"reserved 9; reserved \"KIND_OLD\";", "reserved \"KIND_OLD\";", "KIND_B = 2;", "KIND_B = 2; KIND_Z = 9;"}},
		{"reused enum reserved name", "BC5", `reuses the name "KIND_OLD"`, []string{"reserved 9; reserved \"KIND_OLD\";", "reserved 9;", "KIND_B = 2;", "KIND_B = 2; KIND_OLD = 5;"}},
		{"dropped enum reservation", "BC5", "reservation of 9 was dropped", []string{"reserved 9; reserved \"KIND_OLD\";", "reserved \"KIND_OLD\";"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := strings.NewReplacer(c.repl...).Replace(bcBase)
			if src == bcBase {
				t.Fatal("fixture bug: the mutation changed nothing")
			}
			vs, _ := checkAgainst(t, src)
			for _, v := range vs {
				if v.Rule == c.rule && strings.Contains(v.Msg, c.want) {
					return
				}
			}
			t.Fatalf("want [%s] containing %q, got %v", c.rule, c.want, vs)
		})
	}
}

// An addition is allowed, but only once the golden records it: an unrecorded one has no baseline, so
// changing it again would pass BC1-BC5 (ADR-0002 U3).
func TestAdditionsMustBeRecordedAndThenPass(t *testing.T) {
	added := strings.NewReplacer(
		"string id = 1;\n  int64 size", "string id = 1;\n  string extra = 6;\n  int64 size", // a field
		"message Other { string id = 1; }\n", "message Other { string id = 1; }\nmessage Fresh { Kind k = 1; }\nenum Mode { MODE_UNSPECIFIED = 0; }\n", // messages, an enum
		"KIND_B = 2;", "KIND_B = 2; KIND_C = 3;", // an enum value
		"rpc Watch(Req) returns (stream Res);\n}", "rpc Watch(Req) returns (stream Res);\n  rpc List(Req) returns (Res);\n}\nservice Svc2 { rpc Get(Req) returns (Res); }", // an RPC and a service
	).Replace(bcBase)
	if added == bcBase {
		t.Fatal("fixture bug")
	}
	vs, _ := checkAgainst(t, added)
	if len(vs) != ruleCount(vs, "BC7") || len(vs) == 0 {
		t.Fatalf("unrecorded additions must fail BC7 and nothing else, got %v", vs)
	}
	joined := fmt.Sprint(vs)
	for _, want := range []string{"field activediq.bc.v1.Item.extra = 6", "message activediq.bc.v1.Fresh", "enum activediq.bc.v1.Mode", "enum value activediq.bc.v1.Kind.KIND_C = 3", "RPC activediq.bc.v1.Svc.List", "service activediq.bc.v1.Svc2", "-update-golden"} {
		if !strings.Contains(joined, want) {
			t.Errorf("BC7 does not name %q:\n%s", want, joined)
		}
	}
	gdir := t.TempDir()
	files := writeTree(t, map[string]string{"bc.proto": added})
	if _, err := UpdateGolden(files, gdir); err != nil {
		t.Fatal(err)
	}
	if vs, notes, err := CheckBreaking(files, gdir); err != nil || len(vs) != 0 || len(notes) != 0 {
		t.Fatalf("recorded additions must pass: %v %v %v", vs, notes, err)
	}
}

// The two steps of the gap: add, then change what was added. The first step cannot land without its
// golden record, and with the record the second step is a breaking change.
func TestBreakingChangeToAnAdditionFails(t *testing.T) {
	cases := []struct{ name, from, add, change, rule string }{
		{"field", "  string id = 1;\n  int64 size", "  string id = 1;\n  int64 n = 6;\n  int64 size", "  string id = 1;\n  string n = 6;\n  int64 size", "BC3"},
		{"enum value", "KIND_B = 2;", "KIND_B = 2; KIND_C = 3;", "KIND_B = 2; KIND_C = 4;", "BC2"},
		{"RPC", "rpc Watch(Req) returns (stream Res);\n", "rpc Watch(Req) returns (stream Res);\n  rpc List(Req) returns (Res);\n", "rpc Watch(Req) returns (stream Res);\n  rpc List(Other) returns (Res);\n", "BC4"},
		{"message", "message Other { string id = 1; }\n", "message Other { string id = 1; }\nmessage Fresh { string a = 1; }\n", "message Other { string id = 1; }\n", "BC1"},
		{"reservation", "reserved 7, 20 to 29;", "reserved 7, 20 to 29, 40;", "reserved 7, 20 to 29;", "BC5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			step1 := strings.Replace(bcBase, c.from, c.add, 1)
			step2 := strings.Replace(bcBase, c.from, c.change, 1)
			if step1 == bcBase || step1 == step2 {
				t.Fatal("fixture bug")
			}
			vs, _ := checkAgainst(t, step1)
			if ruleCount(vs, "BC7") == 0 {
				t.Fatalf("step 1 without a golden record must fail BC7, got %v", vs)
			}
			gdir := t.TempDir()
			if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": step1}), gdir); err != nil {
				t.Fatal(err)
			}
			vs, _, err := CheckBreaking(writeTree(t, map[string]string{"bc.proto": step2}), gdir)
			if err != nil || ruleCount(vs, c.rule) == 0 {
				t.Fatalf("step 2 must fail %s: %v %v", c.rule, vs, err)
			}
		})
	}
}

// Extensions and explicit JSON names are part of the contract and of the golden.
func TestExtensionsAndJSONNamesAreRecorded(t *testing.T) {
	const base = `syntax = "proto3";
package activediq.ext.v1;
import "google/protobuf/descriptor.proto";
extend google.protobuf.FieldOptions { string tag = 50001; }
message M { string id = 1 [json_name = "ID"]; }
`
	gdir := t.TempDir()
	files := writeTree(t, map[string]string{"e.proto": base})
	if _, err := UpdateGolden(files, gdir); err != nil {
		t.Fatal(err)
	}
	if vs, _, err := CheckBreaking(files, gdir); err != nil || len(vs) != 0 {
		t.Fatalf("unchanged: %v %v", vs, err)
	}
	cases := []struct{ name, from, to, rule, want string }{
		{"removed extension", "extend google.protobuf.FieldOptions { string tag = 50001; }\n", "", "BC1", "extension was removed"},
		{"renumbered extension", "tag = 50001", "tag = 50002", "BC2", "renumbered: 50001 -> 50002"},
		{"retyped extension", "string tag", "int64 tag", "BC3", "string -> int64"},
		{"changed JSON name", `"ID"`, `"Id2"`, "BC3", "JSON name"},
		{"new extension", "string tag = 50001; }", "string tag = 50001; string more = 50003; }", "BC7", "extension activediq.ext.v1.more"},
	}
	for _, c := range cases {
		vs, _, err := CheckBreaking(writeTree(t, map[string]string{"e.proto": strings.Replace(base, c.from, c.to, 1)}), gdir)
		if err != nil || !strings.Contains(fmt.Sprint(vs), c.want) || ruleCount(vs, c.rule) == 0 {
			t.Errorf("%s: want %s %q, got %v %v", c.name, c.rule, c.want, vs, err)
		}
	}
}

func TestUnchangedAndMovedBetweenFilesPass(t *testing.T) {
	gdir := t.TempDir()
	if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": bcBase}), gdir); err != nil {
		t.Fatal(err)
	}
	vs, notes, err := CheckBreaking(writeTree(t, map[string]string{"bc.proto": bcBase}), gdir)
	if err != nil || len(vs) != 0 || len(notes) != 0 {
		t.Fatalf("unchanged: %v %v %v", vs, notes, err)
	}
	// Splitting the file does not change the contract.
	split := strings.Replace(bcBase, "message Other { string id = 1; }\n", "", 1)
	files := writeTree(t, map[string]string{
		"bc.proto":    split,
		"other.proto": "syntax = \"proto3\";\npackage activediq.bc.v1;\nmessage Other { string id = 1; }\n",
	})
	if vs, _, err := CheckBreaking(files, gdir); err != nil || len(vs) != 0 {
		t.Fatalf("moving a message between files must pass: %v %v", vs, err)
	}
}

func TestVersionSuffixChangeIsNotCompared(t *testing.T) {
	gdir := t.TempDir()
	if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": bcBase}), gdir); err != nil {
		t.Fatal(err)
	}
	v2 := strings.Replace(strings.Replace(bcBase, "package activediq.bc.v1;", "package activediq.bc.v2;", 1), "  int64 size = 2;\n", "  reserved 2;\n", 1)
	vs, notes, err := CheckBreaking(writeTree(t, map[string]string{"bc.proto": v2}), gdir)
	if err != nil {
		t.Fatal(err)
	}
	// v1 is not compared with v2 (the suffix changed) but v2 has no baseline until recorded.
	if ruleCount(vs, "BC1")+ruleCount(vs, "BC2") != 0 || ruleCount(vs, "BC6") != 1 {
		t.Fatalf("want only BC6 for the new v2 package, got %v", vs)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "different version suffix") {
		t.Fatalf("want a succession note, got %v", notes)
	}
	// With v1 still in the tree, removing a field from it is still caught.
	both := writeTree(t, map[string]string{
		"bc.proto":  strings.Replace(bcBase, "  int64 size = 2;\n", "  reserved 2;\n", 1),
		"bc2.proto": strings.Replace(bcBase, "package activediq.bc.v1;", "package activediq.bc.v2;", 1),
	})
	vs, _, _ = CheckBreaking(both, gdir)
	if ruleCount(vs, "BC2") != 1 {
		t.Fatalf("v1 must still be compared while it exists: %v", vs)
	}
}

func TestRemovedPackageAndMissingGolden(t *testing.T) {
	gdir := t.TempDir()
	if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": bcBase}), gdir); err != nil {
		t.Fatal(err)
	}
	other := "syntax = \"proto3\";\npackage activediq.zzz.v1;\nmessage M {}\n"
	vs, _, err := CheckBreaking(writeTree(t, map[string]string{"z.proto": other}), gdir)
	if err != nil {
		t.Fatal(err)
	}
	if ruleCount(vs, "BC1") != 1 || ruleCount(vs, "BC6") != 1 {
		t.Fatalf("want BC1 for the vanished package and BC6 for the unrecorded one, got %v", vs)
	}
	if _, _, err := CheckBreaking(writeTree(t, map[string]string{"bc.proto": bcBase}), filepath.Join(gdir, "nope")); err == nil {
		t.Fatal("a missing golden directory must be an error, not a pass")
	}
}

func TestUpdateGoldenPrintsWhatItAccepts(t *testing.T) {
	gdir := t.TempDir()
	if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": bcBase}), gdir); err != nil {
		t.Fatal(err)
	}
	mutated := strings.Replace(bcBase, "  int64 size = 2;\n", "  string extra = 6;\n", 1)
	report, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": mutated}), gdir)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(report, "\n")
	for _, want := range []string{"ACCEPTED BREAKING", "Item.size", "field 2 was removed", "added field activediq.bc.v1.Item.extra = 6"} {
		if !strings.Contains(joined, want) {
			t.Errorf("refresh report lacks %q:\n%s", want, joined)
		}
	}
	// After the refresh the new tree is the baseline.
	if vs, _, err := CheckBreaking(writeTree(t, map[string]string{"bc.proto": mutated}), gdir); err != nil || len(vs) != 0 {
		t.Fatalf("refreshed golden must accept its own tree: %v %v", vs, err)
	}
}

func TestGoldenIsDeterministic(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		if _, err := UpdateGolden(writeTree(t, map[string]string{"bc.proto": bcBase}), d); err != nil {
			t.Fatal(err)
		}
	}
	x, _ := os.ReadFile(filepath.Join(a, "activediq.bc.v1.json"))
	y, _ := os.ReadFile(filepath.Join(b, "activediq.bc.v1.json"))
	if len(x) == 0 || string(x) != string(y) {
		t.Fatal("two refreshes of the same tree differ")
	}
}

// The repository's own contracts hold against their committed golden descriptors, and each
// contract package in the tree has one (a deleted golden fails here and in `make fitness-proto`).
func TestRepositoryAgainstCommittedGolden(t *testing.T) {
	files, err := Compile("../../../proto")
	if err != nil {
		t.Fatal(err)
	}
	vs, _, err := CheckBreaking(files, "golden")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 0 {
		t.Fatalf("proto/ breaks its golden descriptors: %v", vs)
	}
	for _, p := range []string{"skenzeriq.agent.v1", "activediq.connector.v1", "activediq.fleet.v1", "activediq.addc.v1"} {
		if _, err := os.Stat(goldenPath("golden", p)); err != nil {
			t.Errorf("no committed golden for %s: %v", p, err)
		}
	}
}
