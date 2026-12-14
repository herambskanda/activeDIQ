package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes a throw-away repository and returns its root.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for k, v := range files {
		p := filepath.Join(root, filepath.FromSlash(k))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// serverOnly is a tree as main is today: the migration module exists, no parser exists.
func serverOnly() map[string]string {
	return map[string]string{
		"go.mod":                                "module fx\n\ngo 1.22\n",
		"internal/modules/migration/a.go":       "package migration\n\nimport \"strconv\"\n\nvar _ = strconv.Itoa\n",
		".github/workflows/fitness-nightly.yml": "name: n\n",
	}
}

// full is a tree with every part landed and clean.
func full() map[string]string {
	m := serverOnly()
	m["internal/modules/migration/parserhost/host.go"] = "package parserhost\n\nimport (\n\t\"fx/internal/migrationparser/wire\"\n\t\"fx/internal/platform/proc\"\n)\n\nvar _ = wire.Frame{}\n\nvar _ = proc.StartParser\n"
	m["internal/platform/proc/proc.go"] = "package proc\n\nimport \"os/exec\"\n\nfunc StartParser(bin string) *exec.Cmd { return exec.Command(bin, \"--stdio\") }\n"
	m["internal/platform/proc/parser_linux.go"] = "//go:build linux\n\npackage proc\n\nvar cg = []string{\"memory.max\", \"pids.max\", \"cpu.max\", \"cgroup.kill\"}\n"
	m["internal/platform/proc/parser_windows.go"] = "//go:build windows\n\npackage proc\n\nvar jo = []string{\"JOB_OBJECT_LIMIT_PROCESS_MEMORY\", \"JOB_OBJECT_LIMIT_ACTIVE_PROCESS\", \"JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE\"}\n"
	m["internal/migrationparser/wire/wire.go"] = "package wire\n\ntype Frame struct{}\n"
	m["internal/migrationparser/csv/csv.go"] = "package csvp\n\nimport \"encoding/csv\"\n\nvar _ = csv.NewReader\n"
	m["cmd/migration-parser/main.go"] = "package main\n\nimport \"os\"\n\nfunc main() { _ = os.Stdin }\n"
	fz := "package parsers\n\nimport \"testing\"\n\nfunc FuzzParse%s(f *testing.F) {\n\tf.Add([]byte(\"x\"))\n\tf.Fuzz(func(t *testing.T, b []byte) {})\n}\n"
	m["internal/migrationparser/fuzz_test.go"] = strings.Replace(fz, "%s", "CSV", 1) + strings.Replace(strings.TrimPrefix(fz, "package parsers\n\nimport \"testing\"\n"), "%s", "XLSX", 1) + strings.Replace(strings.TrimPrefix(fz, "package parsers\n\nimport \"testing\"\n"), "%s", "HTML", 1)
	m[".github/workflows/fitness-nightly.yml"] = "name: n\njobs:\n  j:\n    steps:\n      - run: make fitness-migration-fuzz-nightly\n"
	m["tools/ci/ci.mk"] = "fitness-migration-fuzz-nightly:\n\tgo run ./tools/fitness/migrationparser -fuzz -nightly\n"
	return m
}

func run(t *testing.T, files map[string]string) (vs, pending []string) {
	t.Helper()
	vs, pending, err := Check(writeTree(t, files))
	if err != nil {
		t.Fatal(err)
	}
	return vs, pending
}

func wantRule(t *testing.T, vs []string, rule string) {
	t.Helper()
	for _, v := range vs {
		if strings.Contains(v, "["+rule+"]") {
			return
		}
	}
	t.Fatalf("want a %s violation, got %q", rule, vs)
}

func TestCleanServerOnlyTreePassesWithPartsPending(t *testing.T) {
	vs, pending := run(t, serverOnly())
	if len(vs) != 0 {
		t.Fatalf("violations: %q", vs)
	}
	got := strings.Join(pending, "\n")
	for _, id := range []string{"MP2", "MP4", "MZ1"} {
		if !strings.Contains(got, id) {
			t.Errorf("%s must be listed pending (not a pass) while the parser does not exist; pending=%q", id, pending)
		}
	}
}

func TestCleanFullTreePasses(t *testing.T) {
	vs, pending := run(t, full())
	if len(vs) != 0 || len(pending) != 0 {
		t.Fatalf("violations %q pending %q", vs, pending)
	}
}

func TestMP1_ServerParsesInProcess(t *testing.T) {
	for _, imp := range []string{"archive/zip", "encoding/csv", "encoding/xml", "compress/gzip", "golang.org/x/net/html", "github.com/xuri/excelize/v2", "fx/internal/migrationparser/csv"} {
		f := serverOnly()
		f["internal/modules/migration/parse.go"] = "package migration\n\nimport _ \"" + imp + "\"\n"
		vs, _ := run(t, f)
		wantRule(t, vs, "MP1")
	}
	f := serverOnly()
	f["internal/other/x.go"] = "package other\n\nimport _ \"github.com/xuri/excelize/v2\"\n"
	vs, _ := run(t, f)
	wantRule(t, vs, "MP1")
}

func TestMP1_WireAndTestsAreAllowed(t *testing.T) {
	f := full()
	f["internal/modules/migration/zip_test.go"] = "package migration\n\nimport _ \"archive/zip\"\n"
	if vs, _ := run(t, f); len(vs) != 0 {
		t.Fatalf("%q", vs)
	}
}

func TestMP2_ParserSandbox(t *testing.T) {
	cases := map[string]string{
		"import net":   "import _ \"net/http\"\n",
		"import exec":  "import _ \"os/exec\"\n",
		"import sql":   "import _ \"database/sql\"\n",
		"os.Create":    "import \"os\"\n\nvar _ = os.Create\n",
		"os.WriteFile": "import \"os\"\n\nvar _ = os.WriteFile\n",
	}
	for name, body := range cases {
		f := full()
		f["internal/migrationparser/csv/bad.go"] = "package csvp\n\n" + body
		vs, _ := run(t, f)
		if len(vs) == 0 {
			t.Errorf("%s: no violation", name)
			continue
		}
		wantRule(t, vs, "MP2")
	}
}

func TestMZ1_WaitsForAFormatParserNotTheSkeleton(t *testing.T) {
	f := full()
	for _, p := range []string{"internal/migrationparser/csv/csv.go", "internal/migrationparser/fuzz_test.go", "tools/ci/ci.mk"} {
		delete(f, p)
	}
	f["internal/migrationparser/serve.go"] = "package migrationparser\n"
	vs, pending := run(t, f)
	if len(vs) != 0 || !strings.Contains(strings.Join(pending, "\n"), "MZ1") {
		t.Fatalf("violations %q, pending %q", vs, pending)
	}
	for path, body := range map[string]string{
		"internal/migrationparser/html/html.go": "package htmlp\n",
		"internal/migrationparser/csv.go":       "package migrationparser\n\nimport _ \"encoding/csv\"\n",
		"cmd/migration-parser/xlsx.go":          "package main\n\nimport _ \"archive/zip\"\n",
	} {
		f[path] = body
		vs, _ = run(t, f)
		wantRule(t, vs, "MZ1")
		delete(f, path)
	}
}

func TestMP2_RepositoryImportsAreTheWireOnly(t *testing.T) {
	for _, imp := range []string{"fx/internal/platform/store", "fx/internal/platform/secret", "fx/internal/modules/migration"} {
		f := full()
		f["internal/migrationparser/csv/bad.go"] = "package csvp\n\nimport _ \"" + imp + "\"\n"
		vs, _ := run(t, f)
		wantRule(t, vs, "MP2")
	}
	f := full()
	f["internal/migrationparser/csv/ok.go"] = "package csvp\n\nimport _ \"fx/internal/migrationparser/wire\"\n"
	f["cmd/migration-parser/ok.go"] = "package main\n\nimport _ \"fx/internal/migrationparser\"\n"
	if vs, _ := run(t, f); len(vs) != 0 {
		t.Fatalf("%q", vs)
	}
}

func TestDotImportsAliasesAndStartProcess(t *testing.T) {
	cases := map[string]struct{ path, body, rule string }{
		"parser dot os":       {"internal/migrationparser/csv/bad.go", "package csvp\n\nimport . \"os\"\n\nvar _ = Create\n", "MP2"},
		"module dot os":       {"internal/modules/migration/bad.go", "package migration\n\nimport . \"os\"\n\nvar _ = Getpid\n", "MP3"},
		"host dot exec":       {"internal/modules/migration/parserhost/bad.go", "package parserhost\n\nimport . \"os/exec\"\n\nvar _ = Command(\"sh\")\n", "MP3"},
		"host aliased shell":  {"internal/modules/migration/parserhost/bad.go", "package parserhost\n\nimport x \"os/exec\"\n\nvar _ = x.Command(\"sh\", \"-c\", \"y\")\n", "MP3"},
		"module StartProcess": {"internal/modules/migration/bad.go", "package migration\n\nimport o \"os\"\n\nvar _ = o.StartProcess\n", "MP3"},
	}
	for name, c := range cases {
		f := full()
		f[c.path] = c.body
		vs, _ := run(t, f)
		if len(vs) == 0 {
			t.Errorf("%s: no violation", name)
			continue
		}
		wantRule(t, vs, c.rule)
	}
}

func TestMP3_ScriptExecutionRoutes(t *testing.T) {
	for _, imp := range []string{"plugin", "text/template", "html/template", "github.com/dop251/goja", "github.com/traefik/yaegi/interp"} {
		f := full()
		f["internal/modules/migration/run.go"] = "package migration\n\nimport _ \"" + imp + "\"\n"
		vs, _ := run(t, f)
		wantRule(t, vs, "MP3")
	}
	f := full()
	f["internal/modules/migration/other.go"] = "package migration\n\nimport _ \"os/exec\"\n"
	vs, _ := run(t, f)
	wantRule(t, vs, "MP3") // os/exec only in platform/proc
	for path, body := range map[string]string{
		"internal/modules/migration/parserhost/sh.go": "package parserhost\n\nimport \"os/exec\"\n",
		"internal/platform/proc/sh.go":                "package proc\n\nimport \"os/exec\"\n\nvar _ = exec.Command(\"sh\", \"-c\", \"x\")\n",
	} {
		f = full()
		f[path] = body
		vs, _ = run(t, f)
		wantRule(t, vs, "MP3")
	}
}

func TestMP3_OnlyTheHostStartsTheParser(t *testing.T) {
	for name, body := range map[string]string{
		"plain":      "import \"fx/internal/platform/proc\"\n\nvar _ = proc.StartParser\n",
		"aliased":    "import p \"fx/internal/platform/proc\"\n\nvar _ = p.StartParser\n",
		"dot import": "import . \"fx/internal/platform/proc\"\n\nvar _ = StartParser\n",
	} {
		f := full()
		f["internal/modules/objects/x.go"] = "package objects\n\n" + body
		vs, _ := run(t, f)
		if len(vs) == 0 {
			t.Errorf("%s: no violation", name)
			continue
		}
		wantRule(t, vs, "MP3")
	}
	f := full()
	f["cmd/server/main.go"] = "package main\n\nimport \"fx/internal/platform/proc\"\n\nvar _ = proc.Stage\n"
	if vs, _ := run(t, f); len(vs) != 0 {
		t.Fatalf("the launcher stage is not a start of the parser: %q", vs)
	}
}

func TestMP4_HostNeedsBothIsolations(t *testing.T) {
	f := full()
	delete(f, "internal/platform/proc/parser_windows.go")
	vs, _ := run(t, f)
	wantRule(t, vs, "MP4")
	f = full()
	f["internal/platform/proc/parser_linux.go"] = "//go:build linux\n\npackage proc\n\n// cgroup memory.max pids.max cpu.max cgroup.kill\n"
	vs, _ = run(t, f)
	wantRule(t, vs, "MP4") // comment-only is not an implementation
	f = full()
	f["internal/platform/proc/parser_windows.go"] = "//go:build windows\n\npackage proc\n\nvar jo = []string{\"JOB_OBJECT_LIMIT_PROCESS_MEMORY\"}\n"
	vs, _ = run(t, f)
	wantRule(t, vs, "MP4") // a limit missing
	f = full()
	f["internal/modules/migration/parserhost/host.go"] = "package parserhost\n"
	vs, _ = run(t, f)
	wantRule(t, vs, "MP4") // the host does not start its parser through proc
}

func TestMZ1_FuzzTargets(t *testing.T) {
	f := full()
	f["internal/migrationparser/fuzz_test.go"] = strings.Replace(f["internal/migrationparser/fuzz_test.go"], "FuzzParseHTML", "FuzzOther", 1)
	vs, _ := run(t, f)
	wantRule(t, vs, "MZ1") // no html target

	f = full()
	f["internal/migrationparser/fuzz_test.go"] = strings.Replace(f["internal/migrationparser/fuzz_test.go"], "f.Add([]byte(\"x\"))\n\tf.Fuzz(func(t *testing.T, b []byte) {})\n}\n\nfunc FuzzParseXLSX", "f.Skip()\n}\n\nfunc FuzzParseXLSX", 1)
	vs, _ = run(t, f)
	wantRule(t, vs, "MZ1") // skipped

	f = full()
	f[".github/workflows/fitness-nightly.yml"] = "name: n\n"
	vs, _ = run(t, f)
	wantRule(t, vs, "MZ1") // not in nightly

	f = full()
	f["tools/ci/ci.mk"] = "fitness-migration-fuzz-nightly:\n\tgo run ./tools/fitness/migrationparser -fuzz -nightly -fuzz-time 1m\n"
	vs, _ = run(t, f)
	wantRule(t, vs, "MZ1") // shorter than 10 minutes
}

const specPath = "knowledge/product/specs/e2-11-migration-importer.md"

func TestMS1_SpecMustNotSayDumpIsDeleted(t *testing.T) {
	f := serverOnly()
	f[specPath] = "## 9. Security\nA dump upload is deleted at job end.\n"
	vs, _ := run(t, f)
	wantRule(t, vs, "MS1")
	f[specPath] = "## 9. Security\nA dump is never stored.\n"
	if vs, _ := run(t, f); len(vs) != 0 {
		t.Fatalf("%q", vs)
	}
}

func TestMS1_RewordedLineFails(t *testing.T) {
	f := serverOnly()
	for _, line := range []string{"Uploaded dumps are deleted when the job ends.", "The dump file is deleted from quarantine at job end."} {
		f[specPath] = "## 9. Security\n" + line + "\n\n## 9a. API\n"
		vs, _ := run(t, f)
		wantRule(t, vs, "MS1")
	}
	f[specPath] = "## 9. Security\nA dump is never stored, so nothing is deleted.\n\n## 9a. API\nA dump is deleted.\n"
	if vs, _ := run(t, f); len(vs) != 0 {
		t.Fatalf("%q", vs)
	}
}
