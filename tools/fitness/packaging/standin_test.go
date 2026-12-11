package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "github.com/skenzeriq/activediq"

// standinTree is a minimal clean checkout for the stand-in rules; extra adds or replaces files ("" deletes one).
func standinTree(t *testing.T, extra map[string]string) string {
	t.Helper()
	files := map[string]string{
		"cmd/server/main.go":                         "package main\n\nimport _ \"" + mod + "/internal/compose/server\"\n",
		"internal/compose/server/server.go":          "package server\n\nimport _ \"net/http\"\n",
		"tools/snowstandin/main.go":                  "package main\n\nimport _ \"" + mod + "/tools/snowstandin/snowtest\"\n",
		snowtestDir + "/fake.go":                     "package snowtest\n\nimport _ \"net/http\"\n",
		"packaging/linux-oci/Dockerfile.server":      "FROM scratch\nCOPY server /activediq-server\n",
		"tools/release/build.sh":                     "go build ./cmd/agent\n",
		".github/workflows/release.yml":              "run: make build\n",
		"api/openapi/openapi.yaml":                   "openapi: 3.1.0\n",
		"api/openapi/policy.yaml":                    "anonymous:\n  - {method: GET, path: /healthz}\nnonApiRoutes: []\n",
		"api/openapi/modules/itsm.yaml":              "paths:\n  /itsm/connections:\n    get: {operationId: listItsmConnections, x-permission: itsm.view}\n",
		"internal/modules/itsm/connection/c.go":      "package connection\n\nimport \"net/http\"\n\nvar _ = http.MethodGet\n",
		"internal/modules/itsm/connection/c_test.go": "package connection\n\nimport _ \"" + mod + "/tools/snowstandin/snowtest\"\n",
	}
	for k, v := range extra {
		files[k] = v
	}
	root := t.TempDir()
	for name, body := range files {
		if body == "" {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func wantViolation(t *testing.T, name string, got []string, want string) {
	t.Helper()
	if len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), want) {
		t.Errorf("%s: want a violation containing %q, got %v", name, want, got)
	}
}

func Test_itsm_standin_not_shipped(t *testing.T) {
	if v := checkStandinNotShipped(repoRoot(t)); len(v) != 0 {
		t.Fatalf("repository: %v", v)
	}
	if v := checkStandinNotShipped(standinTree(t, nil)); len(v) != 0 {
		t.Fatalf("clean fixture: %v", v)
	}
	imports := func(pkg, dep string) string { return "package " + pkg + "\n\nimport _ \"" + dep + "\"\n" }
	cases := []struct{ name, file, body, want string }{
		{"composition root links the fake", "internal/compose/server/standin.go", imports("server", mod+"/tools/snowstandin/snowtest"), "imports the stand-in"},
		{"binary links the stand-in tool", "cmd/server/standin.go", imports("main", mod+"/tools/snowstandin"), "imports the stand-in"},
		{"adapter links the contract suite", "internal/modules/itsm/a.go", imports("itsm", mod+"/tools/snowstandin/contract"), "imports the stand-in"},
		{"a helper tool links the fake", "tools/helper/h.go", imports("helper", mod+"/tools/snowstandin/snowtest"), "imports the stand-in"},
		{"third-party module", "tools/snowstandin/dep.go", imports("main", "example.com/servicenow"), "third-party"},
		{"third-party module in a test", snowtestDir + "/dep_test.go", imports("snowtest", "example.com/mock"), "third-party"},
		{"image copies it", "packaging/linux-oci/Dockerfile.server", "COPY snowstandin /snowstandin\n", "release input"},
		{"release script builds it", "tools/release/build.sh", "go build ./tools/snowstandin\n", "release input"},
		{"release workflow ships the fake", ".github/workflows/release.yml", "run: cp -r tools/snowstandin/snowtest dist/\n", "release input"},
		{"stand-in moved", "tools/snowstandin/main.go", "", "missing"},
		{"binaries moved", "cmd/server/main.go", "", "missing"},
		{"release workflow moved", ".github/workflows/release.yml", "", "missing"},
		{"unparsable source", "cmd/server/broken.go", "package main\nimport (", "broken.go"},
	}
	for _, c := range cases {
		wantViolation(t, c.name, checkStandinNotShipped(standinTree(t, map[string]string{c.file: c.body})), c.want)
	}
}

func Test_itsm_no_inbound_route(t *testing.T) {
	if v := checkNoInboundITSM(repoRoot(t)); len(v) != 0 {
		t.Fatalf("repository: %v", v)
	}
	if v := checkNoInboundITSM(standinTree(t, nil)); len(v) != 0 {
		t.Fatalf("clean fixture: %v", v)
	}
	// Before the integration is built there is no itsm contract and no module code, so there is nothing to judge.
	unbuilt := map[string]string{
		"api/openapi/modules/itsm.yaml":              "",
		"internal/modules/itsm/connection/c.go":      "",
		"internal/modules/itsm/connection/c_test.go": "",
	}
	if v := checkNoInboundITSM(standinTree(t, unbuilt)); len(v) != 0 {
		t.Fatalf("integration not built yet: %v", v)
	}
	delete(unbuilt, "api/openapi/modules/itsm.yaml")
	wantViolation(t, "contract without its module", checkNoInboundITSM(standinTree(t, unbuilt)), "internal/modules/itsm is missing")
	op := func(path, extra string) string {
		return "paths:\n  " + path + ":\n    post: {operationId: x" + extra + "}\n"
	}
	cases := []struct{ name, file, body, want string }{
		{"anonymous webhook", "api/openapi/modules/itsm.yaml", op("/itsm/hook", ", x-permission: anonymous"), "x-permission"},
		{"no permission", "api/openapi/modules/itsm.yaml", op("/itsm/x", ""), "x-permission"},
		{"another module's permission", "api/openapi/modules/itsm.yaml", op("/x", ", x-permission: authenticated"), "x-permission"},
		{"servicenow path elsewhere", "api/openapi/modules/other.yaml", op("/servicenow/x", ", x-permission: anonymous"), "x-permission"},
		{"inbound path with a permission", "api/openapi/modules/itsm.yaml", op("/itsm/connections/{id}/webhook", ", x-permission: itsm.view"), "inbound"},
		{"anonymous allow-list row", "api/openapi/policy.yaml", "anonymous:\n  - {method: POST, path: /api/v1/itsm/events}\n", "policy.yaml"},
		{"route outside the document", "api/openapi/policy.yaml", "nonApiRoutes:\n  - {method: POST, path: /servicenow}\n", "policy.yaml"},
		{"module mounts a route", "internal/modules/itsm/connection/h.go", "package connection\n\nimport \"net/http\"\n\nfunc f(m *http.ServeMux) { m.HandleFunc(\"/x\", nil) }\n", "route"},
		{"module mounts a handler on a mux value", "internal/modules/itsm/connection/h.go", "package connection\n\nimport \"net/http\"\n\nfunc f(m *http.ServeMux) { m.Handle(\"/x\", nil) }\n", "route"},
		{"module opens a listener", "internal/modules/itsm/poll/l.go", "package poll\n\nimport \"net\"\n\nfunc f() { _, _ = net.Listen(\"tcp\", \":0\") }\n", "route"},
		{"document gone", "api/openapi/openapi.yaml", "", "missing"},
		{"unparsable document", "api/openapi/modules/itsm.yaml", "paths: [\n", "itsm.yaml"},
	}
	for _, c := range cases {
		wantViolation(t, c.name, checkNoInboundITSM(standinTree(t, map[string]string{c.file: c.body})), c.want)
	}
}

func Test_productRepoRules_gate(t *testing.T) {
	bare := t.TempDir()
	if got := productRepoRules(bare); len(got) != 0 {
		t.Fatalf("tree without the product go.mod must skip the ITSM rules, got %v", got)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "go.mod"), []byte("module fs.test\n\ngo 1.27.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := productRepoRules(other); len(got) != 0 {
		t.Fatalf("foreign module must skip the ITSM rules, got %v", got)
	}
	prod := t.TempDir()
	if err := os.WriteFile(filepath.Join(prod, "go.mod"), []byte("module "+mod+"\n\ngo 1.27.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := productRepoRules(prod)
	wantViolation(t, "product root with files missing", got, "itsm_standin_not_shipped")
	wantViolation(t, "product root with files missing", got, "itsm_no_inbound_route")
}
