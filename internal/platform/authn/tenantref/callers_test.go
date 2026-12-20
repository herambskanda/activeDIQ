package tenantref_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const importSuffix = "internal/platform/authn/tenantref"

// permitted lists every non-test FILE that may import tenantref (ADR-0002 rule 5). Each holds text that
// authentication or the runner already put on the principal, the authority context or the transaction.
// Adding a file here is a security review item: the text must never come from a request body, path or
// query (the unauthenticated attestation callback is a registry-listed mint instead).
var permitted = map[string]string{
	"internal/compose/server/authzaudit.go":          "p.Tenant (authenticated principal handed to Authorizer.Allow by the apihost chain)",
	"internal/connector/credential/credential.go":    "authority context set by the runner (job tenant; no argument can name one; security-reviewed in T-1493)",
	"internal/compose/server/console.go":             "p.Tenant (authenticated session)",
	"internal/platform/authn/authn.go":               "p.Tenant (authenticated session principal from apihost.PrincipalFrom; token principals refused)",
	"internal/compose/server/tier0.go":               "authority.TenantFrom (set by the runner)",
	"internal/directory/client/reads_tunnel.go":      "authority context set by the runner",
	"internal/modules/connections/attest_http.go":    "p.Tenant (session principal)",
	"internal/modules/agentfleet/actions.go":         "runner payload tenant, set in Plan from app.tenant_id of the runner transaction (tenantFrom)",
	"internal/modules/compliance/hold.go":            "app.tenant_id of the runner transaction in Plan; payload tenant set in Plan",
	"internal/modules/connections/reconfirm.go":      "runner payload tenant, set in Plan from app.tenant_id",
	"internal/modules/connections/tier0override.go":  "runner payload tenant, set in Plan from app.tenant_id of the runner transaction; handed to the activation hook (M2a-F3 S2)",
	"internal/modules/connections/summary.go":        "p.Tenant (authenticated principal from apihost.PrincipalFrom; count runs inside WithTenant; security-reviewed in T-1923)",
	"internal/modules/directory/handlers.go":         "p.Tenant (authenticated principal from apihost.PrincipalFrom)",
	"internal/modules/directory/explorer.go":         "p.Tenant (authenticated session principal from apihost.PrincipalFrom, in explorerCall(), the only tenant source of the three Explorer handlers; token principals refused, every refusal returns the zero tenant; same rule as search.go; needs security review in M2b-F10)",
	"internal/modules/directory/search.go":           "p.Tenant (authenticated session principal from apihost.PrincipalFrom; security-reviewed in T-1096)",
	"internal/modules/directory/object.go":           "p.Tenant (authenticated session principal from apihost.PrincipalFrom; token principals refused; same rule as search.go; needs security review in M2a-F4 S2)",
	"internal/modules/directory/object_history.go":   "p.Tenant (authenticated session principal from apihost.PrincipalFrom; token principals refused; same rule as object.go; needs security review in M2a-F4 S3)",
	"internal/modules/helpdesk/handlers.go":          "p.Tenant (authenticated console session principal from apihost.PrincipalFrom; tokens refused)",
	"internal/modules/migration/handlers.go":         "p.Tenant (authenticated session principal from apihost.PrincipalFrom, in caller(); token principals refused first, every refusal returns the zero tenant; both handlers resolve the tenant only via caller())",
	"internal/modules/notify/credentials.go":         "runner payload tenant, set in Plan from PlanContext.Tenant (the runner's, never input); SetCredentials seals under it and the row is matched by app.tenant_id (T-1002)",
	"internal/modules/notify/handlers.go":            "p.Tenant (authenticated console session principal from apihost.PrincipalFrom; token principals refused; security-reviewed in T-1003)",
	"internal/modules/workflow/handlers.go":          "p.Tenant (authenticated session principal from apihost.PrincipalFrom, in viewer(); non-session principals refused first, every refusal is Forbidden with the zero tenant; admin permission then checked against that tenant)",
	"internal/modules/workflow/publish.go":           "app.tenant_id of the runner transaction (parseTenant is only fed current_setting('app.tenant_id') in Plan; never request input)",
	"internal/modules/workflow/alerts/mail.go":       "app.tenant_id of the delivery renderer transaction, never the Delivery's own tenant; unparseable fails closed with errRender",
	"internal/modules/workflow/alerts/settings.go":   "tenantID handed in by SetWorkflowAlertSettings from the session tid (viewer(), same tx WithTenant); unparseable fails closed before any holder lookup",
	"internal/modules/reports/handlers.go":           "p.Tenant (authenticated session principal from apihost.PrincipalFrom, in caller(); token principals refused first, every refusal returns the zero tenant; all 10 handlers resolve the tenant only via caller())",
	"internal/modules/reports/schedule/render.go":    "app.tenant_id of the delivery renderer transaction (tenant-scoped tx setting)",
	"internal/platform/audit/read/handlers.go":       "p.Tenant (authenticated principal from apihost.PrincipalFrom; audit-read permission enforced before search)",
	"internal/platform/fleet/fleetsql/enrollment.go": "p.Tenant (authenticated principal) compared to the tid argument",
	"internal/platform/fleet/fleetsql/reenrol.go":    "p.Tenant (authenticated principal) compared to the tid argument",
	"internal/platform/fleet/fleetsql/revoke.go":     "p.Tenant (authenticated principal) compared to the tid argument",
	"internal/platform/fleet/fleetsql/withdraw.go":   "p.Tenant (authenticated principal) compared to the tid argument",
	"internal/platform/notify/syslog/http.go":        "p.Tenant (session principal)",
	"internal/platform/rbac/grants.go":               "app.tenant_id set by store.WithTenant",
	"internal/platform/securityalerts/http.go":       "p.Tenant (authenticated console session principal from apihost.PrincipalFrom; token principals refused, every refusal returns the zero tenant; both handlers resolve it only via caller(); security-reviewed in M2b)",
}

// scanRoots are the trees the T5 fitness check walks (tools/fitness/tenancy/static/run.go); cmd/ may
// import an internal package of the same module, so it must be scanned too.
var scanRoots = []string{"cmd", "internal"}

// allImporters scans every scanRoot that exists under root.
func allImporters(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, top := range scanRoots {
		dir := filepath.Join(root, top)
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		out = append(out, importers(t, root, dir)...)
	}
	sort.Strings(out)
	return out
}

// importers returns the slash-separated, root-relative non-test .go files under dir that import tenantref
// under any name (aliased, dot or blank), matched on the import path rather than on source text.
func importers(t *testing.T, root, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			if path == importSuffix || strings.HasSuffix(path, "/"+importSuffix) {
				rel, _ := filepath.Rel(root, p)
				out = append(out, filepath.ToSlash(rel))
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func unpermitted(files []string) []string {
	var bad []string
	for _, f := range files {
		if strings.HasPrefix(f, "internal/platform/authn/tenantref/") {
			continue
		}
		if _, ok := permitted[f]; !ok {
			bad = append(bad, f)
		}
	}
	return bad
}

func TestOnlyPermittedFilesImportTenantref(t *testing.T) {
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if bad := unpermitted(allImporters(t, root)); len(bad) > 0 {
		t.Fatalf("files import tenantref without being permitted (add with security review): %v", bad)
	}
}

func TestImporterScanCatchesBypasses(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	imp := `"example.com/m/internal/platform/authn/tenantref"`
	write("internal/zzbypass/x.go", "package x\nimport tr "+imp+"\nvar _ = tr.TenantFromText\n")
	write("internal/zzdot/x.go", "package x\nimport . "+imp+"\n")
	write("internal/zzblank/x.go", "package x\nimport _ "+imp+"\n")
	// A new file inside an already permitted package is caught because the pin is per file.
	write("internal/platform/rbac/newfile.go", "package rbac\nimport "+imp+"\nvar _ = tenantref.TenantFromText\n")
	write("internal/platform/rbac/grants.go", "package rbac\nimport "+imp+"\n")
	write("cmd/zzbypass/x.go", "package main\nimport tr "+imp+"\nvar _ = tr.TenantFromText\nfunc main() {}\n")
	write("internal/other/ok.go", "package other\nimport \"fmt\"\nvar _ = fmt.Sprint\n")

	got := unpermitted(allImporters(t, root))
	want := []string{
		"cmd/zzbypass/x.go",
		"internal/platform/rbac/newfile.go",
		"internal/zzblank/x.go",
		"internal/zzbypass/x.go",
		"internal/zzdot/x.go",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}
