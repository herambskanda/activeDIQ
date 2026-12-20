// Package policy is the one place that says where each safe primitive lives and which trees are
// product code. The static safe-primitives checks (FF-SP1 to FF-SP3 of
// knowledge/development/architecture/safe-primitives.md §8) and the go/analysis passes in
// tools/analyzers all ask it, so a path moves in one file.
//
// Paths are repository-relative and slash-separated. A pattern is either a directory prefix
// ("internal/platform/proc" also covers its subpackages) or, when it starts with "**/", a path suffix
// that may sit anywhere ("**/export/csv"). The suffix form is for the output encoders (P7), whose root
// is still provisional in safe-primitives §12 (T-0004 fixes roots).
package policy

import (
	"go/ast"
	"go/types"
	"path"
	"strings"
)

// Homes of the primitives (blueprint §1.1 and §7.4).
const (
	Connector   = "internal/connector"                   // the only importer of directory protocol libraries
	Scope       = "internal/connector/ad/scope"          // escape-control named-operation table only (LF-30)
	Psx         = "internal/connector/psx"               // typed PowerShell sidecar client
	LDAPFilter  = "internal/directory/ldapfilter"        // P1
	DN          = "internal/directory/dn"                // P2
	OData       = "internal/directory/odata"             // P8
	GraphSchema = "internal/directory/odata/graphschema" // P8 property declarations
	Graph       = "internal/connector/graph"             // the Microsoft Graph connector
	ADConn      = "internal/connector/ad"                // AD connector: LDAPS dial to domain controllers (TB2, not TB9)
	FleetDial   = "internal/platform/fleet/dial"         // component to server dial, pinned to the installation CA (TB6, not TB9)
	ComposeConn = "internal/compose/connector"           // the connector binary's composition root: wires connector/ad into the tunnel (ADR-0003 rule 7, blueprint §1.1, T-0665)
	Authz       = "internal/platform/authz"              // the authorisation layer: the only minter of SecretReadGrant (T-0313)
	SD          = "internal/directory/sd"                // P6
	Attr        = "internal/directory/attr"              // P3
	Secret      = "internal/platform/secret"             // Secret and secretjson
	Store       = "internal/platform/store"              // data-access package: pgx, set_config, reportsql
	Proc        = "internal/platform/proc"               // native process invocation
	Egress      = "internal/platform/egress"             // the one outbound HTTP client (TM-TB9-T1)
	Pslit       = "internal/platform/pslit"              // PowerShell display literal
	APIHost     = "internal/platform/apihost"            // the single caller of secretjson.Decode
	Modules     = "internal/modules"                     // server feature modules
	AgentMods   = "internal/agentmodules"                // agent feature modules

	// Output encoders (P7). Provisional roots: matched anywhere in the tree.
	Cellsafe  = "**/export/cellsafe"
	ExportCSV = "**/export/csv"
	ExportXLS = "**/export/xlsx"
	ExportPDF = "**/export/pdf"
	Htmlx     = "**/htmlx"
	Httpx     = "**/httpx"
	Msgtpl    = "**/msgtpl"
	Mail      = "**/notify/mail"
	TLSConfig = "**/tlsconfig"
)

// LabBuilds are the Go files compiled only under the `lab` build tag that may reach past a boundary
// production code may not. Each must also be declared in tools/fitness/stack/manifest.json
// exceptions.labBuilds (ADR-0001, T-0792), which a test of the safeprim scanner checks, and must carry
// a `//go:build lab` constraint, which the scanner checks: a file that lost its tag loses the exemption.
var LabBuilds = []string{
	"internal/compose/server/labbootstrap_lab.go", // T-0684: in-process lab AD connector for a booted server
}

// UnitHomes maps each FF-SP4 corpus unit to the home package patterns of its implementation. The
// corpus gate (tools/fitness/corpus) fails when Go code exists in a home but no implementation entry
// in testdata/safe-primitives/implementations.json declares the unit, so an implementation cannot
// exist without running the corpus. sd.read (T-0149) and sd.write (T-0583) live in the sd package.
var UnitHomes = map[string][]string{
	"ldapfilter":      {LDAPFilter},
	"dn":              {DN},
	"odata":           {OData},
	"attr.guid":       {Attr},
	"attr.sid":        {Attr},
	"attr.filetime":   {Attr},
	"attr.gentime":    {Attr},
	"attr.flags":      {Attr},
	"attr.unicodepwd": {Secret, Attr + "/unicodepwd"}, // Secret and secretjson are part of the unit (safe-primitives §8: "incl. Secret, SecureConn"); the codec package joins them when built
	"psx":             {Psx},
	"pslit":           {Pslit},
	"proc":            {Proc},
	"sql":             {Store},
	"cellsafe":        {Cellsafe},
	"csv":             {ExportCSV},
	"xlsx":            {ExportXLS},
	"html":            {Htmlx},
	"mail":            {Mail},
	"pdf":             {ExportPDF},
	"sd.read":         {SD},
	"sd.write":        {SD},
}

// TokenURLSite names one function or method of the Graph connector that is exempt from one
// graph-url-assembly check (FF-SP2, safe-primitives-odata §6). Pkg is the exact package directory,
// Recv the receiver type name ("" for a plain function, which then never matches a method of the
// same name) and Func the function or method name.
type TokenURLSite struct{ Pkg, Recv, Func string }

// GraphTokenURL is the explicit list of token-endpoint sites that may use the URL and form
// encoders because the OAuth token endpoint is not OData. A new one is a reviewed change here.
var GraphTokenURL = []TokenURLSite{
	{Pkg: Graph, Recv: "Client", Func: "bearer"}, // client.go: the client-credentials POST, form body and tokenURL
}

// GraphURLParse is the explicit list of sites that may call url.Parse and friends in the Graph
// connector: the config parses in the constructor and the host-pinned @odata.nextLink parse.
var GraphURLParse = []TokenURLSite{
	{Pkg: Graph, Func: "New"},  // client.go: Authority and GraphBase from configuration
	{Pkg: Graph, Func: "list"}, // request.go: nextLink, checked against the pinned base in get
}

// GraphHTTPSite is the explicit list of sites that may create an outgoing HTTP request in the Graph
// connector: get (host-pinned, bearer-carrying reads) and bearer (the token endpoint). A request made
// anywhere else would skip the host pin.
var GraphHTTPSite = []TokenURLSite{
	{Pkg: Graph, Recv: "Client", Func: "get"},
	{Pkg: Graph, Recv: "Client", Func: "bearer"},
}

func siteListed(sites []TokenURLSite, rel, recv, fn string) bool {
	for _, s := range sites {
		if s.Pkg == path.Clean(rel) && s.Recv == recv && s.Func == fn {
			return true
		}
	}
	return false
}

// IsGraphTokenURL reports whether the function (recv "" ) or method is a listed token-endpoint site.
func IsGraphTokenURL(rel, recv, fn string) bool { return siteListed(GraphTokenURL, rel, recv, fn) }

// IsGraphHTTPSite reports whether the function or method may create an HTTP request in the Graph connector.
func IsGraphHTTPSite(rel, recv, fn string) bool { return siteListed(GraphHTTPSite, rel, recv, fn) }

// IsGraphURLParse reports whether the function or method may parse a URL in the Graph connector.
func IsGraphURLParse(rel, recv, fn string) bool { return siteListed(GraphURLParse, rel, recv, fn) }

// SidecarHost is where the .NET PowerShell SDK may be referenced.
const SidecarHost = "sidecars/pshost"

// Match reports whether the repository-relative directory rel is covered by pattern.
func Match(rel, pattern string) bool {
	rel = path.Clean(strings.TrimSuffix(rel, "/"))
	if suffix, ok := strings.CutPrefix(pattern, "**/"); ok {
		return rel == suffix || strings.HasSuffix(rel, "/"+suffix) ||
			strings.HasPrefix(rel, suffix+"/") || strings.Contains(rel, "/"+suffix+"/")
	}
	return rel == pattern || strings.HasPrefix(rel, pattern+"/")
}

// MatchAny reports whether rel is covered by any pattern.
func MatchAny(rel string, patterns []string) bool {
	for _, p := range patterns {
		if Match(rel, p) {
			return true
		}
	}
	return false
}

// IsToolTier reports tier L: lab and tools. It may build hostile input by hand (safe-primitives §2.1)
// and is never imported by product code.
func IsToolTier(rel string) bool {
	return Match(rel, "tools") || Match(rel, "lab")
}

// IsTest reports a Go test file by name.
func IsTest(file string) bool { return strings.HasSuffix(file, "_test.go") }

// TestSupport lists the packages that exist only to be imported by tests: they start the Docker
// PostgreSQL of the integration suites and run DDL by hand, which product code may not do. They are
// judged like test files, and product code may not import them (FF-SP1 test-support-import). Each is
// named, never matched by a "…test" suffix, so a new one is a reviewed change to this list; TestTestSupportComplete fails for any internal/ package named …test or …fake that is missing here.
var TestSupport = []string{
	"internal/platform/store/storetest",
	"internal/platform/audit/audittest",             // reads and damages the platform audit chain as the database administrator (T-2180)
	"internal/platform/operation/operationtest",     // the Contract kit: fake store, fake directory and an allow-all authoriser; tests only (T-1222)
	"internal/platform/tenant/tenanttest",           // creates tenants and mints tenant IDs for tests; a product import would bypass ADR-0002 rule 5 (T-1222)
	"internal/platform/jobs/jobstest",               // fleet-wide claim lapse: a product import could double-run jobs
	"internal/testlab",                              // lab environment discovery (.lab.env, LDAPS dial to the lab DC); imported by *_test.go and storetest only (T-0800)
	"internal/testlab/harnessdocker",                // docker run/rm/reap of harness Postgres containers, fixed argv (T-0377, T-0800)
	"internal/connector/credential/credentialtest",  // in-memory unsealed Entra keys; a product import bypasses DM-11 sealing (T-1493)
	"internal/connector/labadmin",                   // lab-only LDAP admin that builds hostile DNs by hand in lab tests (T-0800)
	"internal/platform/rbac/rbactest",               // every account reads as active; a product import would undo the disabled-account refusal
	"internal/platform/authz/authztest",             // forges authz.ReadScope; production must never import (T-1679)
	"internal/platform/keys/keystest",               // fake KMS: a product import would run with fake key custody (T-1679)
	"internal/platform/authn/sso/saml/samltest",     // SAML IdP/assertion kit: signs assertions for tests (T-1679)
	"internal/platform/authn/sso/signin/signintest", // sign-in flow kit: bypasses the real identity providers (T-1679)
	"internal/platform/notify/mailtest",             // fake mail transport (T-1679)
	"internal/platform/apihost/apitest",             // API host test harness with test auth (T-1679)
	"internal/platform/apihost/apihosttest",         // builds apihost routes with no handlers for tests; never mounted, a product import would register fake routes (T-1679)
	"internal/platform/corpus/corpustest",           // corpus fixtures for tests (T-1679)
	"internal/platform/module/moduletest",           // module-registry test kit (T-1679)
	"internal/platform/export/pdf/pdftest",          // PDF test helpers (T-1679)
	"internal/directory/search/searchtest",          // fixed cursor key doubles for the search Service; a product import would sign cursors with a known key (T-1182)
	"internal/directory/odata/odatatest",            // fake OData directory server (T-1679)
	"internal/directory/client/clienttest",          // fake directory client (T-1679)
	"internal/directory/connection/connectiontest",  // fake directory connection (T-1679)
	"internal/directory/inventory/invtest",          // exported inventory test kit: starts storetest databases and seeds tenants; tests only (ADR-0013 §4, T-2233)
	"internal/connector/graph/graphtest",            // fake Graph server with its own trust root and test credentials; a product import would ship them (T-1676)
	"internal/connector/ad/adtest",                  // keytab preparation for lab tests outside the connector, which may not import the Kerberos library (T-1464)
	"internal/platform/fleet/fleettest",             // throwaway fleet PKI: test CA, server and component client certificates; a product import would ship test trust roots (T-1465)
	"internal/connector/conformance",                // the provider conformance suite (connector-contract §9): drives lab connectors and reads the lab as administrator; a product import would link lab credentials and a Docker exec (T-1463)
}

// Directory client libraries (ADR-0002 P3, blueprint §2.2 rule 3). This is the one list of import-path
// prefixes that only internal/connector may import: FF-SP1 turns each group into a rule, and the P3
// activation row runs those same rules (safeprim -p3). A new directory, Kerberos or Entra library is
// added here and nowhere else.
var (
	// LDAPLibraries are the LDAP client and its BER codec.
	LDAPLibraries = []string{"github.com/go-ldap/", "github.com/go-asn1-ber/"}
	// KerberosLibraries are the Kerberos, GSSAPI, SSPI and NTLM client libraries: gokrb5 and its fork
	// go-krb5, and the GSSAPI bindings a bind to a domain controller could use instead.
	KerberosLibraries = []string{"github.com/go-krb5/", "github.com/jcmturner/", "github.com/openshift/gssapi", "github.com/golang-auth/go-gssapi", "github.com/alexbrainman/sspi", "github.com/Azure/go-ntlmssp"}
	// GraphLibraries are the Microsoft Graph and Entra client libraries: the Graph SDKs and Kiota, MSAL,
	// azidentity and the oauth2 Microsoft endpoint. golang.org/x/oauth2 itself is generic (OIDC sign-in
	// uses it) and is not listed.
	GraphLibraries = []string{"github.com/microsoftgraph/", "github.com/microsoft/kiota", "github.com/AzureAD/microsoft-authentication-library-for-go", "github.com/Azure/azure-sdk-for-go/sdk/azidentity", "golang.org/x/oauth2/microsoft"}
)

// Directory credentials (ADR-0002 P3, blueprint §7.3). The credential port lives in
// internal/connector/credential. Only code under Connector may name the credential types it declares
// or unseal them.
const (
	CredentialPkg    = "internal/connector/credential"        // declares the credential types and the Source interface
	CredentialSealed = "internal/connector/credential/sealed" // unseals DM-11 rows; the embedded connector only
	CredentialLocal  = "internal/connector/credential/local"  // gMSA, keytab file, OS-protected certificate; both roles
	ComposeServer    = "internal/compose/server"              // wires credential/sealed into the embedded connector as a value
)

// CredentialPassable are the credential-package types that may be named outside Connector: the interface
// the composition roots hand around as a value. Every other exported type the credential packages
// declare is a credential type, and naming one outside Connector fails. A new entry is a reviewed
// change to this list.
var CredentialPassable = []string{"Source"}

// SQLForwarder names one access wrapper whose Exec/Query/QueryRow pass their own SQL parameter to the
// same-named method of the type they hide (FF-SP2 sqlconst). Pkg is the exact package directory, Recv
// the receiver type name.
type SQLForwarder struct{ Pkg, Recv string }

// SQLForwarders is the explicit list of such wrappers. Each is named, so a new one is a reviewed change
// to this list; the callers of the interface the wrapper implements are still judged.
var SQLForwarders = []SQLForwarder{
	{Pkg: Store, Recv: "tx"}, // store.Tx over pgx.Tx
}

// MigrationApplier names a function that executes SQL from the embedded migration files, which are
// repository content (migrations/*.sql, compiled into the binary), with no arguments. It is the one place
// product code runs SQL that is not a constant in Go source, and only through the argument
// IsMigrationScript accepts: any other SQL in the same function is judged like the rest of the product.
type MigrationApplier struct{ Pkg, Func string }

// MigrationAppliers is the explicit list; a second applier is a reviewed change to it.
var MigrationAppliers = []MigrationApplier{
	{Pkg: Store + "/migrate", Func: "apply"},    // the migration runner: a file's body (T-1316)
	{Pkg: Store + "/migrate", Func: "runAfter"}, // the migration runner: a file's "-- after:" statements
}

// IsMigrationScript reports whether arg is, written out as it is, the field `text` of the type `script`
// declared in the migration runner's package. A concatenation, a variable or another type is not.
func IsMigrationScript(info *types.Info, arg ast.Expr) bool {
	sel, ok := ast.Unparen(arg).(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "text" {
		return false
	}
	named, ok := types.Unalias(info.TypeOf(sel.X)).(*types.Named)
	if !ok || named.Obj().Name() != "script" || named.Obj().Pkg() == nil {
		return false
	}
	p := named.Obj().Pkg().Path()
	return p == Store+"/migrate" || strings.HasSuffix(p, "/"+Store+"/migrate")
}

// IsMigrationApplier reports whether the plain function fn declared in package directory rel is listed.
func IsMigrationApplier(rel, fn string) bool {
	for _, a := range MigrationAppliers {
		if a.Pkg == path.Clean(rel) && a.Func == fn {
			return true
		}
	}
	return false
}

// IsSQLForwarder reports whether the receiver type recv declared in package directory rel is listed.
func IsSQLForwarder(rel, recv string) bool {
	for _, f := range SQLForwarders {
		if f.Pkg == path.Clean(rel) && f.Recv == recv {
			return true
		}
	}
	return false
}

// IsTestSupport reports whether the repository-relative directory rel is a test-support package.
func IsTestSupport(rel string) bool { return MatchAny(rel, TestSupport) }

// SQLCHeader is the first line of every sqlc-generated file.
const SQLCHeader = "// Code generated by sqlc. DO NOT EDIT."

// IsSQLCPackageDir reports a generated data-access package: the directory is named sqlcdb
// (blueprint §2). Every file in it must also carry SQLCHeader for the pgx exemption to apply.
func IsSQLCPackageDir(rel string) bool { return path.Base(rel) == "sqlcdb" }

// GeneratedByAPI is the header of the files tools/gen/api emits (ADR-0004).
const GeneratedByAPI = "// Code generated by tools/gen/api; DO NOT EDIT."

// DirOf returns the slash-separated directory of a repository-relative file.
func DirOf(rel string) string {
	d := path.Dir(rel)
	if d == "." {
		return "."
	}
	return d
}

// ModuleRel strips the module path from an import path, giving the repository-relative directory.
// An import path outside the module comes back unchanged with ok false. An empty module means the
// path is already relative (analysistest layouts).
func ModuleRel(importPath, module string) (string, bool) {
	if module == "" {
		return importPath, true
	}
	if importPath == module {
		return ".", true
	}
	if rest, ok := strings.CutPrefix(importPath, module+"/"); ok {
		return rest, true
	}
	return importPath, false
}
