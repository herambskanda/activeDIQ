// Command packaging is the T-0104 fitness function for the API TLS directory (TM-TB16-T3): the Windows
// ACL script must lock the directory to Administrators and the service identity, the linux-oci prepare
// script must hand it to a non-root uid at mode 0700 (and is run for real), and the Compose fragment must
// run the server as a numeric non-root user with the directory bind-mounted. The Windows behaviour itself
// (a non-administrator is denied) is the lab test packaging/windows/Test-ApiTlsDirAcl.ps1.
//
// It also judges the server MSI (TM-TB16-T1): Server.wxs structurally and, when ADIQ_SERVER_MSI names a
// built MSI, its LaunchCondition and InstallExecuteSequence tables. -require-built-msi (CI and release)
// fails when ADIQ_SERVER_MSI is unset, so the built-table check can never be silently skipped (T-1214).
//
// It also holds two rules of the ServiceNow integration (spec e2-10): itsm_standin_not_shipped (the local
// stand-in is never linked into a binary or named by a release input) and itsm_no_inbound_route.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	require := flag.Bool("require-built-msi", false, "fail unless ADIQ_SERVER_MSI names a built server MSI (CI and release set it)")
	flag.Parse()
	root := "."
	if flag.NArg() > 0 {
		root = flag.Arg(0)
	}
	v := Check(root)
	v = append(v, requireBuiltMsi(*require, os.Getenv("ADIQ_SERVER_MSI"))...)
	v = append(v, productRepoRules(root)...)
	for _, s := range v {
		fmt.Fprintln(os.Stderr, s)
	}
	if len(v) > 0 {
		fmt.Fprintf(os.Stderr, "fitness-packaging: FAIL: %d problem(s)\n", len(v))
		os.Exit(1)
	}
	fmt.Println("fitness-packaging: ok")
}

// productRepoRules runs the ITSM rules that read fixed product-repo paths and fail closed on a missing one;
// they apply only where the root is the product repo (go.mod declares productModule), not to a synthetic tree.
func productRepoRules(root string) []string {
	if !isProductRepo(root) {
		return nil
	}
	return append(checkStandinNotShipped(root), checkNoInboundITSM(root)...)
}

const productModule = "github.com/skenzeriq/activediq"

func isProductRepo(root string) bool {
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "module" {
			return f[1] == productModule
		}
	}
	return false
}

// requireBuiltMsi is the -require-built-msi rule: asked for, but no MSI was named.
func requireBuiltMsi(require bool, msi string) []string {
	if require && msi == "" {
		return []string{"ADIQ_SERVER_MSI is not set: the built-MSI check (LaunchCondition table, LaunchConditions sequenced and unconditioned) did not run. Build packaging/windows/msi/Server.wxs (make build-server-msi) and point ADIQ_SERVER_MSI at it"}
	}
	return nil
}
