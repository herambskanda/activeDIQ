package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// PV holds what the production sock-puppet check (ADR-0005 rule 8) rests on:
//   - the server wires it;
//   - rule 8 (c) is false by construction: accounts are created and bound only by the listed files;
//   - every directory write kind has been judged against the write history of (d) and (e).
const checkProvenance = "PV"

// provCallers are the files that may create or bind a console account. A new one must record its
// creator, or the sock-puppet check cannot tie it (erratum of rule 8).
var provCallers = []struct {
	call  *regexp.Regexp
	files []string
}{
	{regexp.MustCompile(`\bCreateIn\(ctx`), []string{"internal/platform/authn/accounts.go",
		"internal/compose/server/firstrun.go", "internal/compose/server/localaccount.go"}},
	{regexp.MustCompile(`[Aa]ccounts\.(Create|Bind)\(`), []string{"internal/platform/authn/sso/signin/signin.go"}},
}

// provKinds are the write kinds whose credential, sign-in binding and member attributes the history
// query (internal/platform/operation/history.go) is known to match. Before adding one, check its
// attribute names against the History*Attrs lists.
var provKinds = []string{
	"ad.object.create", "ad.object.update", "ad.object.delete", "ad.object.move", "ad.object.restore",
	"ad.group.addMember", "ad.group.removeMember",
	"ad.user.resetPassword", "ad.user.unlock", "ad.account.enable", "ad.account.disable", "ad.computer.resetAccount",
}

var (
	provKindFiles = []string{"internal/directory/writechange/writechange.go", "internal/directory/accountkind/accountkind.go"}
	provKindRe    = regexp.MustCompile(`\bKey\w*\s*=\s*"([^"]+)"`)
	provWiredRe   = regexp.MustCompile(`(?m)^\s*cfg\.Provenance = newProvenance\(`)
)

// CheckProvenance runs PV on the repository at root.
func CheckProvenance(root string) ([]Violation, error) {
	// PV judges the real repository. A root with no composition root or no directory layer is a proof
	// fixture for another check; the real repository always has both, so nothing real is skipped.
	for _, dir := range []string{"internal/compose/server", "internal/directory"} {
		if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(dir))); err != nil || !st.IsDir() {
			return nil, nil
		}
	}
	var out []Violation
	wired := false
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		wired = wired || strings.HasPrefix(rel, "internal/compose/server/") && provWiredRe.Match(src)
		for i, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") || strings.HasPrefix(line, "func ") {
				continue
			}
			for _, c := range provCallers {
				if c.call.MatchString(line) && !slices.Contains(c.files, rel) {
					out = append(out, Violation{Check: checkProvenance, Pos: fmt.Sprintf("%s:%d", rel, i+1),
						Msg: "creates or binds an account outside the allow-list of the sock-puppet check"})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !wired {
		out = append(out, Violation{Check: checkProvenance, Pos: "internal/compose/server/operation.go",
			Msg: "operation.Config.Provenance is not wired: every approve and reject is refused"})
	}
	for _, file := range provKindFiles {
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			return nil, err
		}
		for _, m := range provKindRe.FindAllStringSubmatch(string(src), -1) {
			if !slices.Contains(provKinds, m[1]) {
				out = append(out, Violation{Check: checkProvenance, Pos: file,
					Msg: "write kind " + m[1] + " is not judged against the write history of the sock-puppet check"})
			}
		}
	}
	return out, nil
}
