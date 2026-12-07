package main

// M1-F1: every static spelling of the KEK provider setting is reported by FF-KEY-3 [provider-default]. The
// boundary of "static" and the accepted residuals are in keys-custody-design §7, FF-KEY-3 row.

import (
	"strings"
	"testing"
)

const (
	spellName     = kekPrefix + "PROVIDER"
	spellReported = "FF-KEY-3 [provider-default]"
)

type spellCase struct {
	name  string
	files map[string]string
}

// mustReport requires a provider-default violation in the file at path.
func mustReport(t *testing.T, path string, files map[string]string) {
	t.Helper()
	for _, l := range all(t, tree(t, files)) {
		if strings.HasPrefix(l, path+":") && strings.Contains(l, spellReported) {
			return
		}
	}
	t.Errorf("no %s in %s for %q", spellReported, path, files)
}

func mustBeClean(t *testing.T, files map[string]string) {
	t.Helper()
	if got := all(t, tree(t, files)); len(got) != 0 {
		t.Errorf("clean input rejected:\n%s\ninput: %q", strings.Join(got, "\n"), files)
	}
}

const (
	wxsPath  = "packaging/windows/msi/Server.wxs"
	otherWxs = "packaging/windows/msi/Other.wxs"
	// wxsHead/wxsTail is the allowed WiX required-property form around a property called KP.
	wxsHead = `<Wix><Property Id="KP" /><Launch Condition="KP" Message="m" /><Environment Name="` + spellName + `" Value="[KP]" />`
	wxsTail = "</Wix>\n"
	setKP   = `<SetProperty Id="KP" Value="passphrase" Before="LaunchConditions" />`
)

// A1, A2 (T-2587): a comment opener inside CDATA or a processing instruction opens no comment.
func TestSpellingXMLLexing(t *testing.T) {
	hidden := `<![CDATA[ <!-- ]]>` + setKP + `<![CDATA[ --> ]]>`
	for _, c := range []spellCase{
		{"two CDATA sections, same file", map[string]string{wxsPath: wxsHead + hidden + wxsTail}},
		{"two CDATA sections, other file", map[string]string{wxsPath: wxsHead + wxsTail, otherWxs: "<Wix>" + hidden + wxsTail}},
		{"define processing instruction", map[string]string{wxsPath: wxsHead + `<?define X = <!-- ?>` + setKP + `<?define Y = --> ?>` + wxsTail}},
	} {
		t.Run(c.name, func(t *testing.T) { mustReport(t, wxsPath, c.files) })
	}
	t.Run("a real comment after a CDATA section stays inert", func(t *testing.T) {
		mustBeClean(t, map[string]string{wxsPath: wxsHead + `<![CDATA[ x ]]><!-- KP: operator picks -->` + wxsTail})
	})
}

// A3, A4 (T-1765, T-2588): already caught by deny-by-default; pinned here.
func TestSpellingAlreadyCaught(t *testing.T) {
	const helm, cmd, sh, json = "helm.yaml", "packaging/windows/install.cmd", "packaging/linux-oci/run.sh", "packaging/linux-oci/task.json"
	for _, c := range []struct{ name, path, src string }{
		{"k8s name then value", helm, "env:\n  - name: " + spellName + "\n    value: passphrase\n"},
		{"k8s value then name", helm, "env:\n  - value: passphrase\n    name: " + spellName + "\n"},
		{"k8s templated value", helm, "env:\n  - name: " + spellName + "\n    value: {{ .Values.p }}\n"},
		{"k8s empty value key", helm, "env:\n  - name: " + spellName + "\n    value:\n"},
		{"k8s valueFrom", helm, "env:\n  - name: " + spellName + "\n    valueFrom:\n      secretKeyRef: {name: s, key: k}\n"},
		{"flow map", helm, "env: [{name: " + spellName + ", value: passphrase}]\n"},
		{"JSON name then value", json, `{"name": "` + spellName + `", "value": "passphrase"}` + "\n"},
		{"JSON value then name", json, `{"value":"passphrase","name":"` + spellName + `"}` + "\n"},
		{"reg add", cmd, "reg add HKLM\\X /v " + spellName + " /t REG_SZ /d passphrase /f\n"},
		{"XML Name and Value elements", wxsPath, "<Name>" + spellName + "</Name>\n<Value>passphrase</Value>\n"},
		{"YAML quoted pipe", helm, spellName + `: "|"` + "\n"},
		{"YAML quoted fold", helm, spellName + `: '>'` + "\n"},
		{"YAML quoted backslash", helm, spellName + `: "\\"` + "\n"},
		{"JSON quoted pipe", json, `{"` + spellName + `": "|"}` + "\n"},
		{"JSON quoted backslash", json, `{"` + spellName + `": "\\"}` + "\n"},
		{"shell quoted pipe", sh, spellName + `="|"` + "\n"},
		{"shell quoted fold", sh, spellName + `='>'` + "\n"},
		{"shell quoted backslash", sh, spellName + `='\'` + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) { mustReport(t, c.path, map[string]string{c.path: c.src}) })
	}
}

// A5: PowerShell writes that are not a bare "$env:NAME =".
func TestSpellingPowerShellAssign(t *testing.T) {
	const ps = "packaging/windows/install.ps1"
	for _, ref := range []string{"$env:" + spellName, "${env:" + spellName + "}"} {
		for name, src := range map[string]string{
			"null coalescing assign":  ref + ` ??= "passphrase"`,
			"comma list":              ref + `, $y = "passphrase", "z"`,
			"comma list of braced":    ref + `, ${env:Y}, $z.p = 1, 2, 3`,
			"parenthesised list":      `(` + ref + `, $y) = "passphrase", "z"`,
			"block comment":           ref + ` <# c #> = "passphrase"`,
			"multi-line comment":      ref + " <#\n c\n#> = \"passphrase\"",
			"comment then ??=":        ref + ` <# c #> ??= "passphrase"`,
			"parenthesised":           `(` + ref + `) = "passphrase"`,
			"doubly parenthesised":    `((` + ref + `)) = "passphrase"`,
			"parenthesised, operator": `(` + ref + `) += "x"`,
		} {
			t.Run(ref+" "+name, func(t *testing.T) { mustReport(t, ps, map[string]string{ps: src + "\n"}) })
		}
		for name, src := range map[string]string{
			"read into variable":  `$v = ` + ref,
			"compare in brackets": `if ((` + ref + `) -eq "x") { $y = 1 }`,
			"condition":           `if (` + ref + `) { $y = 1 }`,
			"argument list":       `Write-Host ` + ref + `, $y`,
			"trailing comment":    `$v = ` + ref + ` <# = "x" #>`,
		} {
			t.Run(ref+" clean "+name, func(t *testing.T) { mustBeClean(t, map[string]string{ps: src + "\n"}) })
		}
	}
}
