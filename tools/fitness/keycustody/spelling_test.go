package main

// M1-F1: every static spelling of the KEK provider setting is reported by FF-KEY-3 [provider-default]. The
// boundary of "static" and the accepted residuals are in keys-custody-design §7, FF-KEY-3 row.

import (
	"fmt"
	"strings"
	"testing"
	"time"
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

const (
	envPath = "packaging/linux-oci/activediq.env"
	ps1Path = "packaging/windows/install.ps1"
	dfPath  = "packaging/linux-oci/Dockerfile.server"
	ymlPath = "packaging/linux-oci/compose.yaml"
)

// utf16Of spells ASCII s in UTF-16, little or big endian, with or without a byte-order mark.
func utf16Of(s string, big, bom bool) string {
	var b []byte
	put := func(lo, hi byte) {
		if big {
			lo, hi = hi, lo
		}
		b = append(b, lo, hi)
	}
	if bom {
		put(0xFF, 0xFE)
	}
	for _, c := range []byte(s) {
		put(c, 0)
	}
	return string(b)
}

// A6: a raw occurrence that was allowed is judged again once every continuation is joined.
func TestSpellingRejudge(t *testing.T) {
	src := "$env:" + spellName + " " + strings.Repeat("`\n", 9) + "= \"passphrase\"\n"
	mustReport(t, ps1Path, map[string]string{ps1Path: src})
	mustReport(t, ps1Path, map[string]string{ps1Path: "$env:" + spellName + " " + strings.Repeat("`\r\n", 12) + "= \"x\"\r\n"})
	t.Run("a read followed by continuations stays clean", func(t *testing.T) {
		mustBeClean(t, map[string]string{ps1Path: "$v = $env:" + spellName + " " + strings.Repeat("`\n", 9) + "\n"})
	})
	t.Run("an allow comment is not re-judged away", func(t *testing.T) {
		mustBeClean(t, map[string]string{ps1Path: "$env:" + spellName + ` = "x" # fitness-allow(FF-KEY-3): T-1 see C:\new` + "\n"})
	})
}

// A7, A8 (T-2586): a shipped file must be plain text the scan can read.
func TestSpellingEncoding(t *testing.T) {
	set := "$env:" + spellName + " = \"passphrase\"\n"
	for _, big := range []bool{false, true} {
		for _, bom := range []bool{false, true} {
			for _, p := range []string{ps1Path, envPath, ".env", "Dockerfile.x", "deploy/prod.env"} {
				mustReport(t, p, map[string]string{p: utf16Of(set, big, bom)})
			}
			mustReport(t, otherWxs, map[string]string{wxsPath: wxsHead + wxsTail, otherWxs: utf16Of("<Wix>"+setKP+wxsTail, big, bom)})
		}
	}
	for _, c := range []struct{ name, path, src string }{
		{"utf-7 declaration", wxsPath, `<?xml version="1.0" encoding="utf-7"?><Wix/>`},
		{"latin1 declaration after a BOM", wxsPath, "\ufeff<?xml version='1.0' encoding='ISO-8859-1'?><Wix/>"},
		{"utf-7 mark", envPath, "+/v8-A=1\n"},
		{"DTD entity in a .wxs", wxsPath, `<!DOCTYPE Wix [<!ENTITY a "x">]><Wix/>`},
		{"DTD in a file with an XML declaration", "packaging/windows/task.txt", `<?xml version="1.0"?><!DOCTYPE t SYSTEM "t.dtd"><t/>`},
		{"entity in a .config", "packaging/windows/app.config", `<!ENTITY a "x">`},
		{"invalid UTF-8", envPath, "A=\xff\n"},
		{"NUL byte", "packaging/windows/icon.ico", "\x00\x00\x01"},
		{"binary in a skipped directory name under packaging/", "packaging/web/logo.bin", "\x00"},
	} {
		t.Run(c.name, func(t *testing.T) { mustReport(t, c.path, map[string]string{c.path: c.src}) })
	}
	t.Run("clean", func(t *testing.T) {
		mustBeClean(t, map[string]string{
			envPath:                          "\ufeffA=1 \u2014 caf\u00e9\n",
			"packaging/linux-oci/index.html": "<!DOCTYPE html><html></html>\n",
			wxsPath:                          `<?xml version="1.0" encoding="UTF-8"?><Wix/>` + "\n",
			otherWxs:                         `<?xml version="1.0" encoding="us-ascii"?><Wix/>` + "\n",
		})
	})
}

// escapes returns every escape notation of §7 for the ASCII byte c.
func escapes(c byte) []string {
	return []string{
		fmt.Sprintf(`\u%04X`, c), fmt.Sprintf(`\u{%x}`, c), fmt.Sprintf("`u{%X}", c), fmt.Sprintf(`\U%08x`, c),
		fmt.Sprintf(`\x%02X`, c), fmt.Sprintf(`\%03o`, c), fmt.Sprintf(`\0%03o`, c),
		fmt.Sprintf(`&#%d;`, c), fmt.Sprintf(`&#x%X;`, c),
	}
}

// A9 (T-2584).
func TestSpellingEscapes(t *testing.T) {
	under := strings.Index(spellName, "_")
	for _, e := range escapes('_') {
		src := spellName[:under] + e + spellName[under+1:]
		t.Run(e, func(t *testing.T) {
			mustReport(t, ymlPath, map[string]string{ymlPath: `"` + src + `": passphrase` + "\n"})
			mustReport(t, wxsPath, map[string]string{wxsPath: `<Wix><Environment Name="` + src + `" Value="passphrase" /></Wix>` + "\n"})
		})
	}
}

// A10 (T-2601): reported at the first physical line.
func TestSpellingContinuations(t *testing.T) {
	head, tail := spellName[:len(spellName)-5], spellName[len(spellName)-5:]
	for _, c := range []struct{ name, path, src string }{
		{"backslash", envPath, "A=1\n" + head + "\\\n" + tail + "=passphrase\n"},
		{"backslash, CRLF and indent", envPath, "A=1\r\n" + head + "\\\r\n    " + tail + "=passphrase\r\n"},
		{"backtick", ps1Path, "$a=1\n$env:" + head + "`\n" + tail + " = 'x'\n"},
		{"caret", "packaging/windows/install.cmd", "@echo off\nsetx " + head + "^\n" + tail + " passphrase\n"},
		{"Docker comment line", dfPath, "FROM x\nENV " + head + "\\\n# note\n\n  # more\n" + tail + "=passphrase\n"},
		{"YAML double-quoted fold", ymlPath, "environment:\n  \"" + head + "\\\n    " + tail + "\": passphrase\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(all(t, tree(t, map[string]string{c.path: c.src})), "\n")
			if want := c.path + ":2 " + spellReported; !strings.Contains(got, want) {
				t.Errorf("want %q, got:\n%s", want, got)
			}
		})
	}
}

// A11: empty splices and dotless / dotted I.
func TestSpellingSplice(t *testing.T) {
	head, tail := spellName[:len(spellName)-5], spellName[len(spellName)-5:]
	for _, s := range []string{`""`, `''`, `\`, "`", "^", `$''`, `$""`, `$()`, "\u200b", "\u00ad", "<![CDATA[]]>"} {
		t.Run(s, func(t *testing.T) {
			mustReport(t, envPath, map[string]string{envPath: head + s + tail + "=passphrase\n"})
		})
	}
	for name, src := range map[string]string{
		"quoted tail":          head + `"` + tail + `"=passphrase`,
		"XML comment":          head + `<!-- x -->` + tail,
		"dotless i":            strings.Replace(spellName, "I", "\u0131", 1) + "=passphrase",
		"dotted I":             strings.Replace(spellName, "I", "\u0130", 1) + "=passphrase",
		"escaped dotless i":    strings.Replace(spellName, "I", `\u0131`, 1) + "=passphrase",
		"lower case, \\r in":   strings.Replace(strings.ToLower(spellName), "r", `\r`, 1) + "=passphrase",
		"lower case, `t in it": strings.Replace(strings.ToLower(spellName), "t", "`t", 1) + "=passphrase",
	} {
		p := envPath
		if name == "XML comment" {
			p, src = wxsPath, "<Wix><X>"+src+"</X></Wix>"
		}
		t.Run(name, func(t *testing.T) { mustReport(t, p, map[string]string{p: src + "\n"}) })
	}
}

// A12: an escape letter or digit just before the name does not make it another name.
func TestSpellingEscapeBefore(t *testing.T) {
	for _, e := range []string{`\n`, `\f`, `\t`, `\0`, `\e`, "`n", "`f", "`0"} {
		t.Run(e, func(t *testing.T) {
			mustReport(t, ps1Path, map[string]string{ps1Path: `"A=1` + e + spellName + `=passphrase" | Set-Content .env` + "\n"})
		})
	}
	t.Run("longer names stay clean", func(t *testing.T) {
		mustBeClean(t, map[string]string{envPath: spellName + "_FILE=x\nX_" + spellName + "=x\nA" + `\x41` + spellName + "=1\n"})
	})
}

// A13: every position of the name, every escape form, every continuation and splice.
func TestSpellingEveryPosition(t *testing.T) {
	for _, name := range []string{spellName, strings.ToLower(spellName)} {
		var srcs []string
		for i := 0; i < len(name); i++ {
			for _, e := range escapes(name[i]) {
				srcs = append(srcs, name[:i]+e+name[i+1:])
			}
			for _, s := range []string{"\\\n", "`\n", "^\n", "\\\n# c\n", `""`, `''`, `\`, "`", "^", `$''`, `$""`, `$()`} {
				srcs = append(srcs, name[:i]+s+name[i:])
			}
		}
		for _, src := range srcs {
			if len(providerViolations(envPath, src+"=passphrase\n", nil)) == 0 {
				t.Errorf("not reported: %q", src)
			}
		}
	}
}

// A14: the WiX required property named by escape or splice anywhere in packaging/.
func TestSpellingEscapedWixProperty(t *testing.T) {
	script := func(s string) string {
		return `<CustomAction Id="c" Script="jscript"><![CDATA[Session.Property("` + s + `") = "passphrase";]]></CustomAction>`
	}
	for _, p := range []string{`\x4BP`, `\u004BP`, `K\u{50}`, `K""P`, "K\\\nP"} {
		for _, c := range []spellCase{
			{"js custom action", map[string]string{wxsPath: wxsHead + wxsTail, "packaging/windows/ca/ca.js": `Session.Property("` + p + `") = "passphrase";` + "\n"}},
			{"CDATA in the same wxs", map[string]string{wxsPath: wxsHead + script(p) + wxsTail}},
			{"CDATA in another wxs", map[string]string{wxsPath: wxsHead + wxsTail, otherWxs: "<Wix>" + script(p) + wxsTail}},
		} {
			t.Run(c.name+" "+p, func(t *testing.T) { mustReport(t, wxsPath, c.files) })
		}
	}
	t.Run("a commented mention and non-ASCII comments stay clean", func(t *testing.T) {
		mustBeClean(t, map[string]string{
			wxsPath:  "<Wix><!-- \u2014 KP: the operator\u2019s \\x4BP choice \u2014 -->" + strings.TrimPrefix(wxsHead, "<Wix>") + wxsTail,
			otherWxs: "<Wix><!-- K\"\"P --></Wix>\n",
		})
	})
}

// A16: no false positive on what the repository ships today.
func TestShippedFilesClean(t *testing.T) {
	vs, err := checkFFKey3("../../..", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.Rule == "provider-default" {
			t.Error(v)
		}
	}
}

// A17: the accepted residuals RS1-RS4 of keys-custody-design §7 (FF-KEY-3 row). Not promised, not built; if one
// of these starts to be reported, update that row.
func TestSpellingAcceptedResiduals(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"RS1 spaced concatenation": {ps1Path: `$n = "` + kekPrefix + `" + "PROVIDER"` + "\n"},
		"RS1 variable expansion":   {envPath: kekPrefix + "${x}=passphrase\n"},
		"RS2 URL escape":           {envPath: strings.ReplaceAll(spellName, "_", "%5F") + "=passphrase\n"},
		"RS3 ref":                  {ps1Path: "Set-Thing ([ref]$env:" + spellName + ")\n"},
		"RS3 fallback reader":      {"packaging/linux-oci/entry.py": `v = os.getenv("` + spellName + `") or "passphrase"` + "\n"},
		"RS3 foreach variable":     {ps1Path: "foreach ($env:" + spellName + " in 'passphrase') {}\n"},
		"RS4 text after a child":   {wxsPath: `<Wix><Property Id="` + spellName + `"><X />passphrase</Property></Wix>` + "\n"},
	} {
		t.Run(name, func(t *testing.T) { mustBeClean(t, files) })
	}
}

// Findings of the feature review and QA.
func TestSpellingReviewFindings(t *testing.T) {
	split := `<CustomAction Id="c" Script="vbscript">Session.Property("K<!--x-->P")="x"</CustomAction>`
	t.Run("property split by a comment in another wxs", func(t *testing.T) {
		mustReport(t, wxsPath, map[string]string{wxsPath: wxsHead + wxsTail, otherWxs: "<Wix>" + split + wxsTail})
	})
	t.Run("property split by a comment in the same wxs", func(t *testing.T) {
		mustReport(t, wxsPath, map[string]string{wxsPath: wxsHead + split + wxsTail})
	})
	t.Run("split name on the line after a trailing backslash", func(t *testing.T) {
		mustReport(t, envPath, map[string]string{envPath: "X=C:\\dir\\\n" + spellName[:len(spellName)-5] + `""` + "VIDER=passphrase\n"})
	})
	ref := "$env:" + spellName
	for name, src := range map[string]string{
		"typed list item":      ref + `, [string]$y = "passphrase", "z"`,
		"indexed list item":    ref + `, $h["k"] = "passphrase", "z"`,
		"list over two lines":  ref + ",\n  $y = \"passphrase\", \"z\"",
		"chained assignment":   `$x = ` + ref + ` = "passphrase"`,
		"list after statement": `$z = 1; ` + ref + `, $y = "passphrase", "z"`,
	} {
		t.Run(name, func(t *testing.T) { mustReport(t, ps1Path, map[string]string{ps1Path: src + "\n"}) })
	}
	t.Run("a default read in a parameter list is not a write", func(t *testing.T) {
		mustBeClean(t, map[string]string{ps1Path: `param($Provider = ` + ref + `, $Dir = "C:\data")` + "\n"})
	})
	// XML resolves character references before the consumer (a Task Scheduler command line) sees the text.
	for _, eq := range []string{"&#61;", "&#32;=", "&#x3D;"} {
		t.Run("escaped assignment in element text "+eq, func(t *testing.T) {
			p := "packaging/windows/task.xml"
			mustReport(t, p, map[string]string{p: "<Task><Exec><Arguments>-Command " + ref + " " + eq + " 'passphrase'</Arguments></Exec></Task>\n"})
		})
	}
	// Cost must grow with the file, not with its square.
	t.Run("many reads and references", func(t *testing.T) {
		start := time.Now()
		providerViolations(ps1Path, strings.Repeat("$v = "+ref+"\n", 4000), nil)
		providerViolations(wxsPath, wxsHead+strings.Repeat(`<Environment Name="`+spellName+`" Value="[KP]" />`, 30)+wxsTail,
			[]packFile{{path: "ca.js", content: strings.Repeat("var a = 1;\n", 20000)}})
		if d := time.Since(start); d > 8*time.Second {
			t.Errorf("took %s", d)
		}
	})
}
