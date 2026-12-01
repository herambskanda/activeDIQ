package main

import (
	"regexp"
	"strings"
)

// FF-KEY-3 [provider-default] is deny-by-default (T-1767). Listing the ways to *set* the KEK provider setting
// (per line, multi-token, k8s, reg add, splats, aliases...) leaves every syntax nobody listed undetected, and
// three tickets in a row patched a new one. So in shipped config (packaging/, Dockerfile*, *.env, helm.yaml)
// every occurrence of the variable name is a violation unless it is one of the allowlisted safe forms below.
// A false positive fails closed: reword, or add a reviewed allow comment.
//
// Allowlist, judged per occurrence of the name (case-insensitive: Windows variable names are):
//  1. a line carrying `fitness-allow(FF-KEY-3): T-<id>` (a reviewed exception; the ticket id is the review);
//  2. an empty value (NAME=, NAME: "", "NAME": "") or only the required form ${VAR:?msg} / ${VAR?msg};
//  3. a compose pass-through `- NAME` or a Dockerfile `ARG NAME` with no value;
//  4. a read: ${NAME:?msg}, ${NAME?msg}, ${NAME:-} (empty default), GetEnvironmentVariable("NAME"[, scope]),
//     os.getenv/os.environ.get/LookupEnv("NAME") with no default, Test-Path Env:NAME, or $env:NAME not on the
//     left of an assignment;
//  5. an XML element naming it with no Value, an empty Value, or the WiX form Value="[PROP]" where the file
//     declares <Property Id="PROP"> without a Value and a <Launch Condition> that requires PROP (the WiX
//     counterpart of ${VAR:?msg}: the operator must choose).
var (
	providerName = regexp.MustCompile(`(?i)` + kekPrefix + `PROVIDER`)
	identChar    = regexp.MustCompile(`[A-Za-z0-9_]`)
	allowMarker  = regexp.MustCompile(`fitness-allow\(FF-KEY-3\):\s*T-\d+`)

	requiredForm = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*:?\?[^}]*\}`)
	assignSep    = regexp.MustCompile(`^["']?\s*[=:]\s*`)
	// valueEnd ends one assigned value: end of line, another statement, a closing brace or a comment.
	valueEnd    = `\s*(?:$|[;,}#]|&&|\|\|)`
	emptyAssign = regexp.MustCompile(`^(?:""|'')?` + valueEnd)
	reqAssign   = regexp.MustCompile(`^["']?` + requiredForm.String() + `["']?` + valueEnd)
	passThrough = regexp.MustCompile(`(?i)^\s*(?:-\s+|ARG\s+)["']?` + kekPrefix + `PROVIDER["']?\s*(?:#.*)?$`)

	shellRead = regexp.MustCompile(`^(?::?\?[^}]*|:-)\}`)
	callPre   = regexp.MustCompile(`(?i)(?:\b(?:os\.getenv|getenv|os\.environ\.get|os\.LookupEnv|LookupEnv)|\bGetEnvironmentVariable)\(\s*["']$`)
	getEnvPre = regexp.MustCompile(`(?i)\bGetEnvironmentVariable\(\s*["']$`)
	callPost  = regexp.MustCompile(`^["']\s*\)`)
	scopePost = regexp.MustCompile(`(?i)^["']\s*,\s*(?:["']?(?:Machine|User|Process)["']?|\[(?:System\.)?EnvironmentVariableTarget\]::\w+)\s*\)`)
	testPath  = regexp.MustCompile(`(?i)\bTest-Path\s+(?:-(?:Literal)?Path\s+)?["']?Env:\\?$`)
	psEnvPre  = regexp.MustCompile(`(?i)\$env:$`)
	psEnvBr   = regexp.MustCompile(`(?i)\$\{env:$`)
	psAssign  = regexp.MustCompile(`^\s*(?:[+\-*/%]?=)`)
	setNull   = regexp.MustCompile(`(?i)\bSetEnvironmentVariable\(\s*["']$`)
	setNullP  = regexp.MustCompile(`(?i)^["']\s*,\s*(?:\$null|""|'')\s*[,)]`)

	xmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	xmlElement = regexp.MustCompile(`(?s)<[A-Za-z][\w:.-]*((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*/?>`)
	xmlAttr    = regexp.MustCompile(`([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	propRef    = regexp.MustCompile(`^\[([A-Za-z_][A-Za-z0-9_.]*)\]$`)
	wixDefine  = regexp.MustCompile(`(?s)<\?define\b.*?\?>`)
	nameAttrs  = map[string]bool{"name": true, "key": true, "id": true, "variable": true}
	valueAttrs = map[string]bool{"value": true, "default": true, "defaultvalue": true, "data": true, "text": true, "content": true}
)

type xmlAttrVal struct {
	name, val string
	lo, hi    int // byte range of the value in the document
}

type xmlTag struct {
	lo, hi int
	attrs  []xmlAttrVal
}

// parseXML blanks XML comments (newlines kept so offsets and lines stay true) and returns the start tags with
// their attributes. Elements whose attributes do not parse (unquoted values) are not valid XML for WiX either.
func parseXML(src string) (string, []xmlTag) {
	blank := xmlComment.ReplaceAllStringFunc(src, func(c string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' {
				return r
			}
			return ' '
		}, c)
	})
	var tags []xmlTag
	for _, m := range xmlElement.FindAllStringSubmatchIndex(blank, -1) {
		t := xmlTag{lo: m[0], hi: m[1]}
		for _, a := range xmlAttr.FindAllStringSubmatchIndex(blank[m[2]:m[3]], -1) {
			at := blank[m[2]:m[3]]
			lo, hi := a[4], a[5]
			if lo < 0 {
				lo, hi = a[6], a[7]
			}
			t.attrs = append(t.attrs, xmlAttrVal{strings.ToLower(at[a[2]:a[3]]), at[lo:hi], m[2] + lo, m[2] + hi})
		}
		tags = append(tags, t)
	}
	return blank, tags
}

// providerViolations returns the 1-based lines of every occurrence of the provider variable's name in src that
// is not on the allowlist. wixOthers holds the other WiX sources (*.wxs, *.wxi) under packaging/: the WiX
// required-property form also needs that none of them assigns the property.
func providerViolations(src string, wixOthers []string) []int {
	// Comments are blanked for tag-finding but their text is still scanned for occurrences: a comment naming
	// the variable is judged like any other line.
	blank, tags := parseXML(src)
	w := &wixCtx{others: wixOthers}
	var lines []int
	seen := map[int]bool{}
	for _, loc := range providerName.FindAllStringIndex(src, -1) {
		i, j := loc[0], loc[1]
		if i > 0 && identChar.MatchString(src[i-1:i]) || j < len(src) && identChar.MatchString(src[j:j+1]) {
			continue // a different name that merely contains this one (…_PROVIDER_FILE)
		}
		ls := strings.LastIndex(src[:i], "\n") + 1
		le := len(src)
		if k := strings.Index(src[j:], "\n"); k >= 0 {
			le = j + k
		}
		if occurrenceAllowed(src, blank, tags, w, i, j, ls, le) {
			continue
		}
		if n := 1 + strings.Count(src[:i], "\n"); !seen[n] {
			seen[n] = true
			lines = append(lines, n)
		}
	}
	return lines
}

func occurrenceAllowed(src, blank string, tags []xmlTag, w *wixCtx, i, j, ls, le int) bool {
	line, pre, post := src[ls:le], src[ls:i], src[j:le]
	if allowMarker.MatchString(line) {
		return true
	}
	// Inside an XML start tag the tag, not the line, is judged.
	for _, t := range tags {
		if i >= t.lo && j <= t.hi {
			return tagAllowed(blank, tags, w, t, i, j)
		}
	}
	if passThrough.MatchString(line) {
		return true
	}
	if strings.HasSuffix(pre, "${") && shellRead.MatchString(post) {
		return true
	}
	post = joinContinued(src, le, post)
	if a := assignSep.FindString(post); a != "" {
		v := post[len(a):]
		// An unquoted empty value is only explicit for NAME= with no continuation. After ':' (YAML, JSON) the
		// value can be a block scalar or nested value on the next line, so require a quoted empty ("" or '').
		if strings.TrimSpace(v) == "" || strings.HasPrefix(strings.TrimSpace(v), "#") {
			if strings.Contains(a, "=") && !strings.ContainsAny(a, ":") && !continues(post) {
				return true
			}
			// `NAME: # comment` is not allowed: whether a YAML value continues on a later line depends on flow and
			// quoting context that a line scanner cannot decide (T-1767: every heuristic for it was bypassed). It
			// fails closed; write `NAME: ""`.
			return false
		}
		if emptyAssign.MatchString(v) || reqAssign.MatchString(v) {
			return true
		}
		return false
	}
	switch {
	case callPre.MatchString(pre) && callPost.MatchString(post):
		return true
	case getEnvPre.MatchString(pre) && scopePost.MatchString(post):
		return true
	case setNull.MatchString(pre) && setNullP.MatchString(post):
		return true
	case testPath.MatchString(pre):
		return true
	case psEnvPre.MatchString(pre):
		return !psAssign.MatchString(psNext(src, le, post))
	case psEnvBr.MatchString(pre) && strings.HasPrefix(post, "}"):
		return !psAssign.MatchString(psNext(src, le, post[1:]))
	}
	return false
}

// continues is true when a line ends in a continuation (backtick or backslash): its value is on the next line.
func continues(s string) bool {
	t := strings.TrimRight(s, " \t\r")
	return strings.HasSuffix(t, "`") || strings.HasSuffix(t, "\\")
}

func nextLine(src string, le int) (string, int) {
	if le >= len(src) {
		return "", len(src)
	}
	s := le + 1
	e := len(src)
	if k := strings.Index(src[s:], "\n"); k >= 0 {
		e = s + k
	}
	return src[s:e], e
}

// joinContinued appends the following line(s) to a post-name remainder that ends in a backtick continuation, so
// a call or assignment split across lines is judged whole.
func joinContinued(src string, le int, post string) string {
	for n := 0; n < 8 && strings.HasSuffix(strings.TrimRight(post, " \t\r"), "`"); n++ {
		var next string
		next, le = nextLine(src, le)
		post = strings.TrimSuffix(strings.TrimRight(post, " \t\r"), "`") + " " + next
	}
	return post
}

// psNext additionally pulls in the next line when nothing follows $env:NAME, so '$env:NAME' newline '= "x"' is
// judged as an assignment.
func psNext(src string, le int, post string) string {
	if strings.TrimSpace(post) == "" {
		next, _ := nextLine(src, le)
		return post + " " + next
	}
	return post
}

// tagAllowed judges an occurrence inside an XML start tag: it must be the whole value of a name-like attribute
// (Name, Key, Id, Variable), and the element must carry no non-empty value attribute, except the WiX required
// property form.
func tagAllowed(blank string, tags []xmlTag, w *wixCtx, t xmlTag, i, j int) bool {
	named := false
	for _, a := range t.attrs {
		if nameAttrs[a.name] && a.lo == i && a.hi == j {
			named = true
		}
	}
	if !named {
		return false
	}
	// A start tag that is not self-closing can carry its value as text content: <Property Id="NAME">x</Property>.
	if tagText(blank, t) {
		return false
	}
	for _, a := range t.attrs {
		if !valueAttrs[a.name] || strings.TrimSpace(a.val) == "" {
			continue
		}
		m := propRef.FindStringSubmatch(a.val)
		if m == nil || !wixRequires(blank, tags, w, m[1]) {
			return false
		}
	}
	return true
}

// tagText is true when the element opened by t has non-empty text content (or a CDATA section) before the next
// tag. Self-closing elements have none.
func tagText(blank string, t xmlTag) bool {
	if strings.HasSuffix(blank[t.lo:t.hi], "/>") {
		return false
	}
	rest := blank[t.hi:]
	if k := strings.Index(rest, "<"); k >= 0 {
		if strings.HasPrefix(rest[k:], "<![CDATA[") {
			return true
		}
		rest = rest[:k]
	}
	return strings.TrimSpace(rest) != ""
}

// elemName is the lower-cased element name of start tag t, namespace prefix included (wix:Property).
func elemName(blank string, t xmlTag) string {
	el := strings.ToLower(strings.TrimPrefix(strings.Fields(blank[t.lo:t.hi])[0], "<"))
	return strings.TrimSuffix(strings.TrimSuffix(el, "/>"), ">")
}

// wixCtx carries the other WiX sources under packaging/, parsed once on first use.
type wixCtx struct {
	others []string
	parsed []wixDoc
	done   bool
}

type wixDoc struct {
	raw, blank string
	tags       []xmlTag
}

func (w *wixCtx) docs() []wixDoc {
	if !w.done {
		for _, o := range w.others {
			b, t := parseXML(o)
			w.parsed = append(w.parsed, wixDoc{o, b, t})
		}
		w.done = true
	}
	return w.parsed
}

// unresolvable is true for an attribute value WiX would rewrite before use (an XML character or entity
// reference, a preprocessor $(var.X) / !(bind.X) expression), so the raw text cannot be compared statically.
func unresolvable(v string) bool {
	return strings.Contains(v, "&") || strings.Contains(v, "$(") || strings.Contains(v, "!(")
}

// wixPreprocessed is true when a WiX source pulls in other text (<?include ?>) or defines a preprocessor
// variable whose text names prop: what WiX compiles is then not what we scanned.
func wixPreprocessed(blank, prop string) bool {
	if strings.Contains(blank, "<?include") {
		return true
	}
	for _, d := range wixDefine.FindAllString(blank, -1) {
		if strings.Contains(strings.ToLower(d), strings.ToLower(prop)) {
			return true
		}
	}
	return false
}

// wixRequires is true when the document declares <Property Id="prop"> once, without a Value, has a <Launch
// Condition="…"> that needs prop (not negated), and nothing can give prop a default (T-1767, deny by default):
//   - in this document, no element other than that declaration carries Id= or Property= prop (SetProperty,
//     CustomAction, Publish, RadioButtonGroup, ComboBox, … without listing them; MSI names are case-sensitive);
//   - in every other WiX source under packaging/ (a UI fragment of the same MSI), no element at all does;
//   - no Id= or Property= value anywhere is unresolvable (&#75;P, $(var.P), !(bind.P));
//   - no WiX source uses <?include ?> or a <?define ?> that names prop.
func wixRequires(blank string, tags []xmlTag, w *wixCtx, prop string) bool {
	if wixPreprocessed(blank, prop) {
		return false
	}
	for _, d := range w.docs() {
		if wixPreprocessed(d.blank, prop) {
			return false
		}
		for _, t := range d.tags {
			for _, a := range t.attrs {
				if (a.name == "id" || a.name == "property") && (a.val == prop || unresolvable(a.val)) {
					return false
				}
			}
		}
	}
	declared, required := false, false
	word := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(prop) + `\b`)
	negated := regexp.MustCompile(`(?i)\bNOT\s*\(?\s*` + regexp.QuoteMeta(prop) + `\b`)
	for _, t := range tags {
		el := elemName(blank, t)
		for _, a := range t.attrs {
			if a.name != "id" && a.name != "property" {
				continue
			}
			if unresolvable(a.val) || a.val == prop && el != "property" && !strings.HasSuffix(el, ":property") {
				return false
			}
		}
		switch {
		case el == "property" || strings.HasSuffix(el, ":property"):
			id, hasVal := "", false
			for _, a := range t.attrs {
				if a.name == "id" {
					id = a.val
				}
				if a.name == "value" {
					hasVal = true
				}
			}
			if tagText(blank, t) {
				hasVal = true
			}
			if id == prop {
				if hasVal || declared {
					return false // a default, or a second declaration: fail closed
				}
				declared = true
			}
		case el == "launch" || strings.HasSuffix(el, ":launch"):
			for _, a := range t.attrs {
				if a.name == "condition" {
					c := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`).Replace(a.val)
					if word.MatchString(c) && !negated.MatchString(c) {
						required = true
					}
				}
			}
		}
	}
	return declared && required
}
