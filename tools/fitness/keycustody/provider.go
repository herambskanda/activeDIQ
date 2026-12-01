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

// providerViolations returns the 1-based lines of every occurrence of the provider variable's name that is not
// on the allowlist.
func providerViolations(src string) []int {
	// Comments are blanked for tag-finding (newlines kept so offsets and lines stay true) but their text is
	// still scanned for occurrences: a comment naming the variable is judged like any other line.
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
		if occurrenceAllowed(src, blank, tags, i, j, ls, le) {
			continue
		}
		if n := 1 + strings.Count(src[:i], "\n"); !seen[n] {
			seen[n] = true
			lines = append(lines, n)
		}
	}
	return lines
}

func occurrenceAllowed(src, blank string, tags []xmlTag, i, j, ls, le int) bool {
	line, pre, post := src[ls:le], src[ls:i], src[j:le]
	if allowMarker.MatchString(line) {
		return true
	}
	// Inside an XML start tag the tag, not the line, is judged.
	for _, t := range tags {
		if i >= t.lo && j <= t.hi {
			return tagAllowed(blank, tags, t, i, j)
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
			// `NAME: # comment` is empty only when the value cannot continue below: the next content line
			// must not be indented deeper (a nested or block scalar value) or be a same-indent `- ` item.
			// Indentation means nothing inside a flow collection ({...} or [...]), so only block context qualifies.
			return strings.Contains(a, ":") && strings.HasPrefix(strings.TrimSpace(v), "#") && yamlBlockContext(src, i) &&
				yamlEndsHere(src, ls, le)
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

// yamlBlockContext is true when offset i is outside every YAML flow collection: no '{' or '[' opened before it
// is still open. Quoted scalars and comments are skipped. It fails closed: a stray '{' or '[' in a plain or
// block scalar counts as open, a stray '}' or ']' never takes the depth below zero, and offset i inside a
// quoted scalar (other than a quoted key that starts right before i) is not block context.
func yamlBlockContext(src string, i int) bool {
	depth := 0
	start := func(k int) bool { // a quote or '#' starts a scalar or comment only after a separator
		if k == 0 {
			return true
		}
		return strings.ContainsRune(" \t\r\n{[,:", rune(src[k-1]))
	}
	for k := 0; k < i; k++ {
		switch c := src[k]; {
		case c == '#' && (k == 0 || strings.ContainsRune(" \t\r\n", rune(src[k-1]))):
			for k < i && src[k] != '\n' {
				k++
			}
		case (c == '"' || c == '\'') && start(k):
			if k == i-1 {
				return depth == 0 // the quoted key itself
			}
			for k++; ; k++ {
				if k >= i {
					return false // offset i is inside a quoted scalar
				}
				if c == '"' && src[k] == '\\' {
					k++
					continue
				}
				if src[k] == c {
					if c == '\'' && k+1 < len(src) && src[k+1] == '\'' {
						k++
						continue
					}
					break
				}
			}
		case c == '{' || c == '[':
			depth++
		case (c == '}' || c == ']') && depth > 0:
			depth--
		}
	}
	return depth == 0
}

// yamlEndsHere is true when the next content line after the line [ls,le) is a sibling or a parent, so the
// key on that line has no value below it. End of file counts as ending.
func yamlEndsHere(src string, ls, le int) bool {
	indent := func(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }
	own := indent(src[ls:le])
	for {
		var next string
		next, le = nextLine(src, le)
		t := strings.TrimSpace(next)
		if t != "" && !strings.HasPrefix(t, "#") {
			n := indent(next)
			return n < own || (n == own && !strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "|") && !strings.HasPrefix(t, ">"))
		}
		if le >= len(src) {
			return true
		}
	}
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
func tagAllowed(blank string, tags []xmlTag, t xmlTag, i, j int) bool {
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
		if m == nil || !wixRequires(blank, tags, m[1]) {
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

// wixRequires is true when the document declares <Property Id="prop"> without a Value and a <Launch
// Condition="…"> that needs prop (not negated): the operator has to supply it at install time.
func wixRequires(blank string, tags []xmlTag, prop string) bool {
	declared, required := false, false
	word := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(prop) + `\b`)
	negated := regexp.MustCompile(`(?i)\bNOT\s*\(?\s*` + regexp.QuoteMeta(prop) + `\b`)
	for _, t := range tags {
		el := strings.ToLower(strings.TrimPrefix(strings.Fields(blank[t.lo:t.hi])[0], "<"))
		el = strings.TrimSuffix(el, "/>")
		switch strings.TrimSuffix(el, ">") {
		case "property":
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
			if id == prop && !hasVal {
				declared = true
			}
			if id == prop && hasVal {
				return false
			}
		case "launch":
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
