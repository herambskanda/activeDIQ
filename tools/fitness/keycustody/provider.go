package main

import (
	"regexp"
	"slices"
	"strings"
)

// FF-KEY-3 [provider-default] is deny-by-default (T-1767). Listing the ways to *set* the KEK provider setting
// (per line, multi-token, k8s, reg add, splats, aliases...) leaves every syntax nobody listed undetected, and
// three tickets in a row patched a new one. So in shipped config (packaging/, Dockerfile*, *.env, helm.yaml)
// every occurrence of the variable name is a violation unless it is one of the allowlisted safe forms below.
// A false positive fails closed: reword, or add a reviewed allow comment. A name spelled with escapes,
// continuations or splices (spelling.go) has no allowlist but that comment.
//
// Allowlist, judged per occurrence of the name (case-insensitive: Windows variable names are):
//  1. a line carrying `fitness-allow(FF-KEY-3): T-<id>` (a reviewed exception; the ticket id is the review);
//  2. an empty value (NAME=, NAME: "", "NAME": "") or only the required form ${<provider name>:?msg} / ${<provider name>?msg} (VAR must be the provider name itself);
//  3. a compose pass-through `- NAME` or a Dockerfile `ARG NAME` with no value;
//  4. a read: ${NAME:?msg}, ${NAME?msg}, ${NAME:-} (empty default), GetEnvironmentVariable("NAME"[, scope]),
//     os.getenv/os.environ.get/LookupEnv("NAME") with no default, Test-Path Env:NAME, or $env:NAME not on the
//     left of an assignment;
//  5. an XML element naming it with no Value, an empty Value, or the WiX form Value="[PROP]" where the file
//     declares <Property Id="PROP"> without a Value and a <Launch Condition> that requires PROP, and PROP
//     appears nowhere else in packaging/ (the WiX counterpart of ${VAR:?msg}: the operator must choose; see
//     wixRequires).
var (
	providerName = regexp.MustCompile(`(?i)` + kekPrefix + `PROVIDER`)
	identChar    = regexp.MustCompile(`[A-Za-z0-9_]`)
	allowMarker  = regexp.MustCompile(`fitness-allow\(FF-KEY-3\):\s*T-\d+`)

	// requiredForm admits only the provider's own name as VAR (T-2585): compose interpolates any other VAR from the
	// project's shipped .env, so ${KP:?x} plus a shipped `KP=passphrase` would default the provider unnoticed.
	requiredForm = regexp.MustCompile(`\$\{(?i:` + kekPrefix + `PROVIDER):?\?[^}]*\}`)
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
	// psAssign: what follows $env:NAME when it is written: closing parentheses and further variables of a
	// multiple assignment, then =, an operator= or ??=. Block comments are removed first (psWrites).
	psAssign = regexp.MustCompile(`^(?:\s*(?:\)|,\s*(?:\[[\w.\[\]]*\]\s*)*(?:\$\{[^}]*\}|\$[\w:.]+(?:\[[^\]\n]*\])*)))*\s*(?:\?\?|[+\-*/%])?=`)
	// psValue: the reference is itself the right-hand side of an assignment, so a following comma builds a list
	// of values (a parameter list), not a multiple assignment.
	psValue   = regexp.MustCompile(`(?i)=\s*[@(\s]*\$\{?env:$`)
	psComment = regexp.MustCompile(`(?s)<#.*?#>`)
	setNull   = regexp.MustCompile(`(?i)\bSetEnvironmentVariable\(\s*["']$`)
	setNullP  = regexp.MustCompile(`(?i)^["']\s*,\s*(?:\$null|""|'')\s*[,)]`)

	// xmlLex lexes CDATA sections, processing instructions and comments with one leftmost alternation, so
	// markup inside a CDATA section or a PI can never open a comment (T-2587); only comment matches are blanked.
	xmlLex     = regexp.MustCompile(`(?s)<!\[CDATA\[.*?\]\]>|<\?.*?\?>|<!--.*?-->`)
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

// parseXML blanks XML comments, but not CDATA or PI text (newlines kept so offsets and lines stay true) and returns the start tags with
// their attributes. Elements whose attributes do not parse (unquoted values) are not valid XML for WiX either.
func parseXML(src string) (string, []xmlTag) {
	blank := xmlLex.ReplaceAllStringFunc(src, func(c string) string {
		if !strings.HasPrefix(c, "<!--") {
			return c
		}
		b := []byte(c)
		for i := range b {
			if b[i] != '\n' {
				b[i] = ' '
			}
		}
		return string(b)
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

// providerViolations returns the 1-based lines of every occurrence of the provider variable's name in src (the
// file at path) that is not on the allowlist. others holds the other files under packaging/: the WiX
// required-property form also needs that none of them names the property.
func providerViolations(path, src string, others []packFile) []int {
	// Comments are blanked for tag-finding but their text is still scanned for occurrences: a comment naming
	// the variable is judged like any other line.
	blank, tags := parseXML(src)
	w := &wixCtx{others: others, src: src}
	isXMLSource := isXML(path, src)
	// An allowed occurrence is judged a second time with every continuation joined and block comments gone.
	// In XML only the lines are joined: resolving &#34; there would break a tag that XML reads as intact.
	again := joinLines(asView(src))
	if !isXMLSource {
		again = decoded(src, false, true, true)
	}
	again = again.rewrite(psComment, func([]string) string { return " " })
	againBlank, againTags := parseXML(again.text)
	var lines []int
	seen := map[int]bool{}
	add := func(i int) {
		if n := 1 + strings.Count(src[:i], "\n"); !seen[n] {
			seen[n] = true
			lines = append(lines, n)
		}
	}
	judged := map[int]bool{}
	for _, loc := range providerName.FindAllStringIndex(src, -1) {
		i, j := loc[0], loc[1]
		if i > 0 && identChar.MatchString(src[i-1:i]) || j < len(src) && identChar.MatchString(src[j:j+1]) {
			continue // a different name that merely contains this one (…_PROVIDER_FILE)
		}
		judged[i] = true
		ls, le := lineBounds(src, i, j)
		ok := occurrenceAllowed(src, blank, tags, w, i, j, ls, le)
		if ok && !allowMarker.MatchString(src[ls:le]) {
			if k, found := slices.BinarySearch(again.at, i); found && k+j-i <= len(again.text) && strings.EqualFold(again.text[k:k+j-i], src[i:j]) {
				als, ale := lineBounds(again.text, k, k+j-i)
				ok = occurrenceAllowed(again.text, againBlank, againTags, w, k, k+j-i, als, ale)
			}
		}
		if !ok {
			add(i)
		}
	}
	for _, i := range spelledAt(src, isXMLSource, findProvider) {
		if ls, le := lineBounds(src, i, i); !judged[i] && !allowMarker.MatchString(src[ls:le]) {
			add(i)
		}
	}
	slices.Sort(lines)
	return lines
}

// lineBounds returns the start and end of the line holding src[i:j].
func lineBounds(src string, i, j int) (int, int) {
	ls := strings.LastIndex(src[:i], "\n") + 1
	le := len(src)
	if k := strings.Index(src[j:], "\n"); k >= 0 {
		le = j + k
	}
	return ls, le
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
		return !psWrites(pre, src[j:])
	case psEnvBr.MatchString(pre) && strings.HasPrefix(post, "}"):
		return !psWrites(pre, src[j+1:])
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

// psHead returns the first lines of rest with block comments (which may span lines) replaced by a space. Only
// these lines can hold the assignment; longer continuations are caught by the second judgement.
func psHead(rest string) string {
	var b strings.Builder
	for lines := 0; rest != "" && lines < 10; {
		if strings.HasPrefix(rest, "<#") {
			if end := strings.Index(rest[2:], "#>"); end >= 0 {
				b.WriteByte(' ')
				rest = rest[end+4:]
				continue
			}
		}
		if rest[0] == '\n' {
			lines++
		}
		b.WriteByte(rest[0])
		rest = rest[1:]
	}
	return b.String()
}

// psWrites is true when rest, the source following a $env:NAME reference preceded on its line by pre, assigns to
// it. Backtick continuations and a list broken after a comma are joined, and the next line is pulled in when
// nothing follows the reference, so '$env:NAME' newline '= "x"' is judged as an assignment.
func psWrites(pre, rest string) bool {
	rest = psHead(rest)
	post, tail, _ := strings.Cut(rest, "\n")
	for n := 0; n < 8; n++ {
		t := strings.TrimRight(post, " \t\r")
		if t != "" && !strings.HasSuffix(t, "`") && !strings.HasSuffix(t, ",") {
			break
		}
		var next string
		next, tail, _ = strings.Cut(tail, "\n")
		post = strings.TrimSuffix(t, "`") + " " + next
		if t == "" {
			break
		}
	}
	m := psAssign.FindString(post)
	return m != "" && !(psValue.MatchString(pre) && strings.Contains(m, ","))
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

// packFile is a file under packaging/ other than the one being judged. One MSI can span several WiX sources, a
// Burn bundle (MsiProperty), and custom-action sources (.cs/.vbs/.js/.ps1) that set Session["PROP"]; any of
// them could give the required property a default.
type packFile struct {
	path    string
	content string
	wix     bool // *.wxs / *.wxi
}

// wixCtx carries the other files under packaging/, the WiX ones parsed once on first use.
type wixCtx struct {
	others []packFile
	src    string          // the judged source as written
	odd    map[string]bool // property -> spelled in a way the raw checks cannot judge
	parsed []wixDoc
	done   bool
}

type wixDoc struct {
	blank string
	tags  []xmlTag
}

func (w *wixCtx) docs() []wixDoc {
	if !w.done {
		for _, o := range w.others {
			if o.wix {
				b, t := parseXML(o.content)
				w.parsed = append(w.parsed, wixDoc{b, t})
			}
		}
		w.done = true
	}
	return w.parsed
}

// spelledOddly is true when a normalised view spells prop anywhere under packaging/ other than as a plain word
// of the judged source: an escape or a splice is not a form the raw checks can judge.
func (w *wixCtx) spelledOddly(prop string) bool {
	if odd, ok := w.odd[prop]; ok {
		return odd
	}
	blank, _ := parseXML(w.src)
	words := wordAt(blank, prop)
	odd := slices.ContainsFunc(spelledAt(w.src, true, findWord(prop)), func(at int) bool { return !slices.Contains(words, at) }) ||
		slices.ContainsFunc(w.others, func(o packFile) bool {
			return len(spelledAt(o.content, o.wix || isXML(o.path, o.content), findWord(prop))) > 0
		})
	if w.odd == nil {
		w.odd = map[string]bool{}
	}
	w.odd[prop] = odd
	return odd
}

// unresolvable is true for an attribute value WiX would rewrite before use (an XML character or entity
// reference, a preprocessor $(var.X) / !(bind.X) expression), so the raw text cannot be compared statically.
func unresolvable(v string) bool {
	return strings.Contains(v, "&") || strings.Contains(v, "$(") || strings.Contains(v, "!(")
}

// wixOpaque is true when a WiX source contains text WiX rewrites before compiling, so what it compiles is not
// what we scanned: an <?include ?>, a <?define ?> naming prop, a character reference anywhere (&#75;P can spell
// the property in any attribute, MsiProperty Name= included), or an unresolvable Id/Property value.
func wixOpaque(blank string, tags []xmlTag, prop string) bool {
	if strings.Contains(blank, "<?include") || strings.Contains(blank, "&#") {
		return true
	}
	for _, d := range wixDefine.FindAllString(blank, -1) {
		if strings.Contains(strings.ToLower(d), strings.ToLower(prop)) {
			return true
		}
	}
	for _, t := range tags {
		for _, a := range t.attrs {
			if (a.name == "id" || a.name == "property" || a.name == "name") && unresolvable(a.val) {
				return true
			}
		}
	}
	return false
}

// wordAt returns the byte offsets of every whole-word, case-sensitive occurrence of prop in s (MSI property names
// are case-sensitive). Only [A-Za-z0-9_] continue a word, so PROP.x still counts: fail closed.
func wordAt(s, prop string) []int {
	var at []int
	for k := 0; ; {
		n := strings.Index(s[k:], prop)
		if n < 0 {
			return at
		}
		i, j := k+n, k+n+len(prop)
		if !(i > 0 && identChar.MatchString(s[i-1:i])) && !(j < len(s) && identChar.MatchString(s[j:j+1])) {
			at = append(at, i)
		}
		k = i + 1
	}
}

// wixRequires is true when the WiX form Value="[prop]" really is the counterpart of ${VAR:?msg}: the operator
// must supply prop and nothing in what we ship can give it a default. Deny by default (T-1767): rather than
// listing the elements that set a property (SetProperty, CustomAction, Publish, MsiProperty, script CAs, … —
// three review rounds each found one more), every whole-word occurrence of prop anywhere in packaging/ fails
// closed unless it is exactly one of:
//   - the Id of the single <Property Id="prop"> declaration, which has no Value and no text;
//   - inside the Condition of a <Launch> that requires prop (at least one such condition, not negated);
//   - the whole Value="[prop]" of an element whose Name/Id/Key/Variable is the provider setting.
//
// Comments in WiX sources are inert and blanked; everything else, CDATA script bodies included, is scanned, as
// written and in the normalised views of spelling.go. Every other file under packaging/ must not spell the word
// at all (a binary or UTF-16 file there is refused outright by unreadable).
// WiX sources whose compiled text differs from the scanned text (wixOpaque) fail closed. Residual risk, named in
// keys-custody-design §7: a custom action that computes the name at run time (string concatenation in a script,
// a prebuilt DLL) cannot be found by any static scan.
func wixRequires(blank string, tags []xmlTag, w *wixCtx, prop string) bool {
	if wixOpaque(blank, tags, prop) {
		return false
	}
	if w.spelledOddly(prop) {
		return false
	}
	words := wordAt(blank, prop)
	for _, d := range w.docs() {
		if wixOpaque(d.blank, d.tags, prop) || len(wordAt(d.blank, prop)) > 0 {
			return false
		}
	}
	for _, o := range w.others {
		if !o.wix && len(wordAt(o.content, prop)) > 0 {
			return false
		}
	}
	negated := regexp.MustCompile(`(?i)\bNOT\s*\(?\s*` + regexp.QuoteMeta(prop) + `\b`)
	ref := "[" + prop + "]"
	declared, required := false, false
	for _, at := range words {
		var tag *xmlTag
		var attr *xmlAttrVal
		for ti := range tags {
			t := &tags[ti]
			if at < t.lo || at >= t.hi {
				continue
			}
			tag = t
			for ai := range t.attrs {
				if a := &t.attrs[ai]; at >= a.lo && at+len(prop) <= a.hi {
					attr = a
				}
			}
		}
		if tag == nil || attr == nil {
			return false // text content, CDATA, an element name, a processing instruction: not on the allowlist
		}
		el := elemName(blank, *tag)
		switch {
		case attr.name == "id" && attr.val == prop && (el == "property" || strings.HasSuffix(el, ":property")):
			if declared || tagText(blank, *tag) {
				return false // a second declaration, or a default as text content
			}
			for _, a := range tag.attrs {
				if a.name == "value" {
					return false
				}
			}
			declared = true
		case attr.name == "condition" && (el == "launch" || strings.HasSuffix(el, ":launch")):
			c := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`).Replace(attr.val)
			if negated.MatchString(c) {
				return false
			}
			required = true
		case valueAttrs[attr.name] && attr.val == ref && namesProvider(*tag):
		default:
			return false
		}
	}
	return declared && required
}

// namesProvider is true when a name-like attribute of t is exactly the provider setting.
func namesProvider(t xmlTag) bool {
	for _, a := range t.attrs {
		if nameAttrs[a.name] && providerName.FindString(a.val) == a.val && a.val != "" {
			return true
		}
	}
	return false
}
