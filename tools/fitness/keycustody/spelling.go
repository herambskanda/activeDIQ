package main

// FF-KEY-3 reads a shipped file three ways (M1-F1): as written, decoded (continued lines joined, escapes
// resolved) and as bare identifiers (decoded, then everything that is neither a word byte nor a space dropped).
// The two normalised views only add findings: they never excuse what the raw scan reports. What "static
// spelling" covers, and the accepted residuals, are in keys-custody-design §7.

import (
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// view is a rewritten copy of a source. at[k] is the offset in the input of the byte text[k] came from.
type view struct {
	text string
	at   []int
}

func asView(s string) view {
	at := make([]int, len(s))
	for i := range at {
		at[i] = i
	}
	return view{s, at}
}

type viewBuilder struct {
	text strings.Builder
	at   []int
}

func (b *viewBuilder) copy(v view, lo, hi int) {
	b.text.WriteString(v.text[lo:hi])
	b.at = append(b.at, v.at[lo:hi]...)
}

func (b *viewBuilder) view() view { return view{b.text.String(), b.at} }

// rewrite replaces every match of re. The replacement bytes map to where the match started.
func (v view) rewrite(re *regexp.Regexp, repl func(m []string) string) view {
	var b viewBuilder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(v.text, -1) {
		b.copy(v, last, m[0])
		groups := make([]string, len(m)/2)
		for g := range groups {
			if m[2*g] >= 0 {
				groups[g] = v.text[m[2*g]:m[2*g+1]]
			}
		}
		r := repl(groups)
		b.text.WriteString(r)
		for range len(r) {
			b.at = append(b.at, v.at[m[0]])
		}
		last = m[1]
	}
	b.copy(v, last, len(v.text))
	return b.view()
}

func drop([]string) string { return "" }

// joinLines removes every line continuation (backslash, backtick or caret at the end of a line) together with
// the blank lines, # comment lines (Docker allows them inside a continuation) and leading blanks that follow.
func joinLines(v view) view {
	s := v.text
	var b viewBuilder
	blanks := func(k int) int {
		for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\r') {
			k++
		}
		return k
	}
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' && s[i] != '`' && s[i] != '^' {
			continue
		}
		k := blanks(i + 1)
		if k >= len(s) || s[k] != '\n' {
			continue
		}
		for k++; k < len(s); {
			m := blanks(k)
			if m < len(s) && s[m] == '#' {
				if n := strings.IndexByte(s[m:], '\n'); n >= 0 {
					k = m + n + 1
				} else {
					k = len(s)
				}
				continue
			}
			if m < len(s) && s[m] == '\n' {
				k = m + 1
				continue
			}
			k = m
			break
		}
		b.copy(v, last, i)
		last, i = k, k-1
	}
	b.copy(v, last, len(s))
	return b.view()
}

// escapeRE is the table of keys-custody-design §7. Groups: 1 \u{} or `u{}, 2 \u, 3 \U, 4 \x, 5 \0ooo,
// 6 \ooo, 7 &#d; 8 &#xH; 9 \n \r \t and their backtick forms. Dotless and dotted I fold to I.
var escapeRE = regexp.MustCompile("[\\\\`]u\\{([0-9A-Fa-f]{1,8})\\}" +
	`|\\u([0-9A-Fa-f]{4})|\\U([0-9A-Fa-f]{8})|\\x([0-9A-Fa-f]{2})|\\0([0-7]{1,3})|\\([1-7][0-7]{0,2})` +
	`|&#([0-9]+);|&#[xX]([0-9A-Fa-f]+);` +
	"|[\\\\`]([nrt])|ı|İ")

var escapeBase = [9]int{1: 16, 16, 16, 16, 8, 8, 10, 16}

// decode resolves the escapes. With letters false, \n \r \t stay as written: in `p\rovider` the backslash may
// be a splice rather than an escape, and both readings are searched.
func decode(v view, letters bool) view {
	return v.rewrite(escapeRE, func(m []string) string {
		if m[0] == "ı" || m[0] == "İ" {
			return "I"
		}
		if l := m[9]; l != "" {
			if !letters {
				return m[0]
			}
			return map[string]string{"n": "\n", "r": "\r", "t": "\t"}[l]
		}
		for g := 1; g < 9; g++ {
			if m[g] == "" {
				continue
			}
			n, err := strconv.ParseUint(m[g], escapeBase[g], 32)
			if err != nil || n > utf8.MaxRune {
				break
			}
			if n == 0x131 || n == 0x130 {
				return "I"
			}
			return string(rune(n))
		}
		return m[0]
	})
}

// decoded is src with escapes resolved and, if join, continued lines joined. In XML sources real comments are
// removed first (a comment is inert, and splitting a name with one changes nothing).
func decoded(src string, isXMLSource, letters, join bool) view {
	v := asView(src)
	if isXMLSource {
		v = v.rewrite(xmlLex, func(m []string) string {
			if strings.HasPrefix(m[0], "<!--") {
				return ""
			}
			return m[0]
		})
	}
	if join {
		v = joinLines(v)
	}
	return decode(v, letters)
}

var cdataMark = regexp.MustCompile(`<!\[CDATA\[|\]\]>`)

// idents drops CDATA markers and every byte that is neither a word byte nor white space, so empty splices
// (quotes, backslash, backtick, caret, empty expansions, invisible characters) disappear.
func idents(v view) view {
	v = asView(v.text).rewrite(cdataMark, drop)
	var b viewBuilder
	for i := 0; i < len(v.text); i++ {
		if c := v.text[i]; wordByte(c) || strings.IndexByte(" \t\r\n\f\v", c) >= 0 {
			b.copy(v, i, i+1)
		}
	}
	return b.view()
}

func wordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// standsAlone judges whether s[first..last] is a whole word. A letter or digit that follows \ or a backtick is
// an escape (\f, `0), not the start of a longer name.
func standsAlone(s string, first, last int) bool {
	if first > 0 && wordByte(s[first-1]) {
		escape := s[first-1] != '_' && first > 1 && (s[first-2] == '\\' || s[first-2] == '`')
		if !escape {
			return false
		}
	}
	return last+1 >= len(s) || !wordByte(s[last+1])
}

// spelledAt returns, sorted, the offsets in src at which any normalised view of it spells a whole word that
// find matches. Neighbours are always judged in the decoded text: the identifier view glues them together.
func spelledAt(src string, isXMLSource bool, find func(string) [][]int) []int {
	var out []int
	// Both readings of a doubtful character are searched: \n as escape or splice, and a trailing backslash as
	// continuation or not (joining `C:\dir\` to the next line would glue the next name to "dir").
	for _, mode := range [][2]bool{{true, true}, {false, true}, {true, false}, {false, false}} {
		dec := decoded(src, isXMLSource, mode[0], mode[1])
		add := func(first, last int) {
			if standsAlone(dec.text, first, last) {
				out = append(out, dec.at[first])
			}
		}
		for _, m := range find(dec.text) {
			add(m[0], m[1]-1)
		}
		id := idents(dec)
		for _, m := range find(id.text) {
			add(id.at[m[0]], id.at[m[1]-1])
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func findProvider(s string) [][]int { return providerName.FindAllStringIndex(s, -1) }

// findWord matches word literally and case-sensitively (MSI property names are case-sensitive).
func findWord(word string) func(string) [][]int {
	re := regexp.MustCompile(regexp.QuoteMeta(word))
	return func(s string) [][]int { return re.FindAllStringIndex(s, -1) }
}

var (
	xmlExts = map[string]bool{".wxs": true, ".wxi": true, ".wxl": true, ".wixproj": true, ".xml": true, ".config": true, ".manifest": true, ".props": true, ".targets": true}
	xmlDecl = regexp.MustCompile(`^\x{FEFF}?\s*<\?xml\s[^>]*>`)
	xmlEnc  = regexp.MustCompile(`\bencoding\s*=\s*["']([^"']*)["']`)
)

func isXML(path, src string) bool {
	return xmlExts[strings.ToLower(filepath.Ext(path))] || xmlDecl.MatchString(src)
}

// unreadable says why the scan cannot trust the bytes of a shipped file, or "" when they are plain text we
// read the way its consumer does (M1-F1 R1, T-2586).
func unreadable(path, src string) string {
	switch {
	case !utf8.ValidString(src) || strings.IndexByte(src, 0) >= 0:
		return "cannot be scanned: re-save as UTF-8; a real binary needs a reviewed extension list plus a wide-string check"
	case strings.HasPrefix(src, "+/v"):
		return "cannot be scanned: it starts with a UTF-7 byte-order mark; re-save as UTF-8"
	}
	if m := xmlEnc.FindStringSubmatch(xmlDecl.FindString(src)); m != nil && !strings.EqualFold(m[1], "utf-8") && !strings.EqualFold(m[1], "us-ascii") {
		return "cannot be scanned: the XML declaration names an encoding other than utf-8 or us-ascii"
	}
	if isXML(path, src) && (strings.Contains(src, "<!DOCTYPE") || strings.Contains(src, "<!ENTITY")) {
		return "cannot be scanned: an XML DTD or entity can spell any name; remove it"
	}
	return ""
}
