package store

import (
	"errors"
	"strings"
)

// ErrServerSettings is returned for a statement in a transaction body that could change the server's
// stored settings: ALTER ROLE / USER / GROUP / DATABASE / SYSTEM, or DO (an anonymous code block that
// can run any of them through EXECUTE). PostgreSQL lets an ordinary role set its own per-role defaults
// (https://www.postgresql.org/docs/current/sql-alterrole.html), and a default set that way applies to
// every new connection of every tenant and outlives a restart. No SQL has run.
var ErrServerSettings = errors.New("store: ALTER ROLE/USER/GROUP/DATABASE/SYSTEM and DO are not allowed inside a store transaction: they change settings for every tenant")

// settingsObjects are the second words of an ALTER statement that stores server-side defaults or
// credentials.
var settingsObjects = map[string]bool{"ROLE": true, "USER": true, "GROUP": true, "DATABASE": true, "SYSTEM": true}

// isRoleSettingChange reports whether sql contains a statement ErrServerSettings refuses. It is a
// guard rail, not the only defence: Open refuses a runtime role that has stored settings and pins the
// session parameters that matter in the connection's startup packet, which role defaults cannot override.
//
// A backslash is an escape in E'...' strings, and in plain strings when standard_conforming_strings is
// off, which the session can change; the text is therefore read both ways, so a lexing difference
// cannot hide a statement.
func isRoleSettingChange(sql string) bool {
	for _, backslash := range []bool{false, true} {
		for _, w := range statementWords(sql, backslash) {
			switch w[0] {
			case "DO":
				return true
			case "ALTER":
				if len(w) > 1 && settingsObjects[w[1]] {
					return true
				}
			}
		}
	}
	return false
}

// statementWords splits sql the way PostgreSQL's lexer does and returns, per statement, its words
// (upper-cased) outside string literals, quoted identifiers and comments. Statements are separated by
// ';'. Dollar-quoted strings, nested block comments and E'...' strings are recognised; plainBackslash
// says whether a backslash also escapes in a plain '...' string. An unterminated literal or comment
// hides the rest, as it does for PostgreSQL (which then rejects the statement).
func statementWords(sql string, plainBackslash bool) [][]string {
	var out [][]string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, cur)
			cur = nil
		}
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		switch {
		case c == ';':
			flush()
			i++
		case c == '\'':
			i = skipQuoted(sql, i, '\'', plainBackslash)
		case c == '"':
			i = skipQuoted(sql, i, '"', false)
		case c == '-' && strings.HasPrefix(sql[i:], "--"):
			j := strings.IndexByte(sql[i:], '\n')
			if j < 0 {
				flush()
				return out
			}
			i += j
		case c == '/' && strings.HasPrefix(sql[i:], "/*"):
			i = skipBlockComment(sql, i)
		case c == '$':
			if end, ok := skipDollarQuoted(sql, i); ok {
				i = end
			} else {
				i++
			}
		case isWordByte(c):
			j := i
			for j < len(sql) && (isWordByte(sql[j]) || sql[j] == '$') {
				j++
			}
			word := strings.ToUpper(sql[i:j])
			if j < len(sql) && sql[j] == '\'' && word == "E" {
				i = skipQuoted(sql, j, '\'', true)
				continue
			}
			cur = append(cur, word)
			i = j
		default:
			i++
		}
	}
	flush()
	return out
}

func isWordByte(c byte) bool {
	return c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// skipQuoted returns the index after the quoted run that starts at sql[i] (the opening quote q). A doubled
// quote is a literal quote; with backslash, a backslash escapes the next byte.
func skipQuoted(sql string, i int, q byte, backslash bool) int {
	for j := i + 1; j < len(sql); j++ {
		switch {
		case backslash && sql[j] == '\\':
			j++
		case sql[j] == q:
			if j+1 < len(sql) && sql[j+1] == q {
				j++
				continue
			}
			return j + 1
		}
	}
	return len(sql)
}

func skipBlockComment(sql string, i int) int {
	depth := 1
	i += 2
	for i < len(sql) && depth > 0 {
		switch {
		case strings.HasPrefix(sql[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(sql[i:], "*/"):
			depth--
			i += 2
		default:
			i++
		}
	}
	return i
}

// skipDollarQuoted recognises $tag$ ... $tag$ at sql[i] (tag empty or an identifier without '$') and
// returns the index after it. ok is false for anything else, such as the parameter $1.
func skipDollarQuoted(sql string, i int) (end int, ok bool) {
	j := i + 1
	for j < len(sql) && sql[j] != '$' {
		c := sql[j]
		if !(c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (j > i+1 && c >= '0' && c <= '9')) {
			return 0, false
		}
		j++
	}
	if j >= len(sql) {
		return 0, false
	}
	tag := sql[i : j+1]
	k := strings.Index(sql[j+1:], tag)
	if k < 0 {
		return len(sql), true
	}
	return j + 1 + k + len(tag), true
}
