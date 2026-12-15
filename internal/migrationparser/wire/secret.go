package wire

import (
	"strings"
	"unicode"
)

// Secrets are the column names that make a file refused (spec e2-11 §6.4a.1). The server owns both lists
// and sends them with every Job, so that the server's upload check and the parser's check cannot drift.
type Secrets struct {
	// Attrs are directory attribute names, compared ignoring case.
	Attrs []string `json:"attrs,omitzero"`
	// Labels are display labels, already in the form NormLabel returns.
	Labels []string `json:"labels,omitzero"`
}

// Match returns the list entry a header cell names. The entry, never the cell, is what may be recorded.
func (s Secrets) Match(cell string) (entry string, ok bool) {
	t := strings.TrimPrefix(strings.TrimSpace(cell), "\ufeff")
	if t == "" {
		return "", false
	}
	for _, a := range s.Attrs {
		if strings.EqualFold(t, a) {
			return NormLabel(a), true
		}
	}
	n := NormLabel(t)
	for _, l := range s.Labels {
		if n == l {
			return l, true
		}
	}
	return "", false
}

// NormLabel lower-cases a header cell, drops a byte-order mark and Unicode format characters (soft hyphen,
// zero-width space and joiners), and folds every run of non-alphanumeric characters to one space, so
// "LAPS_Password", "LAPS  password " and "laps-password" are one label.
func NormLabel(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	var b strings.Builder
	space := false
	for _, r := range strings.ToLower(s) {
		if unicode.Is(unicode.Cf, r) {
			continue // "Pass\u00adword" is "password": an invisible character must not split the label
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = false
			b.WriteRune(r)
			continue
		}
		space = true
	}
	return b.String()
}

// headerAnchors are non-secret column labels (as NormLabel returns them) that a header row carries and a
// data row does not.
var headerAnchors = map[string]struct{}{
	"name": {}, "display name": {}, "full name": {}, "user name": {}, "username": {}, "logon name": {},
	"user logon name": {}, "sam account name": {}, "samaccountname": {}, "computer name": {}, "computer": {},
	"dns name": {}, "dns host name": {}, "dnshostname": {}, "distinguished name": {}, "distinguishedname": {},
	"dn": {}, "cn": {}, "common name": {}, "object name": {}, "ou name": {}, "domain": {}, "domain name": {},
	"group name": {}, "technician": {}, "attribute": {}, "attribute name": {},
}

// HeaderAnchor reports whether a header cell marks its row as a header wherever the row sits.
func HeaderAnchor(cell string) bool {
	_, ok := headerAnchors[NormLabel(cell)]
	return ok
}
