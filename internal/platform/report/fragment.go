package report

import (
	"strings"
)

// Fragment is constant SQL with slots, the only free-form SQL a dataset may carry (contract §3.3).
// Build it only with SQL and a compile-time constant: the FF-SP2 sqlconst analyzer (RP1) fails a
// call whose argument is not constant. A Fragment is never built from a request.
//
// Slots, filled by reportsql: {t} the base alias, {now} the run's bound now, {rel.<id>} a declared
// relation, {in_scope.<anchor>} a MaskAnchor's scope flag,
// {roll.<rollup>.<count>} a count the compiler aggregated once for the whole statement (Rollup),
// {arg.<name>} a run input of kind Days or HourMask declared in Dataset.Args, bound as a numbered
// parameter, {svc_patterns} the tenant's service-account name patterns as one bound text[] of escaped
// LIKE patterns (read it with ILIKE ANY). A fragment names no table.
type Fragment struct{ text string }

// SQL builds a Fragment. text must be a compile-time constant.
func SQL(text string) Fragment { return Fragment{text: text} }

// IsZero reports whether f is the empty fragment.
func (f Fragment) IsZero() bool { return f.text == "" }

// String returns the fragment text with its slots unexpanded. It is for diagnostics and for the
// registry that expands it; it is not SQL.
func (f Fragment) String() string { return f.text }

// SlotKind says what a fragment slot is.
type SlotKind uint8

const (
	SlotLiteral     SlotKind = iota // constant SQL text
	SlotBase                        // {t}
	SlotNow                         // {now}
	SlotRel                         // {rel.<id>}
	SlotInScope                     // {in_scope.<anchor>}
	SlotRoll                        // {roll.<rollup>.<count>}: the row's count from a Rollup, 0 when it has none
	SlotArg                         // {arg.<name>}: a run input bound as $n (F-1)
	SlotSvcPatterns                 // {svc_patterns}: the run's bound text[] of LIKE patterns
	SlotDomainWide                  // {domain_wide.<anchor>}: the caller holds the row's whole naming context in every scope layer
)

// Part is one piece of a parsed fragment: literal SQL, or a slot with its anchor/relation ID.
type Part struct {
	Kind SlotKind
	Text string   // SlotLiteral only
	ID   AnchorID // SlotRel, SlotInScope, SlotDomainWide and SlotRoll (the rollup)
	Name Ident    // SlotRoll: the count
	Arg  string   // SlotArg
}

// Parts splits the fragment into literal text and slots. It returns an error for anything §3.3
// forbids: a semicolon, a comment opener, a dollar sign (bind parameters are the compiler's), an
// unknown or malformed slot, unbalanced parentheses or quotes.
func (f Fragment) Parts() ([]Part, error) {
	s := f.text
	if strings.TrimSpace(s) == "" {
		return nil, verr(CodeInvalidDataset, "fragment")
	}
	for _, bad := range []string{";", "--", "/*", "*/", "$", "\x00", "\\"} {
		if strings.Contains(s, bad) {
			return nil, verrf(CodeInvalidDataset, "fragment", "contains %q", bad)
		}
	}
	if strings.Count(s, "'")%2 != 0 || strings.ContainsAny(s, "\"`") {
		return nil, verrf(CodeInvalidDataset, "fragment", "unbalanced or quoted identifier; quote nothing, slots do that")
	}
	var parts []Part
	depth := 0
	lit := strings.Builder{}
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, Part{Kind: SlotLiteral, Text: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '(':
			depth++
			lit.WriteByte(c)
		case ')':
			depth--
			if depth < 0 {
				return nil, verrf(CodeInvalidDataset, "fragment", "unbalanced parentheses")
			}
			lit.WriteByte(c)
		case '}':
			return nil, verrf(CodeInvalidDataset, "fragment", "stray }")
		case '{':
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return nil, verrf(CodeInvalidDataset, "fragment", "unterminated slot")
			}
			name := s[i+1 : i+end]
			p, err := parseSlot(name)
			if err != nil {
				return nil, err
			}
			flush()
			parts = append(parts, p)
			i += end
		default:
			lit.WriteByte(c)
		}
	}
	if depth != 0 {
		return nil, verrf(CodeInvalidDataset, "fragment", "unbalanced parentheses")
	}
	flush()
	return parts, nil
}

func parseSlot(name string) (Part, error) {
	switch name {
	case "t":
		return Part{Kind: SlotBase}, nil
	case "now":
		return Part{Kind: SlotNow}, nil
	case "svc_patterns":
		return Part{Kind: SlotSvcPatterns}, nil
	}
	if id, ok := strings.CutPrefix(name, "rel."); ok && AnchorID(id).Valid() {
		return Part{Kind: SlotRel, ID: AnchorID(id)}, nil
	}
	if rest, ok := strings.CutPrefix(name, "roll."); ok {
		id, cnt, found := strings.Cut(rest, ".")
		if found && AnchorID(id).Valid() && Ident(cnt).Valid() {
			return Part{Kind: SlotRoll, ID: AnchorID(id), Name: Ident(cnt)}, nil
		}
	}
	if id, ok := strings.CutPrefix(name, "in_scope."); ok && AnchorID(id).Valid() {
		return Part{Kind: SlotInScope, ID: AnchorID(id)}, nil
	}
	if id, ok := strings.CutPrefix(name, "domain_wide."); ok && AnchorID(id).Valid() {
		return Part{Kind: SlotDomainWide, ID: AnchorID(id)}, nil
	}
	if n, ok := strings.CutPrefix(name, "arg."); ok && paramNamePattern.MatchString(n) {
		return Part{Kind: SlotArg, Arg: n}, nil
	}
	return Part{}, verrf(CodeInvalidDataset, "fragment", "unknown slot {%s}", name)
}
