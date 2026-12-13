package operation

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// An Action's Verify and a connector's report are untrusted text. The step row, the audit chain and the
// alert row each refuse some of it, and a refusal there rolls back the outcome, the cancel and the
// alert with it. Everything of theirs that is stored goes through this file first.

// Bounds of what one audit event or alert row keeps of a finding.
const (
	MaxFindings = 200
	maxBases    = 16
	maxDCName   = 255
)

// InvalidObject stands for a finding whose object id is not a GUID: the finding is kept, the text is not.
const InvalidObject = "invalid"

var (
	guidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	basisRe = regexp.MustCompile(`^(C[0-9]{1,2}|E[0-9]{1,2}|designated)$`)
	// reasonRe is the CHECK on the step and item reason columns.
	reasonRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// IsGUID reports whether s is a GUID in its canonical text form.
func IsGUID(s string) bool { return guidRe.MatchString(s) }

// CleanFindings returns at most MaxFindings findings whose object is a GUID or InvalidObject and whose
// bases are known codes or "unclassified".
func CleanFindings(fs []step.Tier0Finding) []step.Tier0Finding {
	out := make([]step.Tier0Finding, 0, min(len(fs), MaxFindings))
	for _, f := range fs[:min(len(fs), MaxFindings)] {
		c := step.Tier0Finding{Object: InvalidObject}
		if IsGUID(f.Object) {
			c.Object = f.Object
		}
		unknown := false
		for _, b := range f.Bases[:min(len(f.Bases), maxBases)] {
			if !basisRe.MatchString(b) {
				if unknown {
					continue
				}
				b, unknown = unclassified, true
			}
			c.Bases = append(c.Bases, b)
		}
		out = append(out, c)
	}
	return out
}

// BoundText makes s storable: valid UTF-8, no NUL, at most n bytes cut on a rune boundary.
func BoundText(s string, n int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// cleanReason keeps a machine reason code; any other text becomes "verify_failed".
func cleanReason(s string) string {
	if s == "" || reasonRe.MatchString(s) {
		return s
	}
	return "verify_failed"
}
