package schedule

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/notify/mail"
)

// A name the API accepts (128 characters) can be longer in bytes than a mail subject may be; the sender
// would then refuse the message for good. The subject is cut at a rune boundary and stays one line.
func TestSubjectFitsMailLimit(t *testing.T) {
	for _, name := range []string{strings.Repeat("界", 200), "a\r\nBcc: x@evil.example", "short", "x" + strings.Repeat("é", 300)} {
		got := subject("activeDIQ report: " + name)
		if len(got) > mail.MaxSubject || !utf8.ValidString(got) || strings.ContainsAny(got, "\r\n\x00") {
			t.Errorf("subject(%q) = %q (%d bytes)", name, got, len(got))
		}
	}
	if got := subject("activeDIQ report: short"); got != "activeDIQ report: short" {
		t.Errorf("a short subject changed: %q", got)
	}
}
