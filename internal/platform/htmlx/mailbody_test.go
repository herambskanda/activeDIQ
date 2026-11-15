package htmlx

import (
	"strings"
	"testing"
)

func TestMailBodyEscapesDataAndKeepsCid(t *testing.T) {
	s, err := MailBody(`T"<`, `<script>alert(1)</script> & "x"`, "chart-ab12@ok.example", `"><img src=//evil/x>`)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"<script", `"><img`, "//evil/x>"} {
		if strings.Contains(s, bad) {
			t.Errorf("body contains %q:\n%s", bad, s)
		}
	}
	if !strings.Contains(s, `src="cid:chart-ab12@ok.example"`) {
		t.Errorf("cid reference altered:\n%s", s)
	}
	if !strings.Contains(s, "&lt;script&gt;") {
		t.Error("text not escaped")
	}
}

func TestMailBodyRefusesOddContentID(t *testing.T) {
	for _, id := range []string{"", "a b", `a"b`, "a>b", "javascript:x", strings.Repeat("a", 201)} {
		if _, err := MailBody("t", "x", id, "alt"); err == nil {
			t.Errorf("content id %q accepted", id)
		}
	}
}
