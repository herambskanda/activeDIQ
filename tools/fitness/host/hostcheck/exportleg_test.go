package hostcheck

import (
	"net/http"
	"testing"
)

func TestCheckDownload(t *testing.T) {
	good := http.Header{"Content-Type": {"text/csv; charset=utf-8"}, "Content-Disposition": {`attachment; filename="r.csv"`}}
	if err := checkDownload(good, []byte("Name\r\n")); err != nil {
		t.Fatalf("a CSV attachment is refused: %v", err)
	}
	for name, c := range map[string]struct {
		key, val, body string
	}{
		"a problem body": {"Content-Type", "application/problem+json", "{}"},
		"inline":         {"Content-Disposition", "inline", "Name"},
		"empty file":     {"", "", ""},
	} {
		h := good.Clone()
		if c.key != "" {
			h.Set(c.key, c.val)
		}
		if checkDownload(h, []byte(c.body)) == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
