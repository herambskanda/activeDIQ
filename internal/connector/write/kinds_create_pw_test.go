package write

import (
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/dn"
)

// T-1833: the encoded unicodePwd buffer is zeroed when the request DN cannot be rendered (RdnInvalid
// return before Send).
func TestAddObjectClearsPasswordOnRdnInvalid(t *testing.T) {
	d, err := dn.Parse("CN="+strings.Repeat("=", 6000)+",DC=x", dn.Strict)
	if err != nil {
		t.Fatal(err)
	}
	pw := []byte("\"\x00s\x00e\x00c\x00r\x00e\x00t\x00\"\x00")
	rdnBad, err := addObject(nil, d, nil, pw) // nil tx: must fail before Send
	if !rdnBad || err == nil {
		t.Fatalf("rdnBad=%v err=%v, want RdnInvalid", rdnBad, err)
	}
	for i, b := range pw {
		if b != 0 {
			t.Fatalf("pw[%d]=%#x not zeroed", i, b)
		}
	}
}
