package adtest

import (
	"bytes"
	"testing"
	"time"

	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/keytab"
)

func TestFlipKeyBytesChangesOnlyTheKeys(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("svc", "EXAMPLE.TEST", "not-a-real-password", time.Unix(0, 0), 3, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
		t.Fatal(err)
	}
	good, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	orig := bytes.Clone(good)

	bad, err := FlipKeyBytes(good)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(good, orig) {
		t.Error("the input keytab was modified")
	}
	if len(bad) != len(good) || bytes.Equal(bad, good) {
		t.Fatalf("flipped keytab: len %d (want %d), must differ from the input", len(bad), len(good))
	}
	back, err := FlipKeyBytes(bad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, good) {
		t.Error("flipping twice does not return the input: something other than the key bytes changed")
	}
	if _, err := FlipKeyBytes([]byte("not a keytab")); err == nil {
		t.Error("a file that is not a keytab was accepted")
	}
}
