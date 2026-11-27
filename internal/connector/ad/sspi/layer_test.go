package sspi

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/go-krb5/krb5/gssapi"
)

func TestSecChannelBindingsLayout(t *testing.T) {
	app := append([]byte("tls-server-end-point:"), sha256.New().Sum(nil)...)
	b, err := SecChannelBindings(&gssapi.ChannelBinding{ApplicationData: app})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 32+len(app) {
		t.Fatalf("len %d", len(b))
	}
	for i := 0; i < 24; i += 4 { // initiator and acceptor addr type/length/offset all zero
		if binary.LittleEndian.Uint32(b[i:]) != 0 {
			t.Errorf("DWORD at %d not zero", i)
		}
	}
	if binary.LittleEndian.Uint32(b[24:]) != uint32(len(app)) || binary.LittleEndian.Uint32(b[28:]) != 32 {
		t.Error("application data length/offset wrong")
	}
	if !bytes.Equal(b[32:], app) {
		t.Error("application data not copied")
	}
}

func TestSecChannelBindingsRefusesNone(t *testing.T) {
	if _, err := SecChannelBindings(nil); err == nil {
		t.Error("nil binding accepted")
	}
	if _, err := SecChannelBindings(&gssapi.ChannelBinding{}); err == nil {
		t.Error("empty binding accepted")
	}
}

func TestSelectNoLayer(t *testing.T) {
	got, err := SelectNoLayer([]byte{0x07, 0, 0xff, 0xff}, "")
	if err != nil || !bytes.Equal(got, []byte{1, 0, 0, 0}) {
		t.Fatalf("got %v %v", got, err)
	}
	got, err = SelectNoLayer([]byte{0x01, 0, 0, 0}, "svc")
	if err != nil || !bytes.Equal(got, append([]byte{1, 0, 0, 0}, "svc"...)) {
		t.Fatalf("authzid: %v %v", got, err)
	}
	for _, bad := range [][]byte{{0x06, 0, 0, 0}, {0, 0, 0, 0}, {1, 0, 0}, {1, 0, 0, 0, 0}, nil} {
		if _, err := SelectNoLayer(bad, ""); err == nil {
			t.Errorf("offer %v accepted", bad)
		}
	}
}

func TestNewUnsupportedOffWindows(t *testing.T) {
	if _, err := New([]byte{1}); err == nil {
		t.Skip("windows: covered by the Windows lab")
	}
}
