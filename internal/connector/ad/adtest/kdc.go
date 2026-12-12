package adtest

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// KDC is a TCP KDC that answers every request with one KRB-ERROR and counts the requests. It lets a
// test outside the directory packages drive a real bind into a KDC refusal.
type KDC struct {
	Addr     string
	Requests atomic.Int32
	Code     atomic.Int32
	// OnRequest, when set before the first request, runs before the answer is sent.
	OnRequest func()
}

// NewKDC starts a KDC that answers with the given error code.
func NewKDC(tb testing.TB, realm string, code int32) *KDC {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { ln.Close() })
	k := &KDC{Addr: ln.Addr().String()}
	k.Code.Store(code)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go k.answer(c, realm)
		}
	}()
	return k
}

func (k *KDC) answer(c net.Conn, realm string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var n [4]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(n[:]))); err != nil {
		return
	}
	k.Requests.Add(1)
	if k.OnRequest != nil {
		k.OnRequest()
	}
	kerr := messages.NewKRBError(types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", realm}}, realm, k.Code.Load(), "")
	// A real KDC lists the etypes it accepts (ETYPE-INFO2); go-krb5 needs it to build its
	// pre-authentication retry.
	info, err := asn1tools.Marshal(types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96}})
	if err != nil {
		return
	}
	if kerr.EData, err = asn1tools.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}}); err != nil {
		return
	}
	out, err := kerr.Marshal()
	if err != nil {
		return
	}
	binary.BigEndian.PutUint32(n[:], uint32(len(out)))
	_, _ = c.Write(append(n[:], out...))
}

// Keytab returns the bytes of a keytab with one AES256 key for principal, derived from password.
func Keytab(tb testing.TB, principal, realm, password string) []byte {
	tb.Helper()
	kt := keytab.New()
	if err := kt.AddEntry(principal, realm, password, time.Now(), 1, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
		tb.Fatal(err)
	}
	raw, err := kt.Marshal()
	if err != nil {
		tb.Fatal(err)
	}
	return raw
}
