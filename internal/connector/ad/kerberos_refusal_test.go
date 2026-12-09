package ad

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-krb5/krb5/asn1tools"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// codeKDC is a TCP KDC that answers every AS-REQ with one fixed KRB-ERROR code. The error travels
// through the real go-krb5 client and the real gssapiHandshake, so the test pins what the pinned
// library does with a KDC refusal (T-M2a-F1 S1 spike): its typed error is flattened to text.
type codeKDC struct {
	ln       net.Listener
	requests int
}

func newCodeKDC(t *testing.T, code int32) *codeKDC {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	k := &codeKDC{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				hb := make([]byte, 4)
				if _, err := io.ReadFull(c, hb); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint32(hb))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				kerr := messages.NewKRBError(types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{"krbtgt", "LAB.ACTIVEDIQ.TEST"}},
					"LAB.ACTIVEDIQ.TEST", code, "")
				// A real KDC lists the etypes it will accept in ETYPE-INFO2; without it go-krb5 cannot
				// build its pre-authentication retry and fails before the second request.
				info, err := asn1tools.Marshal(types.ETypeInfo2{{EType: etypeID.AES256_CTS_HMAC_SHA1_96}})
				if err != nil {
					return
				}
				kerr.EData, err = asn1tools.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}})
				if err != nil {
					return
				}
				out, err := kerr.Marshal()
				if err != nil {
					return
				}
				rh := make([]byte, 4)
				binary.BigEndian.PutUint32(rh, uint32(len(out)))
				c.Write(append(rh, out...))
			}()
		}
	}()
	return k
}

func handshakeAgainst(t *testing.T, code int32) error {
	t.Helper()
	kdc := newCodeKDC(t, code)
	k := goodKrb()
	k.KDCs = []string{kdc.ln.Addr().String()}
	kt := mixedKeytab(t, etypeID.AES256_CTS_HMAC_SHA1_96)
	defer zeroKeytab(kt)
	return gssapiHandshake(deadConn(t), k, kt, k.krb5Config(), testChannelBinding(t), "dc1.lab.activediq.test")
}

// The closed table of decision 2. A listed refusal latches, a listed transient backs off, anything
// else is unclassified.
func TestKDCErrorClassTable(t *testing.T) {
	refused := []int32{
		errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, errorcode.KDC_ERR_C_OLD_MAST_KVNO, errorcode.KDC_ERR_CLIENT_REVOKED,
		errorcode.KDC_ERR_KEY_EXPIRED, errorcode.KDC_ERR_PREAUTH_FAILED, errorcode.KRB_AP_ERR_BAD_INTEGRITY,
		errorcode.KDC_ERR_ETYPE_NOSUPP, errorcode.KDC_ERR_PREAUTH_REQUIRED,
	}
	transient := []int32{errorcode.KRB_AP_ERR_SKEW, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, errorcode.KDC_ERR_SVC_UNAVAILABLE}
	for _, c := range refused {
		if got := classifyKDCCode(c); got != kdcRefused {
			t.Errorf("code %d: class %v, want refused", c, got)
		}
	}
	for _, c := range transient {
		if got := classifyKDCCode(c); got != kdcTransient {
			t.Errorf("code %d: class %v, want transient", c, got)
		}
	}
	for _, c := range []int32{errorcode.KDC_ERR_POLICY, errorcode.KDC_ERR_NAME_EXP, 99, 0} {
		if got := classifyKDCCode(c); got != kdcUnlisted {
			t.Errorf("code %d: class %v, want unlisted", c, got)
		}
	}
}

// Each KRB-ERROR the KDC sends comes out of the real handshake as the right class, with no
// principal, realm, key or KDC text in the error.
func TestHandshakeClassifiesKDCError(t *testing.T) {
	cases := []struct {
		name         string
		code         int32
		refused      bool
		unclassified bool
	}{
		{"wrong key", errorcode.KDC_ERR_PREAUTH_FAILED, true, false},
		{"unknown principal", errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, true, false},
		{"account revoked", errorcode.KDC_ERR_CLIENT_REVOKED, true, false},
		{"key expired", errorcode.KDC_ERR_KEY_EXPIRED, true, false},
		{"clock skew", errorcode.KRB_AP_ERR_SKEW, false, false},
		{"unlisted policy error", errorcode.KDC_ERR_POLICY, false, true},
		{"unknown code", 99, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := handshakeAgainst(t, tc.code)
			if err == nil {
				t.Fatal("handshake succeeded against an erroring KDC")
			}
			if CodeOf(err) != CodeBindFailed {
				t.Fatalf("code %q, want %q", CodeOf(err), CodeBindFailed)
			}
			if CredentialRefused(err) != tc.refused {
				t.Errorf("CredentialRefused = %v, want %v (%v)", CredentialRefused(err), tc.refused, err)
			}
			if CredentialUnclassified(err) != tc.unclassified {
				t.Errorf("CredentialUnclassified = %v, want %v (%v)", CredentialUnclassified(err), tc.unclassified, err)
			}
			if tc.refused && tc.unclassified {
				t.Fatal("bad case")
			}
			for _, secretish := range []string{"svc-activediq", "LAB.ACTIVEDIQ", "127.0.0.1", "krbtgt", "dc1.lab"} {
				if strings.Contains(err.Error(), secretish) {
					t.Errorf("error text carries %q: %v", secretish, err)
				}
			}
		})
	}
}

// A KDC that is not there is a network failure: neither refused nor unclassified.
func TestHandshakeKDCDownIsNeitherRefusedNorUnclassified(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens now
	k := goodKrb()
	k.KDCs = []string{addr}
	kt := mixedKeytab(t, etypeID.AES256_CTS_HMAC_SHA1_96)
	defer zeroKeytab(kt)
	err = gssapiHandshake(deadConn(t), k, kt, k.krb5Config(), testChannelBinding(t), "dc1.lab.activediq.test")
	if err == nil || CodeOf(err) != CodeBindFailed {
		t.Fatalf("want BIND_FAILED, got %v", err)
	}
	if CredentialRefused(err) || CredentialUnclassified(err) {
		t.Errorf("a down KDC must be neither refused nor unclassified: %v", err)
	}
}

func TestCredentialUnclassified(t *testing.T) {
	if CredentialUnclassified(nil) {
		t.Error("nil")
	}
	if CredentialUnclassified(errors.New("dial tcp: i/o timeout")) {
		t.Error("a plain network error is not unclassified")
	}
	if CredentialUnclassified(fail(CodeBindFailed, "gssapi handshake failed", nil)) {
		t.Error("a bind failure with no KDC code is not unclassified")
	}
	if !CredentialUnclassified(fmt.Errorf("wrapped: %w", &Error{Code: CodeBindFailed, unclassified: true})) {
		t.Error("a wrapped unclassified error must be found")
	}
	if CredentialUnclassified(&Error{Code: CodeBindFailed, refused: true}) {
		t.Error("a refusal is not unclassified")
	}
}

// krbErrorCode reads the KDC code from the text go-krb5 flattens a KRB-ERROR into, and from the
// typed error where it survives.
func TestKRBErrorCodeExtraction(t *testing.T) {
	typed := messages.KRBError{ErrorCode: errorcode.KDC_ERR_PREAUTH_FAILED}
	flat := errors.New("could not get valid TGT: [Root cause: KDC_Error] KDC_Error: AS Exchange Error: kerberos error response from KDC: KRB Error: (24) KDC_ERR_PREAUTH_FAILED Pre-authentication information was invalid")
	unknown := errors.New("KDC_Error: x: KRB Error: Unknown ErrorCode 99")
	for _, tc := range []struct {
		err  error
		want int32
		ok   bool
	}{
		{fmt.Errorf("w: %w", typed), 24, true},
		{flat, 24, true},
		{unknown, 99, true},
		// The principal and SPN text come before the KDC's own error, so a look-alike in them must not win.
		{errors.New(`service ticket for "svc KRB Error: (7) x@EXAMPLE": [Root cause: KDC_Error] KDC_Error: AS Exchange Error: kerberos error response from KDC: KRB Error: (24) KDC_ERR_PREAUTH_FAILED Pre-authentication information was invalid`), 24, true},
		{errors.New("communication error with KDC via TCP: connection refused"), 0, false},
		{errors.New("KRB Error: (notanumber) x"), 0, false},
		{nil, 0, false},
	} {
		got, ok := krbErrorCode(tc.err)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%v: got (%d,%v), want (%d,%v)", tc.err, got, ok, tc.want, tc.ok)
		}
	}
}

// A KDC that accepts the pre-authentication but whose reply the keytab cannot open (no entry for
// the kvno and etype the KDC used) fails inside go-krb5 with no KDC code. It is transient, never a
// latch: a rotation or replication lag gives the same text with a correct keytab, and it moves no
// lockout counter (orchestrator decision 2026-12-09). The text below is what the pinned library
// returns (recorded on Samba in the lab test TestLabKeytabWrongKvnoIsTransient).
func TestReplyNotDecryptableIsTransient(t *testing.T) {
	raw := errors.New(`service ticket for "ldap/dc1.example": [Root cause: Decrypting_Error] KRBMessage_Handling_Error: AS Exchange Error: AS_REP is not valid or client password/keytab incorrect < Decrypting_Error: error decrypting EncPart of AS_REP < Decrypting_Error: error decrypting AS_REP encrypted part: matching key not found in keytab. Looking for "svc" realm: EXAMPLE kvno: 3 etype: 18`)
	err := classifyHandshakeError(raw)
	if CredentialRefused(err) || CredentialUnclassified(err) || CodeOf(err) != CodeBindFailed {
		t.Fatalf("want a plain transient bind failure, got %v", err)
	}
	for _, leak := range []string{"svc", "EXAMPLE", "dc1", "kvno"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error text carries %q: %v", leak, err)
		}
	}
}
