package ad

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-krb5/krb5/client"
	"github.com/go-krb5/krb5/config"
	krb5gssapi "github.com/go-krb5/krb5/gssapi"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/etypeID"
	"github.com/go-krb5/krb5/keytab"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad/gssapi"
	"github.com/skenzeriq/activediq/internal/connector/ad/sspi"
	"github.com/skenzeriq/activediq/internal/platform/secret"
)

// Kerberos is the primary connector identity (threat-model TM-TB3-T3, feasibility §2.4): a keytab
// for a gMSA-derived or service account, used for a SASL GSSAPI bind over LDAPS. Every bind carries
// the RFC 5929 tls-server-end-point channel binding of the certificate the DC actually presented,
// and negotiates security layer "none" (AD forbids a SASL layer on top of TLS; TLS protects the
// channel). Set it instead of Credential.
type Kerberos struct {
	Principal string        // account name in the keytab, without the realm (for a gMSA: name$)
	Realm     string        // Kerberos realm, upper case DNS domain name
	Keytab    secret.Secret // keytab file contents; exposed only while the Kerberos client is built
	// KDCs are host or host:port (default 88). Empty means DNS SRV discovery for the realm.
	KDCs []string
	// Integrated (Windows server profile only, T-1020) binds with SSPI as the identity the process runs
	// as, normally a gMSA: no keytab and no password exist in the product. Principal, Realm, Keytab and
	// KDCs must then be empty. The channel binding is built exactly as for a keytab bind.
	Integrated bool
}

func (Kerberos) String() string   { return "ad.Kerberos{redacted}" }
func (Kerberos) GoString() string { return "ad.Kerberos{redacted}" }

var (
	realmRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$`)
	// A principal name is placed in no config text, but keep it to what AD accepts in a keytab.
	principalRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$`)
)

func (k Kerberos) validate() error {
	if k.Integrated {
		if k.Principal != "" || k.Realm != "" || !k.Keytab.IsEmpty() || len(k.KDCs) > 0 {
			return fail(CodeInvalidArgument, "an integrated kerberos identity takes no principal, realm, keytab or KDC", nil)
		}
		if !integratedSupported {
			return fail(CodeInvalidArgument, "an integrated kerberos identity needs the Windows server profile", nil)
		}
		return nil
	}
	if !principalRe.MatchString(k.Principal) || !realmRe.MatchString(k.Realm) || k.Keytab.IsEmpty() {
		return fail(CodeInvalidArgument, "kerberos identity needs principal, realm and keytab", nil)
	}
	for _, kdc := range k.KDCs {
		h, p := splitKDC(kdc)
		if h == "" || (!realmRe.MatchString(h) && !isIP(h)) {
			return fail(CodeInvalidArgument, "kerberos KDC must be host or host:port", nil)
		}
		if p != "" && !isPort(p) {
			return fail(CodeInvalidArgument, "kerberos KDC port invalid", nil)
		}
	}
	return nil
}

func isIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

func isPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n > 0 && n < 65536
}

func splitKDC(s string) (host, port string) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return s, ""
}

// krb5Config builds the client configuration as a typed struct: no krb5.conf text is formatted
// from realm or KDC input, so no input can add a stanza or a relation. Only AES enctypes are
// requested: RC4 is never offered.
func (k Kerberos) krb5Config() *config.Config {
	c := config.New()
	aesNames := []string{"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96"}
	aesIDs := []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96}
	ld := &c.LibDefaults
	ld.DefaultRealm = k.Realm
	ld.DNSLookupKDC = len(k.KDCs) == 0
	ld.DNSLookupRealm = false
	ld.UDPPreferenceLimit = 1
	ld.DefaultTktEnctypes = append([]string(nil), aesNames...)
	ld.DefaultTGSEnctypes = append([]string(nil), aesNames...)
	ld.PermittedEnctypes = append([]string(nil), aesNames...)
	ld.DefaultTktEnctypeIDs = append([]int32(nil), aesIDs...)
	ld.DefaultTGSEnctypeIDs = append([]int32(nil), aesIDs...)
	ld.PermittedEnctypeIDs = append([]int32(nil), aesIDs...)
	if len(k.KDCs) > 0 {
		r := config.Realm{Realm: k.Realm}
		for _, kdc := range k.KDCs {
			h, p := splitKDC(kdc)
			if p == "" {
				p = "88"
			}
			r.KDC = append(r.KDC, net.JoinHostPort(h, p))
		}
		c.Realms = []config.Realm{r}
	}
	return c
}

// bindGSSAPI performs the SASL GSSAPI bind on conn. spnHost is the DC's DNS name (never an IP
// literal: the SPN is ldap/<fqdn>); the channel binding comes from conn's own TLS state.
func bindGSSAPI(conn *ldap.Conn, k Kerberos, spnHost string) error {
	if isIP(spnHost) {
		return fail(CodeInvalidArgument, "GSSAPI needs the DC's DNS name (set ServerName), not an IP address", nil)
	}
	state, ok := conn.TLSConnectionState()
	cb, err := gssapi.ChannelBindingFromTLS(state, ok)
	if err != nil {
		return fail(CodeBindFailed, "no channel binding", nil)
	}
	if k.Integrated {
		return bindSSPI(conn, cb, spnHost)
	}
	return bindWithKeytab(conn, k, cb, spnHost)
}

// bindSSPI runs the SASL GSSAPI handshake through the Windows SSPI Kerberos package as the process
// identity. It is the only other GSSAPIBind call site, in the same function as the keytab path, so the
// channel binding is always built first.
func bindSSPI(conn *ldap.Conn, cb *krb5gssapi.ChannelBinding, spnHost string) error {
	cbs, err := sspi.SecChannelBindings(cb)
	if err != nil {
		return fail(CodeBindFailed, "no channel binding", nil)
	}
	c, err := sspi.New(cbs)
	if err != nil {
		return fail(CodeBindFailed, "sspi unavailable", nil)
	}
	defer c.Close()
	spn := "ldap/" + strings.ToLower(strings.TrimSuffix(spnHost, "."))
	if err := conn.GSSAPIBind(c, spn, ""); err != nil {
		if le, ok := err.(*ldap.Error); ok {
			return fail(CodeBindFailed, "ldap result "+fmt.Sprint(int(le.ResultCode)), nil)
		}
		return fail(CodeBindFailed, "gssapi handshake failed", nil)
	}
	return nil
}

// bindWithKeytab parses the keytab, runs the handshake and wipes the parsed keys on every path.
func bindWithKeytab(conn *ldap.Conn, k Kerberos, cb *krb5gssapi.ChannelBinding, spnHost string) error {
	conf := k.krb5Config()
	var kt *keytab.Keytab
	var ktErr error
	k.Keytab.Expose(func(b []byte) {
		kt = keytab.New()
		ktErr = kt.Unmarshal(b)
	})
	defer zeroKeytab(kt)
	if ktErr != nil {
		return fail(CodeInvalidArgument, "keytab unreadable", nil)
	}
	if err := dropNonAESKeys(kt); err != nil {
		return err
	}
	if keytabParsed != nil {
		keytabParsed(kt)
	}
	return gssapiHandshake(conn, k, kt, conf, cb, spnHost)
}

// dropNonAESKeys removes every keytab entry whose key is not AES (etype 17 or 18, the only ones
// krb5Config requests) and wipes the removed keys. The pinned go-krb5 does not enforce
// PermittedEnctypes: it takes the pre-authentication etype from the ETYPE-INFO2 of an
// unauthenticated KRB-ERROR and the reply key from the AS-REP's etype, so a rogue or on-path KDC
// could otherwise make the client encrypt its timestamp with the account's RC4 key (the NT hash)
// and hand an offline-crackable blob to an attacker (T-0856, TM-TB3-T14). With no RC4 key in the
// keytab the client cannot answer such a request at all. A keytab left with no AES key is refused.
func dropNonAESKeys(kt *keytab.Keytab) error {
	kept := kt.Entries[:0]
	for _, e := range kt.Entries {
		if e.Key.KeyType == etypeID.AES256_CTS_HMAC_SHA1_96 || e.Key.KeyType == etypeID.AES128_CTS_HMAC_SHA1_96 {
			kept = append(kept, e)
			continue
		}
		clear(e.Key.KeyValue)
	}
	clear(kt.Entries[len(kept):]) // drop the stale struct copies left behind by the compaction
	kt.Entries = kept
	if len(kept) == 0 {
		return fail(CodeInvalidArgument, "keytab has no AES keys", nil)
	}
	return nil
}

// checkKeytab parses the keytab only to refuse an unusable one before any network traffic; the
// parsed copy is wiped before it returns.
func (k Kerberos) checkKeytab() error {
	var kt *keytab.Keytab
	var ktErr error
	k.Keytab.Expose(func(b []byte) {
		kt = keytab.New()
		ktErr = kt.Unmarshal(b)
	})
	defer zeroKeytab(kt)
	if ktErr != nil {
		return fail(CodeInvalidArgument, "keytab unreadable", nil)
	}
	return dropNonAESKeys(kt)
}

// keytabParsed is a test seam: it receives the parsed keytab so a test can inspect it after the
// bind returns. It is nil in production.
var keytabParsed func(*keytab.Keytab)

// zeroKeytab wipes every parsed key in kt. The Secret holding the keytab bytes is wiped by its
// owner; this clears the parsed copy, which the Kerberos client otherwise leaves on the heap.
func zeroKeytab(kt *keytab.Keytab) {
	if kt == nil {
		return
	}
	for i := range kt.Entries {
		clear(kt.Entries[i].Key.KeyValue)
	}
}

// newKerberosClient builds the Kerberos client with PA-REQ-ENC-PA-REP (RFC 6806 FAST negotiation) switched
// off. A Windows Server 2025 KDC answers that request by setting the EncPARep flag in the AS-REP without
// PA-FX-FAST in the encrypted pa-data, and go-krb5's AS-REP check (messages/kdc_rep.go) then fails the login
// with "KDC did not respond appropriately to FAST negotiation" (T-0846). We use no FAST armor, so nothing
// else depends on the negotiation; Samba never sets the flag, so only a Windows lab proves this path.
func newKerberosClient(k Kerberos, kt *keytab.Keytab, conf *config.Config) *client.Client {
	return client.NewWithKeytab(k.Principal, k.Realm, kt, conf, client.DisablePAFXFAST(true))
}

func gssapiHandshake(conn *ldap.Conn, k Kerberos, kt *keytab.Keytab, conf *config.Config, cb *krb5gssapi.ChannelBinding, spnHost string) error {
	krb := newKerberosClient(k, kt, conf)
	defer krb.Destroy()
	g := gssapi.New(krb, cb)
	spn := "ldap/" + strings.ToLower(strings.TrimSuffix(spnHost, "."))
	if err := conn.GSSAPIBind(g, spn, ""); err != nil {
		if le, ok := err.(*ldap.Error); ok {
			return fail(CodeBindFailed, "ldap result "+fmt.Sprint(int(le.ResultCode)), nil)
		}
		return classifyHandshakeError(err)
	}
	return nil
}

// kdcClass is how a KDC KRB-ERROR is treated by the caller.
type kdcClass int

const (
	kdcUnlisted  kdcClass = iota // not in the table: back off, count, latch after repeats
	kdcRefused                   // the credential is refused: binding again counts towards lockout
	kdcTransient                 // not the credential's fault: back off
)

// classifyKDCCode is the closed table of KRB-ERROR codes (RFC 4120 section 7.5.9), confirmed against
// the pinned go-krb5 constants and the Samba lab (evidence: knowledge/development/evidence/m2a-f1-s1-krb-errors.md).
func classifyKDCCode(code int32) kdcClass {
	switch code {
	case errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, errorcode.KDC_ERR_C_OLD_MAST_KVNO, errorcode.KDC_ERR_CLIENT_REVOKED,
		errorcode.KDC_ERR_KEY_EXPIRED, errorcode.KDC_ERR_PREAUTH_FAILED, errorcode.KRB_AP_ERR_BAD_INTEGRITY,
		// go-krb5 answers a PREAUTH_REQUIRED itself, so one that reaches us persisted after its retry.
		errorcode.KDC_ERR_ETYPE_NOSUPP, errorcode.KDC_ERR_PREAUTH_REQUIRED:
		return kdcRefused
	case errorcode.KRB_AP_ERR_SKEW, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, errorcode.KDC_ERR_SVC_UNAVAILABLE:
		return kdcTransient
	}
	return kdcUnlisted
}

// krbCodeRe matches the text of messages.KRBError.Error: "KRB Error: (24) KDC_ERR_..." or, for a code
// the library does not know, "KRB Error: Unknown ErrorCode 99".
var krbCodeRe = regexp.MustCompile(`KRB Error: (?:\((\d{1,9})\)|Unknown ErrorCode (\d{1,9}))`)

// krbErrorCode returns the KDC error code behind err. The pinned go-krb5 flattens a KRB-ERROR from
// the AS exchange into a krberror string (no Unwrap), so the typed value is used where it survives
// and the "KRB Error:" text otherwise. The library puts the principal and SPN text before the KDC's
// own error, so the LAST match is the KDC's code, never a look-alike inside a principal name (the
// KDC's own e-text follows its code, but the KDC already chooses the code, so it gains nothing).
// ok is false when err carries no KDC code (a network failure, say).
func krbErrorCode(err error) (int32, bool) {
	if err == nil {
		return 0, false
	}
	var ke messages.KRBError
	if errors.As(err, &ke) {
		return ke.ErrorCode, true
	}
	all := krbCodeRe.FindAllStringSubmatch(err.Error(), -1)
	if len(all) == 0 {
		return 0, false
	}
	m := all[len(all)-1]
	digits := m[1]
	if digits == "" {
		digits = m[2]
	}
	n, perr := strconv.ParseInt(digits, 10, 32)
	if perr != nil {
		return 0, false
	}
	return int32(n), true
}

// replyNotDecryptable is the pinned go-krb5's text when the KDC accepted the pre-authentication but the
// keytab holds no key for the kvno and etype of the AS-REP (client/as_xchange.go). It is transient, not
// a refusal: a key rotation or replication lag gives the same text with a correct keytab, and the KDC
// counted no failed pre-authentication. The lab test TestLabKeytabWrongKvnoIsTransient pins it.
const replyNotDecryptable = "AS_REP is not valid or client password/keytab incorrect"

// classifyHandshakeError turns a non-LDAP handshake failure into the package error. The text is
// fixed and value-free: only a numeric KDC code is added, never the library's text, which carries
// the principal, realm and SPN.
func classifyHandshakeError(err error) error {
	code, ok := krbErrorCode(err)
	if !ok {
		if strings.Contains(err.Error(), replyNotDecryptable) {
			return fail(CodeBindFailed, "kerberos reply not decryptable", nil)
		}
		return fail(CodeBindFailed, "gssapi handshake failed", nil)
	}
	n := strconv.Itoa(int(code))
	switch classifyKDCCode(code) {
	case kdcRefused:
		e := fail(CodeBindFailed, "kerberos credential refused (kdc code "+n+")", nil).(*Error)
		e.refused = true
		return e
	case kdcTransient:
		return fail(CodeBindFailed, "kerberos kdc error (kdc code "+n+")", nil)
	}
	e := fail(CodeBindFailed, "kerberos kdc error not classified (kdc code "+n+")", nil).(*Error)
	e.unclassified = true
	return e
}
