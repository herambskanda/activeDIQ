// Package sspi is the Windows-profile GSSAPI client (T-1020, WA1): an ldap.GSSAPIClient backed by the
// operating system's SSPI Kerberos package. It authenticates as the identity the process runs as (a gMSA
// for the MSI service), so the product stores no password and no keytab, and it binds the context to the
// DC's TLS certificate with the RFC 5929 tls-server-end-point channel binding.
//
// The package builds everywhere so its pure parts (channel-binding structure, RFC 4752 layer negotiation)
// are tested in CI; the SSPI calls are in client_windows.go and only the Windows lab proves them
// (T-1020 AC1 evidence). It never links go-ldap's gssapi package (that drags in gokrb5, which the licence
// register rejects) and never offers NTLM: only the "Kerberos" SSPI package is used, with no fallback.
package sspi

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/go-krb5/krb5/gssapi"
)

// ErrUnsupported is returned by New on a platform without SSPI.
var ErrUnsupported = errors.New("sspi: only available on Windows")

// SecChannelBindings renders cb as a Windows SEC_CHANNEL_BINDINGS structure
// (https://learn.microsoft.com/en-us/windows/win32/api/sspi/ns-sspi-sec_channel_bindings): eight
// little-endian DWORDs, initiator and acceptor fields zero (TLS bindings carry none), then the
// application data (for tls-server-end-point: the prefix plus the certificate hash).
func SecChannelBindings(cb *gssapi.ChannelBinding) ([]byte, error) {
	if cb == nil || len(cb.ApplicationData) == 0 {
		return nil, errors.New("sspi: no channel binding: refusing a bind without one")
	}
	const header = 32
	buf := make([]byte, header+len(cb.ApplicationData))
	binary.LittleEndian.PutUint32(buf[24:], uint32(len(cb.ApplicationData))) // cbApplicationDataLength
	binary.LittleEndian.PutUint32(buf[28:], header)                          // dwApplicationDataOffset
	copy(buf[header:], cb.ApplicationData)
	return buf, nil
}

// layerNone is the RFC 4752 §3.3 "no security layer" bit. AD forbids a SASL layer on top of TLS, and the
// TLS channel provides integrity and confidentiality.
const layerNone = 0x01

// SelectNoLayer validates the server's security-layer offer (the unwrapped 4 octets of RFC 4752 §3.1) and
// returns the client's reply payload: layer "none", max buffer 0, then authzid. A server that does not
// offer "none" is refused rather than negotiated down to a layer we would have to implement.
func SelectNoLayer(offer []byte, authzid string) ([]byte, error) {
	if len(offer) != 4 {
		return nil, fmt.Errorf("sspi: server security-layer offer is %d bytes, want 4", len(offer))
	}
	if offer[0]&layerNone == 0 {
		return nil, fmt.Errorf("sspi: server does not offer 'no security layer' (offer=%#02x): refusing a SASL layer on top of TLS", offer[0])
	}
	return append([]byte{layerNone, 0, 0, 0}, authzid...), nil
}
