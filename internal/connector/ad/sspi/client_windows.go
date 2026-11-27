//go:build windows

package sspi

import (
	"errors"
	"fmt"

	"github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/kerberos"
)

// kerbWrapNoEncrypt is SECQOP_WRAP_NO_ENCRYPT: sign, do not seal (RFC 4752 wrap with conf_flag FALSE).
const kerbWrapNoEncrypt = 0x80000001

// Client implements ldap.GSSAPIClient with the SSPI Kerberos package. One Client serves one bind.
type Client struct {
	creds *sspi.Credentials
	ctx   *kerberos.ClientContext
	cbs   []byte // SEC_CHANNEL_BINDINGS
}

// New acquires the credentials of the identity this process runs as (no password is supplied or stored)
// and binds the context to cbs, the SEC_CHANNEL_BINDINGS from SecChannelBindings.
func New(cbs []byte) (*Client, error) {
	if len(cbs) == 0 {
		return nil, errors.New("sspi: no channel binding: refusing a bind without one")
	}
	creds, err := kerberos.AcquireCurrentUserCredentials()
	if err != nil {
		return nil, fmt.Errorf("sspi: acquire process credentials: %w", err)
	}
	return &Client{creds: creds, cbs: cbs}, nil
}

// InitSecContext implements ldap.GSSAPIClient.
func (c *Client) InitSecContext(target string, token []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, token, nil)
}

// InitSecContextWithOptions implements ldap.GSSAPIClient. apOptions are ignored: SSPI decides them.
func (c *Client) InitSecContextWithOptions(target string, token []byte, _ []int) ([]byte, bool, error) {
	if token == nil {
		flags := uint32(sspi.ISC_REQ_INTEGRITY | sspi.ISC_REQ_CONFIDENTIALITY | sspi.ISC_REQ_MUTUAL_AUTH)
		ctx, done, out, err := kerberos.NewClientContextWithChannelBindings(c.creds, target, flags, c.cbs)
		if err != nil {
			return nil, false, fmt.Errorf("sspi: initiate: %w", err)
		}
		c.ctx = ctx
		return out, !done, nil
	}
	if c.ctx == nil {
		return nil, false, errors.New("sspi: no context")
	}
	done, out, err := c.ctx.Update(token)
	if err != nil {
		return nil, false, fmt.Errorf("sspi: update: %w", err)
	}
	if err := c.ctx.VerifyFlags(); err != nil {
		return nil, false, fmt.Errorf("sspi: context flags: %w", err)
	}
	return out, !done, nil
}

// NegotiateSaslAuth implements ldap.GSSAPIClient: RFC 4752 §3.1 second round; only layer "none" is selected.
func (c *Client) NegotiateSaslAuth(in []byte, authzid string) ([]byte, error) {
	if c.ctx == nil {
		return nil, errors.New("sspi: no context")
	}
	qop, offer, err := c.ctx.DecryptMessage(in, 0)
	if err != nil {
		return nil, fmt.Errorf("sspi: server security-layer offer: %w", err)
	}
	if qop&kerbWrapNoEncrypt == 0 {
		return nil, errors.New("sspi: server offer is sealed; RFC 4752 requires an integrity-only wrap token")
	}
	reply, err := SelectNoLayer(offer, authzid)
	if err != nil {
		return nil, err
	}
	out, err := c.ctx.EncryptMessage(reply, kerbWrapNoEncrypt, 0)
	if err != nil {
		return nil, fmt.Errorf("sspi: wrap reply: %w", err)
	}
	return out, nil
}

// DeleteSecContext implements ldap.GSSAPIClient.
func (c *Client) DeleteSecContext() error {
	err := c.ctx.Release() // nil-safe
	c.ctx = nil
	return err
}

// Close releases the context and the credentials handle.
func (c *Client) Close() error {
	e1 := c.DeleteSecContext()
	e2 := c.creds.Release()
	if e1 != nil {
		return e1
	}
	return e2
}
