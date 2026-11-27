//go:build !windows

package sspi

import "github.com/go-ldap/ldap/v3"

// Client is the SSPI client; on this platform it cannot be constructed.
type Client struct{ ldap.GSSAPIClient }

// New always fails off Windows.
func New(_ []byte) (*Client, error) { return nil, ErrUnsupported }

// Close is a no-op.
func (*Client) Close() error { return nil }
