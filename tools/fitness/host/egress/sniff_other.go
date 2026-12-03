//go:build !linux

package egress

import "errors"

// Sniff needs AF_PACKET, which only Linux has; the witness runs in a Linux container.
func Sniff(string, func([]byte)) error { return errors.New("egress: packet capture is Linux-only") }
