// Package dchost refuses to run the server on a domain controller (TM-TB16-T1, ADR-0002 rule 9). The MSI
// LaunchCondition (T-0635) is the first control; this is the second, because a LaunchCondition does not
// run for an administrative install (msiexec /a), a copied binary, a repair or patch ("Installed OR"), or a
// member server promoted to a DC after install.
//
// The probe is local and non-blocking: it reads the OS product type, no network, no directory query.
package dchost

import (
	"errors"
	"fmt"
	"io"
)

// Role is the machine role as far as this check cares.
type Role int

const (
	// RoleOther is a workstation, member server, standalone server or any non-Linux host.
	RoleOther Role = iota
	// RoleDomainController is a Windows domain controller (VER_NT_DOMAIN_CONTROLLER).
	RoleDomainController
)

// ErrDomainController is returned by Check on a DC. Its text is the operator-facing message.
var ErrDomainController = errors.New("refusing to start: this host is an Active Directory domain controller (Tier 0); " +
	"the activeDIQ server must run on a dedicated member server, never on a domain controller (ADR-0002 rule 9, TM-TB16-T1)")

// Probe reports the role of this host.
type Probe func() (Role, error)

// Check runs probe and returns ErrDomainController on a DC. It fails closed: when the role cannot be
// determined it returns an error, because a server on Tier 0 is the worse outcome. Call it before any
// listener is opened or any credential or configuration secret is read.
func Check(probe Probe) error {
	role, err := probe()
	if err != nil {
		return fmt.Errorf("refusing to start: cannot determine whether this host is a domain controller: %w", err)
	}
	if role == RoleDomainController {
		return ErrDomainController
	}
	return nil
}

// Enforce is Check with the host's real probe. On refusal it prints the message to w and records a
// security event (best effort; see report), and returns the process exit code: 0 to continue, 3 to stop.
func Enforce(w io.Writer) int {
	return enforce(hostProbe, w, report)
}

func enforce(probe Probe, w io.Writer, rec func(error)) int {
	err := Check(probe)
	if err == nil {
		return 0
	}
	fmt.Fprintln(w, "server:", err)
	rec(err)
	return 3
}
