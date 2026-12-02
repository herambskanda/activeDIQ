//go:build windows

package dchost

import (
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/eventlog"
)

// eventSource is the Application-log source for the refusal event. Event ID 1 (error): the server was
// started on a domain controller and refused. An unregistered source still records the event; the MSI
// registers it.
const eventSource = "activeDIQ Server"

const eventIDDCRefused = 1

// verNTDomainController is VER_NT_DOMAIN_CONTROLLER; x/sys/windows does not define it.
const verNTDomainController = 0x2

// hostProbe reads wProductType through RtlGetVersion, which is not subject to manifest version lying.
// VER_NT_DOMAIN_CONTROLLER is 0x2 (VER_NT_WORKSTATION 1, VER_NT_SERVER 3):
// https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-osversioninfoexw
// It covers every DC role, including a read-only DC. It does no I/O.
func hostProbe() (Role, error) {
	return roleFromProductType(windows.RtlGetVersion().ProductType), nil
}

func roleFromProductType(pt byte) Role {
	if pt == verNTDomainController {
		return RoleDomainController
	}
	return RoleOther
}

// report writes the security event to the Windows Application log; failure to log never changes the
// refusal.
func report(err error) {
	l, oerr := eventlog.Open(eventSource)
	if oerr != nil {
		return
	}
	defer l.Close()
	_ = l.Error(eventIDDCRefused, fmt.Sprintf("activeDIQ server refused to start on a domain controller (TM-TB16-T1): %v", err))
}
