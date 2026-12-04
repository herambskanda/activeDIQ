//go:build !windows

package dchost

// hostProbe is RoleOther off Windows: a domain controller is a Windows concept, and the Linux server
// target (linux-oci) cannot be one.
func hostProbe() (Role, error) { return RoleOther, nil }

// report logs to stderr only; the refusal message has already been printed.
func report(error) {}
