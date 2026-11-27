//go:build !windows

package ad

// integratedSupported: the SSPI adapter exists on the Windows server profile only.
const integratedSupported = false
