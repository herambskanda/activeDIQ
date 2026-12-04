// Package hardening builds the plans the hardening wizard (ENH-08) hands to a customer
// administrator. A plan is data for a human to review and apply with their own credential in a
// one-time elevated session (TM-D3): activeDIQ never holds WRITE_DAC or WRITE_OWNER and never
// applies one. Every security descriptor in a plan is built with the typed primitive
// (internal/directory/sd); there is no SDDL text and no dsacls command line anywhere in a plan.
package hardening
