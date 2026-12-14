package connections

import (
	"slices"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
)

// checkText is the fixed title of each check (spec section 7) and what to look at when it does not
// pass. Neither carries anything read from a directory.
var checkText = map[connection.Check][2]string{
	"V1":  {"Locate a domain controller", "No domain controller was confirmed. Check DNS SRV records and that the connector can reach a domain controller."},
	"V2":  {"Clock skew", "Check time synchronisation between the connector host and the domain controllers."},
	"V3":  {"Transport security", "The TLS connection and certificate chain could not be confirmed. Check LDAPS or StartTLS and the certificate on the domain controller."},
	"V4":  {"Kerberos authentication", "Kerberos sign-in was not confirmed. Check the service account and its keytab on the connector host."},
	"V5":  {"Directory identity", "The forest identity was not confirmed, or it belongs to another connection."},
	"V6":  {"Forest topology", "The domains and domain controllers of the forest could not be read in full."},
	"V7":  {"Over-privilege", "The service identity may hold more rights than it needs, or the question could not be answered."},
	"V8":  {"Read sufficiency", "The service identity may not be able to read what activeDIQ needs."},
	"V9":  {"Excess rights in managed OUs", "Review the delegated rights the service identity holds in managed OUs."},
	"EV1": {"Token", "A token for the application could not be confirmed. Check the application registration and its certificate."},
	"EV2": {"Tenant identity", "The tenant identity was not confirmed, or it belongs to another connection."},
	"EV3": {"Over-privilege", "The application may hold more permissions than it needs, or the question could not be answered."},
	"EV4": {"Permission sufficiency", "The application may lack a permission activeDIQ needs."},
	"EV5": {"Excess permissions", "Review the permissions of the application that activeDIQ does not need."},
}

// checkOrder sorts V1..V9 before EV1..EV5, numerically.
func checkOrder(c connection.Check) int {
	n, _ := strconv.Atoi(strings.TrimLeft(string(c), "EV"))
	if strings.HasPrefix(string(c), "EV") {
		n += 100
	}
	return n
}

// checkRows maps a recorded run to the contract's rows. The reason is the first finding code of the
// check, or a code for its outcome when it has none; a pass has neither reason nor message.
func checkRows(v connection.Verification) []api.VerificationCheck {
	names := make([]connection.Check, 0, len(v.Outcomes))
	for c := range v.Outcomes {
		names = append(names, c)
	}
	slices.SortFunc(names, func(a, b connection.Check) int { return checkOrder(a) - checkOrder(b) })
	out := make([]api.VerificationCheck, 0, len(names))
	for _, c := range names {
		row := api.VerificationCheck{Check: string(c), Title: checkText[c][0], Outcome: api.VerificationOutcome(v.Outcomes[c])}
		code := ""
		for _, f := range v.Findings {
			if f.Check == c {
				row.FindingCount++
				if code == "" {
					code = f.Code
				}
			}
		}
		if o := v.Outcomes[c]; o != connection.OutcomePass {
			if code == "" {
				code = "check_" + string(o)
			}
			msg := checkText[c][1]
			row.Reason, row.Message = &code, &msg
		}
		out = append(out, row)
	}
	return out
}
