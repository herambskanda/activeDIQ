package helpdesk

import (
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// stepUpActions are the Actions a verified caller may stand in for (TM-D16, ENH-09 §4.15): the account-state
// Actions whose StepUp the caller, not the technician, answers. Anything else needs the technician's own MFA.
// The IDs are the ad module's; this package cannot import a sibling module (ADR-0003 rule 2).
var stepUpActions = map[string]bool{
	"ad.user.resetPassword": true,
	"ad.user.unlock":        true,
}

// enrolmentResetActions are the Actions that revoke a user's authenticator enrolment (ENH-09 §6.4). The ID is
// reserved for the technician-reset ticket; it is not in stepUpActions yet. A TOTP may never verify the caller
// for the reset of that same TOTP (AC-ENR-7), so Authorise refuses the pair whatever stepUpActions later holds.
var enrolmentResetActions = map[string]bool{
	"authn.enrolment.reset": true,
}

// factorMayAuthorise is the rule that the factor being reset cannot vouch for its own reset.
func factorMayAuthorise(f Factor, action string) bool {
	return !(f == FactorTOTP && enrolmentResetActions[action])
}

// Grant is a spent, verified challenge. Only Authorise builds one, so holding a Grant is the proof that a
// caller was verified for this technician, target, operation and the fixed set of Actions that operation
// runs. The help desk's "Reset & unlock" is one operation of two Actions (ADM-136, ENH-09 4.16): one
// challenge, spent once, covers exactly those Actions under that operation ID and nothing else.
type Grant struct {
	tenant     tenant.ID
	technician string
	target     Target
	actions    []string // sorted, de-duplicated, each in stepUpActions
	operation  step.OperationID
	factor     Factor
	challenge  string
}

// Factor is the factor that verified the caller, for the audit trail.
func (g Grant) Factor() Factor { return g.factor }

// ChallengeID names the challenge the Grant came from.
func (g Grant) ChallengeID() string { return g.challenge }

// Actions are the Actions the Grant covers, for the audit trail.
func (g Grant) Actions() []string { return append([]string(nil), g.actions...) }

// Bind returns req with its step-up satisfied by the verified caller. It refuses a request that is not one
// the challenge was spent on: another tenant, requester, operation or target, or an Action outside the set
// the Grant was issued for.
func (g Grant) Bind(req operation.Request) (operation.Request, error) {
	if g.challenge == "" {
		return req, ErrRefused
	}
	if req.Tenant != g.tenant || string(req.Actor.Requester.ID) != g.technician || !slices.Contains(g.actions, string(req.Action)) || req.Operation != g.operation {
		return req, ErrRefused
	}
	var in struct {
		ConnectionID string `json:"connectionId"`
		ObjectGUID   string `json:"objectGuid"`
	}
	if err := json.Unmarshal(req.Input, &in, json.RejectUnknownMembers(false)); err != nil ||
		lower(in.ConnectionID) != g.target.ConnectionID || lower(in.ObjectGUID) != g.target.ObjectGUID {
		return req, ErrRefused
	}
	req.FreshStepUp = true
	return req, nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validUUID(s string) bool { return uuidRe.MatchString(s) }
func lower(s string) string   { return strings.ToLower(s) }
func itoa(n int) string       { return strconv.Itoa(n) }

func contains(fs []Factor, f Factor) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("helpdesk: no entropy: %w", err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
