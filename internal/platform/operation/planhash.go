package operation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

// PlanHashOf is the hash an approval binds (ADR-0005 rule 9, A2): the Action, its version, the planned
// steps in phase order and whether the plan needs step-up. stepUp is omitted when false.
func PlanHashOf(d Descriptor, steps []StepPlan, stepUp bool) (string, error) {
	type hashed struct {
		Action  ActionID
		Version int
		Steps   []StepPlan
		StepUp  bool `json:",omitzero"`
	}
	b, err := json.Marshal(hashed{d.ID, d.Version, steps, stepUp}, planHashOpts...)
	if err != nil {
		return "", fmt.Errorf("%w: plan does not encode", ErrInvalid)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// planHashOpts keeps the plan-hash bytes those of the v1 encoder (nil slices and maps as null, HTML
// escaping on) with map keys sorted, so a hash recorded before the json/v2 move still verifies.
var planHashOpts = []json.Options{json.Deterministic(true), json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true), jsontext.EscapeForHTML(true)}
