package server

import (
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/keys"
)

func TestInstallationAuditEvent(t *testing.T) {
	ok := keyEvent(keys.InstallationEvent{Action: keys.ActionCreate, Reason: "r", Version: 1, Outcome: keys.UnsealOK})
	failed := keyEvent(keys.InstallationEvent{Action: keys.ActionUnseal, Reason: "r", Version: 9, Outcome: keys.UnsealFailed, Code: "KeyNotFound"})
	for _, tc := range []struct {
		got     audit.Event
		kind    audit.Kind
		outcome audit.Outcome
		reason  string
		details []chain.Detail
	}{
		{ok, audit.Kind(keys.ActionCreate), audit.Success, "", []chain.Detail{{Key: "reason", Value: "r"}, {Key: "version", Value: "1"}}},
		{failed, audit.Kind(keys.ActionUnseal), audit.Failure, "KeyNotFound", []chain.Detail{{Key: "reason", Value: "r"}, {Key: "version", Value: "9"}}},
	} {
		if tc.got.Kind != tc.kind || tc.got.Outcome != tc.outcome || tc.got.Reason != tc.reason || tc.got.Component != "keys" || !slices.Equal(tc.got.Details, tc.details) {
			t.Errorf("event = %+v", tc.got)
		}
	}
}
