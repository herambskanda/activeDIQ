package server

import (
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/keys"
)

func TestInstallationAuditEvent(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ok := installationEvent(keys.InstallationEvent{Action: keys.ActionCreate, Reason: "r", Version: 1, Outcome: keys.UnsealOK}, "keys.a", at)
	failed := installationEvent(keys.InstallationEvent{Action: keys.ActionUnseal, Reason: "r", Version: 9, Outcome: keys.UnsealFailed, Code: "KeyNotFound"}, "keys.b", at)
	for _, tc := range []struct {
		got     audit.Event
		kind    audit.Kind
		outcome audit.Outcome
		details []chain.Detail
	}{
		{ok, audit.Kind(keys.ActionCreate), audit.Success, []chain.Detail{{Key: "reason", Value: "r"}, {Key: "version", Value: "1"}}},
		{failed, audit.Kind(keys.ActionUnseal), audit.Failure, []chain.Detail{{Key: "code", Value: "KeyNotFound"}, {Key: "reason", Value: "r"}, {Key: "version", Value: "9"}}},
	} {
		if err := tc.got.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.got.ID, err)
		}
		if tc.got.Kind != tc.kind || tc.got.Outcome != tc.outcome || tc.got.Component != "keys" || !slices.Equal(tc.got.Details, tc.details) {
			t.Errorf("event = %+v", tc.got)
		}
	}
}
