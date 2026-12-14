package writechange_test

import (
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/accountkind"
	"github.com/skenzeriq/activediq/internal/directory/writechange"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

func TestWriteFamiliesAreR3ToR8(t *testing.T) {
	want := []connectorv1.RightsFamily{
		connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R3_USER_LIFECYCLE,
		connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R4_ACCOUNT_STATE,
		connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R5_PASSWORD_RESET,
		connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R6_GROUPS,
		connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R7_COMPUTERS,
		connectorv1.RightsFamily_RIGHTS_FAMILY_AD_R8_CONTACTS_OUS_MOVE,
	}
	if got := writechange.WriteFamilies(); !slices.Equal(got, want) {
		t.Fatalf("write families = %v", got)
	}
}

func TestEveryAccountKindHasItsFamilies(t *testing.T) {
	for _, s := range accountkind.Specs() {
		if got := writechange.Families(s.Key, 0); !slices.Equal(got, s.Families) || len(got) == 0 {
			t.Errorf("%s: families %v, want %v", s.Key, got, s.Families)
		}
	}
	if got := writechange.Families(writechange.KeyObjectCreate, 0); got != nil {
		t.Errorf("unknown class was given %v", got)
	}
	if got := writechange.Families("ad.unknown", 0); got != nil {
		t.Errorf("unknown key was given %v", got)
	}
}
