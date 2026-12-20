package workflow

import (
	"slices"
	"testing"
)

func TestActionTitleAndSearch(t *testing.T) {
	if got := actionTitle("ad.user.create"); got != "Create user" {
		t.Errorf("title = %q", got)
	}
	if got := actionTitle("test.unknown"); got != "test.unknown" {
		t.Errorf("an action without a title shows its id, got %q", got)
	}
	if got := kindsTitled("unlock ACC"); !slices.Equal(got, []string{"ad.user.unlock"}) {
		t.Errorf("kindsTitled = %v", got)
	}
}
