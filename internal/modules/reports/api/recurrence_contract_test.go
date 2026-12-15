package api_test

import (
	jsonv2 "encoding/json/v2"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/reports/api"
	"github.com/skenzeriq/activediq/internal/modules/reports/schedule"
)

// A schedule answers with its stored recurrence, and each kind of the contract refuses the members of the
// others: what the domain type writes must decode as the API's ReportRecurrence.
func TestScheduleRecurrenceDecodesAsTheContract(t *testing.T) {
	start, minute := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC), 0
	for _, r := range []schedule.Recurrence{
		{Kind: "hourly", Minute: &minute},
		{Kind: "daily", Time: "08:00"},
		{Kind: "weekly", Time: "08:00", Weekdays: []int{1}},
		{Kind: "monthly_day", Time: "08:00", DayOfMonth: 1},
		{Kind: "monthly_last_day", Time: "08:00"},
		{Kind: "custom_hours", Every: 2, Start: &start},
		{Kind: "custom_days", Every: 2, Start: &start},
		{Kind: "custom_weeks", Every: 2, Start: &start},
		{Kind: "custom_months", Every: 2, Start: &start},
	} {
		b, err := jsonv2.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var out api.ReportRecurrence
		if err := jsonv2.Unmarshal(b, &out); err != nil {
			t.Errorf("%s: %s: %v", r.Kind, b, err)
		}
	}
}
