package report_test

import (
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/report"
)

// refMask is the independent reference of RP13. It does not walk the 168 UTC hours the way HourMask
// does: it walks local calendar dates around the UTC week, lists the permitted local (date, hour)
// pairs of the window (the tail of a wrapping window belongs to the next date), converts each pair to
// an instant with time.Date, and sets the bit of that instant if it falls inside the UTC week.
func refMask(t *testing.T, zone string, days []time.Weekday, start, end int, now time.Time) report.Mask168 {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	u := now.UTC()
	weekStart := time.Date(u.Year(), u.Month(), u.Day()-int(u.Weekday()), 0, 0, 0, 0, time.UTC)
	var m report.Mask168
	for d := -2; d < 10; d++ { // local dates from two days before the UTC week to two days after it
		date := weekStart.AddDate(0, 0, d)
		in := false
		for _, wd := range days {
			if wd == date.Weekday() {
				in = true
			}
		}
		if !in {
			continue
		}
		type hr struct{ dayOff, h int }
		var hours []hr
		if start < end {
			for h := start; h < end; h++ {
				hours = append(hours, hr{0, h})
			}
		} else {
			for h := start; h < 24; h++ {
				hours = append(hours, hr{0, h})
			}
			for h := 0; h < end; h++ {
				hours = append(hours, hr{1, h})
			}
		}
		for _, x := range hours {
			at := time.Date(date.Year(), date.Month(), date.Day()+x.dayOff, x.h, 0, 0, 0, loc)
			if at.In(loc).Hour() != x.h { // a local hour that does not exist (spring-forward gap)
				continue
			}
			// An hour that happens twice (fall-back) is permitted both times; Date returns one of them.
			for _, cand := range []time.Time{at.Add(-time.Hour), at, at.Add(time.Hour)} {
				if cand.In(loc).Hour() != x.h || cand.In(loc).Day() != at.In(loc).Day() {
					continue
				}
				if off := cand.UTC().Sub(weekStart); off >= 0 && off < report.HoursPerWeek*time.Hour {
					m.Set(int(off / time.Hour))
				}
			}
		}
	}
	return m
}

var weekdays = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}

// RP13 (FR-09): HourMask equals the independent reference for UTC, a DST zone, a southern zone and a
// midnight wrap, in a week with no change and in the weeks around a DST change, and refuses a zone
// whose offset is not a whole hour.
func Test_hour_mask_and_logon_columns_HourMask(t *testing.T) {
	nows := []time.Time{
		time.Date(2026, 1, 14, 12, 0, 0, 0, time.UTC), // northern winter
		time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC), // northern summer
		time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC),  // US spring-forward week (Sunday 8 March 2026)
		time.Date(2026, 3, 29, 12, 0, 0, 0, time.UTC), // EU spring-forward week
		time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), // US fall-back week
		time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC),  // Sydney fall-back week
		time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC), // Sydney spring-forward week
	}
	cases := []struct {
		name, zone string
		days       []time.Weekday
		start, end int
	}{
		{"utc office hours", "UTC", weekdays, 8, 18},
		{"new york office hours", "America/New_York", weekdays, 8, 18},
		{"berlin office hours", "Europe/Berlin", weekdays, 9, 17},
		{"southern zone", "Australia/Sydney", weekdays, 8, 18},
		{"southern zone, whole day", "America/Sao_Paulo", []time.Weekday{time.Saturday, time.Sunday}, 0, 24},
		{"midnight wrap utc", "UTC", []time.Weekday{time.Friday}, 22, 6},
		{"midnight wrap in a DST zone", "America/Los_Angeles", []time.Weekday{time.Friday, time.Saturday, time.Sunday}, 20, 4},
		{"midnight wrap southern", "Australia/Sydney", []time.Weekday{time.Sunday}, 23, 1},
		{"one hour", "Europe/London", []time.Weekday{time.Wednesday}, 12, 13},
	}
	for _, c := range cases {
		for _, now := range nows {
			t.Run(c.name+"/"+now.Format("2006-01-02"), func(t *testing.T) {
				got, err := report.HourMask(c.zone, c.days, c.start, c.end, now)
				if err != nil {
					t.Fatalf("HourMask: %v", err)
				}
				want := refMask(t, c.zone, c.days, c.start, c.end, now)
				if got != want {
					t.Fatalf("mask differs from the reference\n got %s\nwant %s", got, want)
				}
				if got.Count() == 0 {
					t.Fatal("an empty mask for a non-empty window")
				}
			})
		}
	}
	// Known value: Monday to Friday 08:00-18:00 in UTC is hours 32..41, 56..65, 80..89, 104..113, 128..137.
	m, err := report.HourMask("UTC", weekdays, 8, 18, nows[0])
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < report.HoursPerWeek; i++ {
		day, h := i/24, i%24
		if want := day >= 1 && day <= 5 && h >= 8 && h < 18; m.Has(i) != want {
			t.Fatalf("hour %d: Has = %v, want %v", i, m.Has(i), want)
		}
	}
	var one report.Mask168
	one.Set(0)
	if one.Bytes()[0] != 0x80 {
		t.Fatalf("bit 0 must be the high bit of byte 0 (PostgreSQL bit-string order), got %x", one.Bytes()[0])
	}
}

func Test_hour_mask_refusals(t *testing.T) {
	now := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC) // Lord Howe is UTC+10:30 in July
	cases := []struct {
		name, zone string
		days       []time.Weekday
		start, end int
		code       report.Code
	}{
		{"half-hour zone", "Asia/Kolkata", weekdays, 8, 18, report.CodeZoneNotAligned},
		{"45-minute zone", "Asia/Kathmandu", weekdays, 8, 18, report.CodeZoneNotAligned},
		{"half-hour zone in its standard time", "Australia/Lord_Howe", weekdays, 8, 18, report.CodeZoneNotAligned},
		{"unknown zone", "Mars/Olympus", weekdays, 8, 18, report.CodeBadZone},
		{"empty zone", "", weekdays, 8, 18, report.CodeBadZone},
		{"Local is the host's zone", "Local", weekdays, 8, 18, report.CodeBadZone},
		{"no days", "UTC", nil, 8, 18, report.CodeBadHourWindowDay},
		{"duplicate day", "UTC", []time.Weekday{1, 1}, 8, 18, report.CodeBadHourWindowDay},
		{"day out of range", "UTC", []time.Weekday{7}, 8, 18, report.CodeBadHourWindowDay},
		{"start out of range", "UTC", weekdays, 24, 18, report.CodeBadHourWindow},
		{"end out of range", "UTC", weekdays, 8, 25, report.CodeBadHourWindow},
		{"empty window", "UTC", weekdays, 8, 8, report.CodeBadHourWindow},
		{"negative start", "UTC", weekdays, -1, 8, report.CodeBadHourWindow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, err := report.HourMask(c.zone, c.days, c.start, c.end, now)
			if got, _ := report.CodeOf(err); got != c.code {
				t.Fatalf("code = %q (err %v), want %q", got, err, c.code)
			}
			if m.Count() != 0 {
				t.Fatal("a refused window returned a non-empty mask")
			}
		})
	}
}
