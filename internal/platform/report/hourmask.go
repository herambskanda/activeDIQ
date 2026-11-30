package report

import (
	"slices"
	"time"
	_ "time/tzdata" // the zone list is ours, not the host's (a Windows server has none)
)

// Mask168 is the weekly permitted-hours set: bit i is one UTC hour, i = 0 the hour starting at
// Sunday 00:00 UTC, i = 167 the hour ending at the next Sunday 00:00 UTC. It is the same layout as the
// stored logon_hours bit(168) (contract §3.3a c): bit 0 is the most significant bit of byte 0, which is
// how PostgreSQL writes a bit string.
type Mask168 struct{ b [21]byte }

// HoursPerWeek is the length of a Mask168.
const HoursPerWeek = 168

// Set sets hour i (0..167). It is for the builders and the tests; a Mask168 reaches a query only through
// MaskP, which carries a value HourMask made or one a test made by hand.
func (m *Mask168) Set(i int) {
	if i >= 0 && i < HoursPerWeek {
		m.b[i/8] |= 0x80 >> (i % 8)
	}
}

// Has reports whether hour i is set.
func (m Mask168) Has(i int) bool {
	return i >= 0 && i < HoursPerWeek && m.b[i/8]&(0x80>>(i%8)) != 0
}

// Bytes returns the 21 bytes in bit-string order.
func (m Mask168) Bytes() []byte { return slices.Clone(m.b[:]) }

// Count is the number of permitted hours.
func (m Mask168) Count() int {
	n := 0
	for i := 0; i < HoursPerWeek; i++ {
		if m.Has(i) {
			n++
		}
	}
	return n
}

// Zone-related codes of HourMask.
const (
	CodeBadZone          Code = "bad_zone"
	CodeZoneNotAligned   Code = "zone_not_hour_aligned"
	CodeBadHourWindow    Code = "bad_hour_window"
	CodeBadHourWindowDay Code = "bad_hour_days"
)

// HourMask builds the weekly mask of the local hours days × [start, end) in zone, for the UTC week that
// contains now. It never builds SQL. days are time.Weekday values (Sunday 0), at least one, no repeats;
// start is 0..23 and end 1..24; end <= start wraps midnight, so 22 to 6 on Friday is Friday 22:00 to
// Saturday 06:00 local. The local hour is converted to a UTC hour for each of the 168 hours of the week
// with that hour's own offset, so a week with a DST change is exact on both sides. A zone whose offset
// at any hour of that week is not a whole number of hours is refused (zone_not_hour_aligned): a local
// hour would then overlap two stored hours. start == end is refused (an empty or a full day is not a window).
func HourMask(zone string, days []time.Weekday, start, end int, now time.Time) (Mask168, error) {
	var m Mask168
	if zone == "" || len(zone) > 64 {
		return m, verr(CodeBadZone, "logon_window.zone")
	}
	loc, err := time.LoadLocation(zone)
	if err != nil || zone == "Local" {
		return m, verr(CodeBadZone, "logon_window.zone")
	}
	if len(days) == 0 || len(days) > 7 {
		return m, verr(CodeBadHourWindowDay, "logon_window.days")
	}
	var want [7]bool
	for _, d := range days {
		if d < time.Sunday || d > time.Saturday || want[d] {
			return m, verr(CodeBadHourWindowDay, "logon_window.days")
		}
		want[d] = true
	}
	if start < 0 || start > 23 || end < 1 || end > 24 || start == end {
		return m, verr(CodeBadHourWindow, "logon_window.hours")
	}
	u := now.UTC()
	week := time.Date(u.Year(), u.Month(), u.Day()-int(u.Weekday()), 0, 0, 0, 0, time.UTC)
	for i := 0; i < HoursPerWeek; i++ {
		t := week.Add(time.Duration(i) * time.Hour)
		l := t.In(loc)
		if _, off := l.Zone(); off%3600 != 0 {
			return Mask168{}, verr(CodeZoneNotAligned, "logon_window.zone")
		}
		h, day := l.Hour(), l.Weekday()
		var in bool
		if start < end {
			in = want[day] && h >= start && h < end
		} else { // wraps midnight: the tail belongs to the previous day's window
			prev := (day + 6) % 7
			in = want[day] && h >= start || want[prev] && h < end
		}
		if in {
			m.Set(i)
		}
	}
	return m, nil
}

func (m Mask168) String() string {
	s := make([]byte, HoursPerWeek)
	for i := range s {
		s[i] = '0'
		if m.Has(i) {
			s[i] = '1'
		}
	}
	return string(s)
}
