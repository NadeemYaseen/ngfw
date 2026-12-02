package policy

import (
	"testing"
	"time"
)

func TestScheduleActiveAt(t *testing.T) {
	loc := time.FixedZone("PKT", 5*3600)
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	work := Schedule{Name: "work", Recurring: &Recurring{Days: []Weekday{"mon", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "17:30"}}
	night := Schedule{Name: "night", Recurring: &Recurring{Days: []Weekday{"fri"}, Start: "22:00", End: "06:00"}}
	once := Schedule{Name: "once", Absolute: &Absolute{Start: "2026-12-24T00:00:00+05:00", End: "2026-12-26T00:00:00+05:00"}}
	for _, c := range []struct {
		s    Schedule
		t    string
		want bool
	}{
		{work, "2026-12-02 09:00", true},  // Wednesday, at the start
		{work, "2026-12-02 17:29", true},  // one minute before the end
		{work, "2026-12-02 17:30", false}, // the end is exclusive
		{work, "2026-12-02 08:59", false},
		{work, "2026-12-05 10:00", false}, // Saturday
		{night, "2026-12-04 23:00", true}, // Friday night
		{night, "2026-12-05 05:59", true}, // Saturday morning, from Friday's window
		{night, "2026-12-05 06:00", false},
		{night, "2026-12-05 23:00", false}, // Saturday night: not a listed day
		{night, "2026-12-04 05:00", false}, // Friday morning: Thursday is not listed
		{once, "2026-12-24 00:00", true},
		{once, "2026-12-25 23:59", true},
		{once, "2026-12-26 00:00", false},
		{Schedule{Name: "bad", Recurring: &Recurring{Days: []Weekday{"mon"}, Start: "9", End: "10:00"}}, "2026-11-30 09:30", false},
	} {
		if got := c.s.ActiveAt(at(c.t)); got != c.want {
			t.Errorf("%s at %s = %t, want %t", c.s.Name, c.t, got, c.want)
		}
	}
}
