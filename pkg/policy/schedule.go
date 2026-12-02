package policy

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// ActiveAt reports whether the schedule is active at t, which must be in the appliance's time
// zone (recurring windows are local wall-clock times). A recurring window whose end is not after
// its start wraps midnight: "fri 22:00-06:00" covers Friday night into Saturday morning. An
// absolute window is [start, end). A malformed schedule is never active.
func (s Schedule) ActiveAt(t time.Time) bool {
	switch {
	case s.Recurring != nil:
		r := s.Recurring
		start, ok1 := minuteOfDay(r.Start)
		end, ok2 := minuteOfDay(r.End)
		if !ok1 || !ok2 {
			return false
		}
		now := t.Hour()*60 + t.Minute()
		today := weekday(t.Weekday())
		yesterday := weekday(t.Add(-24 * time.Hour).Weekday())
		if start < end {
			return slices.Contains(r.Days, today) && now >= start && now < end
		}
		// Wraps midnight (or start == end: the whole day from start to start).
		return (slices.Contains(r.Days, today) && now >= start) || (slices.Contains(r.Days, yesterday) && now < end)
	case s.Absolute != nil:
		from, err1 := time.Parse(time.RFC3339, s.Absolute.Start)
		to, err2 := time.Parse(time.RFC3339, s.Absolute.End)
		return err1 == nil && err2 == nil && !t.Before(from) && t.Before(to)
	}
	return false
}

func minuteOfDay(hhmm string) (int, bool) {
	h, m, ok := strings.Cut(hhmm, ":")
	if !ok {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

func weekday(d time.Weekday) Weekday {
	return [...]Weekday{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}[d]
}
