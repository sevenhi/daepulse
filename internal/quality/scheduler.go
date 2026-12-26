package quality

import (
	"strconv"
	"strings"
	"time"
)

func parseHHMM(s string) (hour, min int, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, false
	}
	return h, m, true
}

// InBlackoutWindow returns true if t falls within any configured "HH:MM-HH:MM" window.
func InBlackoutWindow(t time.Time, windows []string) bool {
	cur := t.Hour()*60 + t.Minute()
	for _, w := range windows {
		parts := strings.Split(strings.TrimSpace(w), "-")
		if len(parts) != 2 {
			continue
		}
		sh, sm, ok1 := parseHHMM(parts[0])
		eh, em, ok2 := parseHHMM(parts[1])
		if !ok1 || !ok2 {
			continue
		}
		sMin, eMin := sh*60+sm, eh*60+em
		if sMin <= eMin {
			if cur >= sMin && cur < eMin {
				return true
			}
		} else {
			if cur >= sMin || cur < eMin {
				return true
			}
		}
	}
	return false
}

// NextScheduledRun calculates the next automatic run time (default Saturday 03:00 local time).
func NextScheduledRun(policy Policy, now time.Time) (time.Time, bool) {
	if !policy.Enabled || policy.ScheduleMode == "manual" {
		return time.Time{}, false
	}
	if policy.ScheduleMode == "interval" {
		h := policy.ScheduleIntervalH
		if h < 1 {
			h = 168
		}
		cand := now.Add(time.Duration(h) * time.Hour)
		for i := 0; i < 48 && InBlackoutWindow(cand, policy.BlackoutWindows); i++ {
			cand = cand.Add(30 * time.Minute)
		}
		return cand, true
	}

	// weekly mode
	hh, mm, ok := parseHHMM(policy.ScheduleTimeHHMM)
	if !ok {
		hh, mm = 3, 0
	}
	days := map[time.Weekday]bool{}
	for _, d := range policy.ScheduleWeekdays {
		if d >= 0 && d <= 6 {
			days[time.Weekday(d)] = true
		}
	}
	if len(days) == 0 {
		days[time.Saturday] = true
	}
	for offset := 0; offset <= 14; offset++ {
		day := now.AddDate(0, 0, offset)
		if !days[day.Weekday()] {
			continue
		}
		cand := time.Date(day.Year(), day.Month(), day.Day(), hh, mm, 0, 0, now.Location())
		if !cand.After(now) {
			continue
		}
		if InBlackoutWindow(cand, policy.BlackoutWindows) {
			continue
		}
		return cand, true
	}
	return time.Time{}, false
}
