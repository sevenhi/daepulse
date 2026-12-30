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
// Callers must pass t already converted to the policy-resolved timezone.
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

// NextScheduledRun calculates the next automatic read-only run time. Collection
// is intentionally allowed inside the blackout window; the blackout is
// enforced by Studio on auto-publish instead.
func NextScheduledRun(policy Policy, now time.Time) (time.Time, bool) {
	if !policy.Enabled || policy.ScheduleMode == "manual" {
		return time.Time{}, false
	}
	loc := ResolvePolicyLocation(policy)
	if loc.Location == nil {
		return time.Time{}, false
	}
	if policy.ScheduleMode == "interval" {
		h := policy.ScheduleIntervalH
		if h < 1 {
			h = 168
		}
		nowLoc := now.In(loc.Location)
		if anchor := strings.TrimSpace(policy.ScheduleAnchorHHMM); anchor != "" {
			hh, mm, ok := parseHHMM(anchor)
			if !ok {
				return time.Time{}, false
			}
			cand := time.Date(nowLoc.Year(), nowLoc.Month(), nowLoc.Day(), hh, mm, 0, 0, loc.Location)
			for i := 0; i < 400 && !cand.After(nowLoc); i++ {
				cand = cand.Add(time.Duration(h) * time.Hour)
			}
			if !cand.After(nowLoc) {
				return time.Time{}, false
			}
			return cand, true
		}
		// Legacy interval policies without an anchor keep their relative phase.
		return now.Add(time.Duration(h) * time.Hour), true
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
	nowLoc := now.In(loc.Location)
	for offset := 0; offset <= 14; offset++ {
		day := nowLoc.AddDate(0, 0, offset)
		if !days[day.Weekday()] {
			continue
		}
		cand := time.Date(day.Year(), day.Month(), day.Day(), hh, mm, 0, 0, loc.Location)
		if !cand.After(nowLoc) {
			continue
		}
		return cand, true
	}
	return time.Time{}, false
}
