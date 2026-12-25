// Package sla owns business calendars, lifecycle rules and timer progression.
package sla

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

const daySeconds = 86400

type interval struct{ start, end int64 }

// The zero calendar runs continuously. A configured calendar stores disjoint
// half-open intervals in local seconds since midnight for each weekday.
type Calendar struct {
	location *time.Location
	week     [7][]interval
	holidays map[string]bool
}

type weeklyWindow struct {
	Days  []int
	Start string
	End   string
}

func parseClock(s string) (int64, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	for _, index := range []int{0, 1, 3, 4} {
		if s[index] < '0' || s[index] > '9' {
			return 0, false
		}
	}
	h, _ := strconv.Atoi(s[:2])
	m, _ := strconv.Atoi(s[3:])
	return int64(h*3600 + m*60), m < 60 && (h < 24 || h == 24 && m == 0)
}

func ParseCalendar(zone, rawWindows string, holidays []string) (Calendar, error) {
	var c Calendar
	zone = strings.TrimSpace(zone)
	if zone == "Local" {
		return c, errors.New("choose an IANA timezone instead of Local")
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return c, fmt.Errorf("invalid IANA timezone %q: %w", zone, err)
	}
	if len(holidays) > 0 {
		c.holidays = make(map[string]bool, len(holidays))
		for _, s := range holidays {
			d, err := time.Parse(time.DateOnly, s)
			if err != nil || d.Year() < 1 {
				return Calendar{}, fmt.Errorf("invalid holiday %q, expected YYYY-MM-DD", s)
			}
			c.holidays[s] = true
		}
	}
	windows := []weeklyWindow{}
	if raw := strings.TrimSpace(rawWindows); raw != "" {
		if err := json.Unmarshal([]byte(raw), &windows); err != nil || windows == nil {
			return Calendar{}, errors.New("weekly_windows_json must be an array of business windows")
		}
	}
	if len(windows) == 0 && len(holidays) == 0 {
		return c, nil
	}
	c.location = loc
	if len(windows) == 0 {
		for i := range c.week {
			c.week[i] = []interval{{0, daySeconds}}
		}
		return c, nil
	}
	for i, w := range windows {
		start, ok := parseClock(w.Start)
		end, valid := parseClock(w.End)
		if !ok || !valid || start == end || start == daySeconds {
			return Calendar{}, fmt.Errorf("weekly_windows_json[%d] has invalid start/end HH:MM window (%q to %q)", i, w.Start, w.End)
		}
		if len(w.Days) == 0 {
			return Calendar{}, fmt.Errorf("weekly_windows_json[%d] must specify at least one weekday", i)
		}
		for _, day := range w.Days {
			if day < 1 || day > 7 {
				return Calendar{}, fmt.Errorf("weekly_windows_json[%d] contains invalid weekday %d", i, day)
			}
			d := day % 7
			if end > start {
				c.week[d] = append(c.week[d], interval{start, end})
			} else {
				c.week[d] = append(c.week[d], interval{start, daySeconds})
				if end > 0 {
					c.week[(d+1)%7] = append(c.week[(d+1)%7], interval{0, end})
				}
			}
		}
	}
	for d, spans := range c.week {
		sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
		merged := spans[:0]
		for _, span := range spans {
			if n := len(merged); n != 0 && merged[n-1].end >= span.start {
				merged[n-1].end = max(merged[n-1].end, span.end)
			} else {
				merged = append(merged, span)
			}
		}
		c.week[d] = merged
	}
	return c, nil
}

// consume walks real instants up to each local midnight or offset change.
// During a DST gap the nonexistent seconds contribute nothing. During a fold
// both occurrences of a scheduled local time count. Accrual and projection
// use the same walk so a projected deadline always consumes the named budget.
func (c Calendar) consume(from, until, budget int64) (int64, int64) {
	if from >= until || budget <= 0 {
		return from, 0
	}
	if c.location == nil {
		used := min(budget, until-from)
		return from + used, used
	}
	var used int64
	for from < until {
		local := time.Unix(from, 0).In(c.location)
		h, m, s := local.Clock()
		midnight := from - int64(h*3600+m*60+s)
		end := min(until, midnight+daySeconds)
		if _, change := local.ZoneBounds(); !change.IsZero() && change.Unix() > from {
			end = min(end, change.Unix())
		}
		if len(c.holidays) == 0 || !c.holidays[local.Format(time.DateOnly)] {
			for _, iv := range c.week[local.Weekday()] {
				left, right := max(from, midnight+iv.start), min(end, midnight+iv.end)
				if left >= right {
					continue
				}
				if right-left >= budget-used {
					return left + (budget - used), budget
				}
				used += right - left
			}
		}
		from = end
	}
	return from, used
}

func (c Calendar) ActiveSeconds(from, to time.Time) int32 {
	_, used := c.consume(from.Unix(), to.Unix(), math.MaxInt32)
	return int32(used)
}

// A deadline beyond year 9999 cannot be represented by the wire protocol.
func (c Calendar) Deadline(from time.Time, seconds int32) time.Time {
	instant, used := c.consume(from.Unix(), 253402300799, int64(seconds))
	if used < int64(seconds) {
		return time.Time{}
	}
	return time.Unix(instant, 0).UTC()
}
