package sla

import (
	"testing"
	"time"
)

func mustCalendar(t *testing.T, tz, raw string, dates []string) Calendar {
	t.Helper()
	c, err := ParseCalendar(tz, raw, dates)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBusinessDeadlines(t *testing.T) {
	monFri := `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`

	fri := time.Date(2026, 5, 15, 16, 31, 0, 0, time.UTC)
	got := mustCalendar(t, "UTC", monFri, nil).Deadline(fri, 59*60)
	want := time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("weekend projection got %s, want %s", got, want)
	}

	gotHol := mustCalendar(t, "UTC", monFri, []string{"2026-05-18"}).Deadline(fri, 59*60)
	wantHol := time.Date(2026, 5, 19, 8, 30, 0, 0, time.UTC)
	if !gotHol.Equal(wantHol) {
		t.Fatalf("holiday projection got %s, want %s", gotHol, wantHol)
	}

	friCET := time.Date(2026, 3, 27, 15, 30, 0, 0, time.UTC)
	gotDST := mustCalendar(t, "Europe/Oslo", monFri, nil).Deadline(friCET, 3600)
	wantDST := time.Date(2026, 3, 30, 6, 30, 0, 0, time.UTC)
	if !gotDST.Equal(wantDST) {
		t.Fatalf("DST projection got %s, want %s", gotDST, wantDST)
	}

	startMon := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	endFri := time.Date(2026, 6, 12, 17, 0, 0, 0, time.UTC)
	accrued := mustCalendar(t, "UTC", monFri, nil).ActiveSeconds(startMon, endFri)
	if accrued != 10*9*3600 {
		t.Fatalf("two-week accrual got %d, want %d", accrued, 10*9*3600)
	}
}

func TestDaylightSavingLocalWindows(t *testing.T) {
	// A two-hour wall-clock window contains one real hour in March, three in October.
	c := mustCalendar(t, "Europe/Oslo", `[{"days":[7],"start":"01:30","end":"03:30"}]`, nil)
	for _, tc := range []struct {
		start, end string
		hours      int32
	}{
		{"2026-03-29T00:30:00Z", "2026-03-29T01:30:00Z", 1},
		{"2026-10-24T23:30:00Z", "2026-10-25T02:30:00Z", 3},
	} {
		start, err := time.Parse(time.RFC3339, tc.start)
		if err != nil {
			t.Fatal(err)
		}
		end, err := time.Parse(time.RFC3339, tc.end)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.ActiveSeconds(start, end); got != tc.hours*3600 {
			t.Errorf("%s accrued %d seconds", tc.start, got)
		}
		if due := c.Deadline(start, tc.hours*3600); !due.Equal(end) {
			t.Errorf("%s projected %v", tc.start, due)
		}
	}
}

func TestDeadlinesCountRepeatedMinutesButSkipNonexistentMinutes(t *testing.T) {
	c := mustCalendar(t, "Europe/Oslo", `[{"days":[0],"start":"02:10","end":"02:40"}]`, nil)
	spring := time.Date(2026, 3, 29, 0, 0, 0, 0, time.UTC)
	fall := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	if got := c.ActiveSeconds(spring, spring.Add(4*time.Hour)); got != 0 {
		t.Fatalf("counted a nonexistent hour: %d", got)
	}
	if due := c.Deadline(fall, 3600); !due.Equal(fall.Add(100 * time.Minute)) {
		t.Fatalf("did not include both occurrences: %v", due)
	}
}

func TestHolidayAppliesToTheLocalDayWithAndWithoutExplicitWindows(t *testing.T) {
	day := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, raw := range []string{"[]", `[{"days":[7],"start":"22:00","end":"08:00"}]`} {
		c := mustCalendar(t, "UTC", raw, []string{"2026-06-01"})
		if got := c.ActiveSeconds(day.Add(-time.Hour), day.Add(10*time.Hour)); got != 3600 {
			t.Fatalf("holiday tail contributed %d seconds", got)
		}
	}
}

func TestCalendarConfigurationErrors(t *testing.T) {
	for _, raw := range []string{"null", "{}", `[{"days":[1],"start":"24:00","end":"00:00"}]`, `[{"days":[8],"start":"00:00","end":"12:00"}]`, `[{"days":[1],"start":"08:00","end":"08:00"}]`} {
		if _, err := ParseCalendar("UTC", raw, nil); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, date := range []string{"2026-02-30", "2026-05-01x", "0000-01-01"} {
		if _, err := ParseCalendar("UTC", "[]", []string{date}); err == nil {
			t.Errorf("accepted %q", date)
		}
	}
}

func TestLongRunningSparseClock(t *testing.T) {
	monday := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	c := mustCalendar(t, "UTC", `[{"days":[1],"start":"00:00","end":"00:01"}]`, nil)
	due := c.Deadline(monday, 600*60)
	want := monday.AddDate(0, 0, 599*7).Add(time.Minute)
	if !due.Equal(want) || c.ActiveSeconds(monday, want) != 600*60 {
		t.Errorf("sparse target projected %v, want %v", due, want)
	}
}
