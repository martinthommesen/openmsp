package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

func TestLifecycleStateRoundTripDistinctness(t *testing.T) {
	ticketStates := []string{
		"OPEN",
		"IN_PROGRESS",
		"AWAITING_CLIENT_INFO",
		"AWAITING_CLIENT_SIGN_OFF",
		"WAITING_CUSTOMER",
		"WAITING_VENDOR",
		"WAITING_CHANGE",
		"HELD",
		"PENDING",
		"RESOLVED",
		"CLOSED",
		"CANCELLED",
		"REJECTED",
	}
	seenSQL := make(map[string]string, len(ticketStates))
	for _, st := range ticketStates {
		sqlVal, err := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, st)
		if err != nil {
			t.Fatalf("ValidateSQLLifecycleState(ticket, %q) unexpected error: %v", st, err)
		}
		if prev, dup := seenSQL[sqlVal]; dup {
			t.Fatalf("lifecycle states %q and %q collapsed to identical SQL state %q", prev, st, sqlVal)
		}
		seenSQL[sqlVal] = st
		back := FromSQLLifecycleState(sqlVal)
		if back != st {
			t.Fatalf("round-trip mismatch for %q: sql=%q -> %q", st, sqlVal, back)
		}
	}

	// Service order supports COMPENSATION_FAILED; trouble ticket rejects it (`B06`, `K11`).
	if sqlVal, err := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, "COMPENSATION_FAILED"); err != nil || sqlVal != "compensation_failed" {
		t.Fatalf("expected service_order COMPENSATION_FAILED -> compensation_failed, got %q err=%v", sqlVal, err)
	}
	if _, err := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, "COMPENSATION_FAILED"); !errors.Is(err, ErrInvalidLifecycleState) {
		t.Fatalf("expected trouble_ticket COMPENSATION_FAILED to fail with ErrInvalidLifecycleState, got %v", err)
	}
	if _, err := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, "BOGUS_STATE"); !errors.Is(err, ErrInvalidLifecycleState) {
		t.Fatalf("expected unknown state to fail with ErrInvalidLifecycleState, got %v", err)
	}
}

func TestAgentExecStatusRoundTripDistinctness(t *testing.T) {
	cases := []struct {
		in   string
		sql  string
		back string
	}{
		{"RUNNING", "running", "RUNNING"},
		{"AWAITING_HUMAN_APPROVAL", "awaiting_approval", "AWAITING_HUMAN_APPROVAL"},
		{"OBSERVED_NO_ACTION", "observed_no_action", "OBSERVED_NO_ACTION"},
		{"COMPLETED_OBSERVED", "observed_no_action", "OBSERVED_NO_ACTION"},
		{"APPROVAL_REJECTED", "approval_rejected", "APPROVAL_REJECTED"},
		{"REJECTED_BY_QUORUM", "approval_rejected", "APPROVAL_REJECTED"},
		{"APPROVAL_EXPIRED", "approval_expired", "APPROVAL_EXPIRED"},
		{"COMPLETED_REMEDIATED", "completed", "COMPLETED_REMEDIATED"},
		{"DENIED_BY_POLICY", "denied", "DENIED_BY_POLICY"},
		{"FAILED", "failed", "FAILED"},
		{"CANCELLED", "cancelled", "CANCELLED"},
	}
	for _, tc := range cases {
		sqlVal := ToSQLAgentExecStatus(tc.in)
		if sqlVal != tc.sql {
			t.Fatalf("ToSQLAgentExecStatus(%q) = %q, want %q", tc.in, sqlVal, tc.sql)
		}
		got := FromSQLAgentExecStatus(sqlVal)
		if got != tc.back {
			t.Fatalf("FromSQLAgentExecStatus(%q) = %q, want %q", sqlVal, got, tc.back)
		}
	}
}

func TestProjectBusinessDeadlineWeekendHolidayDSTAndClosure(t *testing.T) {
	monFri := `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`

	// 1. Exact B18 repro: Friday 2026-05-15 16:31 UTC with 59 business minutes left -> Monday 2026-05-18 08:30 UTC!
	fri := time.Date(2026, 5, 15, 16, 31, 0, 0, time.UTC)
	got := ProjectBusinessDeadline("UTC", monFri, nil, fri, 59*60)
	want := time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("weekend projection got %s, want %s", got, want)
	}

	// 2. With Monday 2026-05-18 as a public holiday -> Tuesday 2026-05-19 08:30 UTC!
	gotHol := ProjectBusinessDeadline("UTC", monFri, []string{"2026-05-18"}, fri, 59*60)
	wantHol := time.Date(2026, 5, 19, 8, 30, 0, 0, time.UTC)
	if !gotHol.Equal(wantHol) {
		t.Fatalf("holiday projection got %s, want %s", gotHol, wantHol)
	}

	// 3. Injected closure fallback (empty DB calendar fields, custom calc callback like probes_test.go):
	gotClosure := ProjectDeadlineWithCalculator("", "", nil, fri, 59*60, func(_, _ string, _ []string, from, to time.Time) int32 {
		return CalculateActiveBusinessSecondsPG("UTC", monFri, nil, from, to)
	})
	if !gotClosure.Equal(want) {
		t.Fatalf("closure projection got %s, want %s", gotClosure, want)
	}

	// 4. DST spring-forward in Europe/Oslo (2026-03-29 02:00 -> 03:00 CEST):
	//    Friday 2026-03-27 16:30 CET (+01:00 = 15:30 UTC) + 60m business time -> Monday 2026-03-30 08:30 CEST (+02:00 = 06:30 UTC)!
	friCET := time.Date(2026, 3, 27, 15, 30, 0, 0, time.UTC)
	gotDST := ProjectBusinessDeadline("Europe/Oslo", monFri, nil, friCET, 60*60)
	wantDST := time.Date(2026, 3, 30, 6, 30, 0, 0, time.UTC)
	if !gotDST.Equal(wantDST) {
		t.Fatalf("DST projection got %s, want %s", gotDST, wantDST)
	}

	// 5. Two-week outage accrual (10 business days * 9 hours = 324,000s):
	startMon := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	endFri := time.Date(2026, 6, 12, 17, 0, 0, 0, time.UTC)
	accrued := CalculateActiveBusinessSecondsPG("UTC", monFri, nil, startMon, endFri)
	if accrued != 10*9*3600 {
		t.Fatalf("two-week accrual got %d, want %d", accrued, 10*9*3600)
	}
}

func TestEnsureDatabaseExistsRejectsInvalidIdentifiers(t *testing.T) {
	if err := EnsureDatabaseExists(context.Background(), "postgres://localhost/postgres", "temporal; DROP DATABASE x;", ""); err == nil {
		t.Fatal("expected SQL-injection database identifier to be rejected")
	}
	if err := EnsureDatabaseExists(context.Background(), "postgres://localhost/postgres", "temporal", "bad role;"); err == nil {
		t.Fatal("expected invalid owner role identifier to be rejected")
	}
}
