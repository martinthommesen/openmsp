package postgres

import (
	"context"
	"errors"
	"testing"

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
		{"WAITING_CHANGE", "waiting_change", "WAITING_CHANGE"},
		{"APPROVAL_REJECTED", "approval_rejected", "APPROVAL_REJECTED"},
		{"DISPATCHED_TO_EDGE", "dispatched_to_edge", "DISPATCHED_TO_EDGE"},
		{"APPROVED_READY_FOR_WORKER", "approved_ready_for_worker", "APPROVED_READY_FOR_WORKER"},
		{"REMEDIATION_FAILED", "remediation_failed", "REMEDIATION_FAILED"},
		{"APPROVAL_EXPIRED", "approval_expired", "APPROVAL_EXPIRED"},
		{"COMPLETED", "completed", "COMPLETED"},
		{"DENIED_BY_POLICY", "denied", "DENIED_BY_POLICY"},
		{"FAILED", "failed", "FAILED"},
		{"RECONCILIATION_REQUIRED", "reconciliation_required", "RECONCILIATION_REQUIRED"},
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

func TestEnsureDatabaseExistsRejectsInvalidIdentifiers(t *testing.T) {
	if err := EnsureDatabaseExists(context.Background(), "postgres://localhost/postgres", "temporal; DROP DATABASE x;", ""); err == nil {
		t.Fatal("expected SQL-injection database identifier to be rejected")
	}
	if err := EnsureDatabaseExists(context.Background(), "postgres://localhost/postgres", "temporal", "bad role;"); err == nil {
		t.Fatal("expected invalid owner role identifier to be rejected")
	}
}
