package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/sla"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTickUsesTicketCalendarAndCannotBeUndoneByTicketEdit(t *testing.T) {
	st, _, tid, actor, sess := openHardeningTestStore(t)
	ctx := context.Background()
	friday := time.Date(2026, 5, 15, 16, 30, 0, 0, time.UTC)
	if _, err := st.UpsertBusinessCalendar(ctx, sess, &v1.BusinessCalendar{TenantId: tid, Name: "Unrelated", IanaTimezone: "UTC", WeeklyWindowsJson: "[{\"days\":[1,2,3,4,5],\"start\":\"08:00\",\"end\":\"17:00\"}]"}); err != nil {
		t.Fatal(err)
	}
	wi := &v1.WorkItem{TenantId: tid, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Title: "Always running", LifecycleState: "OPEN", Priority: 3, Severity: v1.SeverityLevel_SEVERITY_LEVEL_MINOR, Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, RequesterPseudonymId: actor, Version: 1,
		SlaTimers: []*v1.SlaTimerSnapshot{{MetricKind: "resolution", TargetDurationSecs: 3600, ClockRunning: true, LastResumedAt: timestamppb.New(friday)}}}
	if _, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{WorkItem: wi}); err != nil {
		t.Fatal(err)
	}
	if tenants, err := st.ListTenantsWithOpenSLAs(ctx, sess.ProviderID); err != nil || !slices.Contains(tenants, tid) {
		t.Fatalf("open timer not selected: %v %v", tenants, err)
	}
	projector := sess
	projector.ScopeMode = "system_projector"
	tick := func(d time.Duration) []sla.Escalation {
		t.Helper()
		events, _, err := st.AdvanceTenantSLATimersFromCursor(ctx, projector, tid, actor, friday.Add(d), SLAScanCursor{}, 0, func(sla.Escalation) ([]byte, error) { return nil, nil })
		if err != nil {
			t.Fatal(err)
		}
		return events
	}
	read := func() *v1.WorkItem {
		t.Helper()
		got, err := st.GetWorkItem(ctx, sess, tid, wi.Id)
		if err != nil || len(got.GetSlaTimers()) != 1 {
			t.Fatalf("load: %v, %v", got, err)
		}
		return got
	}
	stale := read()
	failed := errors.New("failed to prepare SLA page")
	rolledBack, _, err := st.AdvanceTenantSLATimersFromCursor(ctx, projector, tid, actor, friday.Add(time.Hour), SLAScanCursor{}, 0, func(sla.Escalation) ([]byte, error) { return nil, failed })
	if !errors.Is(err, failed) || len(rolledBack) > 0 || read().SlaTimers[0].Breached {
		t.Fatalf("partial threshold after rollback: %v, %v", rolledBack, err)
	}

	if events := tick(45 * time.Minute); len(events) != 1 || events[0].ThresholdKind != "warned_75" {
		t.Errorf("expected a 75 percent warning, got %v", events)
	}
	var kind string
	if err := st.WithTx(ctx, projector, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(tokenized_payload->>'kind','') FROM public.wal_relay_events WHERE tenant_id=$1::uuid AND entity_id=$2 AND ce_type='io.openmsp.v1.sla.warned_75'`, tid, wi.Id).Scan(&kind)
	}); err != nil || kind != wi.Kind.String() {
		t.Errorf("missing SLA routing kind, got %q, want %v: %v", kind, wi.Kind, err)
	}
	if due := read().SlaTimers[0].ProjectedBreachAt.AsTime(); !due.Equal(friday.Add(time.Hour)) {
		t.Errorf("an unassigned business calendar moved the deadline to %v", due)
	}
	stale.Title = "Revised title"
	updated, _, _, err := st.UpdateWorkItemCAS(ctx, sess, UpdateWorkItemCASInput{WorkItem: stale, ExpectedVersion: stale.Version, EmitWAL: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []*v1.WorkItem{updated, read()} {
		timer := item.SlaTimers[0]
		if timer.AccumulatedActiveSecs != 2700 || !timer.Warned_75Pct {
			t.Errorf("ticket edit lost committed timer progress: %v", timer)
		}
	}
	if events := tick(46 * time.Minute); len(events) != 0 {
		t.Errorf("duplicate escalation after edit: %v", events)
	}
	// Two monitors attempt the same threshold. Only the committed alert and
	// its corresponding audit entry should survive.
	type result struct {
		events []sla.Escalation
		err    error
	}
	ch := make(chan result, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			events, _, err := st.AdvanceTenantSLATimersFromCursor(ctx, projector, tid, actor, friday.Add(time.Hour), SLAScanCursor{}, 0, func(sla.Escalation) ([]byte, error) { return nil, nil })
			ch <- result{events, err}
		}()
	}
	close(start)
	var fired []sla.Escalation
	for range 2 {
		got := <-ch
		if got.err != nil {
			t.Error(got.err)
		}
		fired = append(fired, got.events...)
	}
	if len(fired) != 1 || fired[0].ThresholdKind != "breached" {
		t.Fatalf("concurrent threshold deliveries: %v", fired)
	}
	entries, _, err := st.ListAuditEntriesPaged(ctx, sess, tid, audit.Page{}, false)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, entry := range entries {
		if entry.Seal.GetAction() == "sla.breached" || entry.Seal.GetAction() == "sla.warned_75" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("got %d committed threshold audit entries, want two", count)
	}
}
