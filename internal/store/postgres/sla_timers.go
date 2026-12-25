package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Both the monitor and commands take the parent lock before reading timers.
// A policy revision has no effect on tickets with no assigned policy.
func ticketClockTx(ctx context.Context, tx pgx.Tx, tenant, policy string) (sla.Clock, error) {
	if policy == "" {
		return sla.Clock{}, nil
	}
	pol, cal, err := resolveSLAScheduleTx(ctx, tx, tenant, policy, nil)
	if err != nil {
		return sla.Clock{}, err
	}
	if pol == nil {
		return sla.Clock{}, errors.New("SLA policy is unavailable")
	}
	return sla.NewClock(pol, cal)
}

func timerTime(t *timestamppb.Timestamp) any {
	if t == nil {
		return nil
	}
	return t.AsTime()
}

func saveTimerTx(ctx context.Context, tx pgx.Tx, wi *v1.WorkItem, t *v1.SlaTimerSnapshot) error {
	tag, err := tx.Exec(ctx, `
 UPDATE public.work_item_sla_timers
 SET accumulated_active_secs=$4, clock_running=$5, last_resumed_at=$6, paused_at=$7, projected_breach_at=$8,
     warned_75_pct=$9,warned_90_pct=$10,breached=$11,completed_at=$12
 WHERE tenant_id=$1 AND work_item_id=$2 AND metric_kind=$3 AND completed_at IS NULL
 `, wi.TenantId, wi.Id, t.MetricKind, t.AccumulatedActiveSecs, t.ClockRunning, timerTime(t.LastResumedAt), timerTime(t.PausedAt), timerTime(t.ProjectedBreachAt), t.Warned_75Pct, t.Warned_90Pct, t.Breached, timerTime(t.CompletedAt))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrVersionConflict
	}
	return nil
}

func advanceTicketClockTx(ctx context.Context, tx pgx.Tx, wi *v1.WorkItem, previousPolicy string, now time.Time) error {
	if len(wi.SlaTimers) == 0 {
		return nil
	}
	clock, err := ticketClockTx(ctx, tx, wi.TenantId, wi.SlaPolicyId)
	if err != nil {
		return err
	}
	previous := clock
	if previousPolicy != wi.SlaPolicyId {
		previous, err = ticketClockTx(ctx, tx, wi.TenantId, previousPolicy)
		if err != nil {
			return err
		}
	}
	for _, timer := range wi.SlaTimers {
		if timer.CompletedAt != nil {
			continue
		}
		clock.AdvanceFrom(timer, wi.LifecycleState, now.Truncate(time.Microsecond), previous.Calendar)
		if err := saveTimerTx(ctx, tx, wi, timer); err != nil {
			return err
		}
	}
	return nil
}

// Fixed parent IDs keep progress independent of changing deadlines. Scan
// running tickets first. The paused pass has a separate budget and cursor.
type SLAScanCursor struct {
	RunningAfter, PausedAfter string
}

const timerBatchSize = 64

func claimTimerTickets(ctx context.Context, tx pgx.Tx, tenant string, running bool, after string) ([]*v1.WorkItem, error) {
	rows, err := tx.Query(ctx, `
 SELECT w.id::text,w.display_key,w.lifecycle_state,w.visibility::text,w.version,coalesce(w.sla_policy_id::text,'')
 FROM public.work_items w
 WHERE w.tenant_id=$1 AND ($2::uuid IS NULL OR w.id>$2)
 AND EXISTS (SELECT 1 FROM public.work_item_sla_timers t
             WHERE t.tenant_id=w.tenant_id AND t.work_item_id=w.id AND t.completed_at IS NULL AND t.clock_running=$3)
 AND ($3 OR NOT EXISTS (SELECT 1 FROM public.work_item_sla_timers r
             WHERE r.tenant_id=w.tenant_id AND r.work_item_id=w.id AND r.completed_at IS NULL AND r.clock_running))
 ORDER BY w.id LIMIT $4 FOR UPDATE OF w SKIP LOCKED
 `, tenant, nullableUUID(after), running, timerBatchSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tickets []*v1.WorkItem
	var ids []string
	byID := make(map[string]*v1.WorkItem)
	for rows.Next() {
		wi := &v1.WorkItem{TenantId: tenant}
		var lifecycle, visibility string
		if err := rows.Scan(&wi.Id, &wi.DisplayKey, &lifecycle, &visibility, &wi.Version, &wi.SlaPolicyId); err != nil {
			return nil, err
		}
		wi.LifecycleState = FromSQLLifecycleState(lifecycle)
		wi.Visibility = FromSQLVisibility(visibility)
		tickets = append(tickets, wi)
		ids = append(ids, wi.Id)
		byID[wi.Id] = wi
	}
	if err := rows.Err(); err != nil || len(tickets) == 0 {
		return nil, err
	}
	if err := hydrateTimersTx(ctx, tx, ids, byID); err != nil {
		return nil, err
	}
	return tickets, nil
}

func (s *Store) AdvanceTenantSLATimersFromCursor(
	ctx context.Context, sess SessionContext, tenantID, systemActorID string, now time.Time,
	cursor SLAScanCursor, maxBatches int, thresholdDelivery func(sla.Escalation) ([]byte, error),
) ([]sla.Escalation, SLAScanCursor, error) {
	if maxBatches <= 0 {
		maxBatches = 1024
	}
	var committed []sla.Escalation
	for _, pass := range []struct {
		running bool
		after   *string
		limit   int
	}{
		{true, &cursor.RunningAfter, maxBatches}, {false, &cursor.PausedAfter, min(maxBatches, 16)},
	} {
		for batch := 0; batch < pass.limit; batch++ {
			var next string
			var events []sla.Escalation
			err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
				tickets, err := claimTimerTickets(ctx, tx, tenantID, pass.running, *pass.after)
				if err != nil {
					return err
				}
				clocks := map[string]sla.Clock{"": {}}
				for _, wi := range tickets {
					clock, ok := clocks[wi.SlaPolicyId]
					if !ok {
						clock, err = ticketClockTx(ctx, tx, wi.TenantId, wi.SlaPolicyId)
						if err != nil {
							return err
						}
						clocks[wi.SlaPolicyId] = clock
					}
					fired, err := s.tickTicketTx(ctx, tx, wi, clock, now, systemActorID, thresholdDelivery)
					if err != nil {
						return err
					}
					events = append(events, fired...)
				}
				if len(tickets) == timerBatchSize {
					next = tickets[len(tickets)-1].Id
				}
				return nil
			})
			if err != nil {
				return committed, cursor, err
			}
			committed = append(committed, events...)
			*pass.after = next
			if next == "" {
				break
			}
		}
	}
	return committed, cursor, nil
}

func (s *Store) tickTicketTx(ctx context.Context, tx pgx.Tx, wi *v1.WorkItem, clock sla.Clock, now time.Time, actor string, delivery func(sla.Escalation) ([]byte, error)) ([]sla.Escalation, error) {
	step := clock.Tick(wi, now.Truncate(time.Microsecond))
	for _, timer := range step.Updated {
		if err := saveTimerTx(ctx, tx, wi, timer); err != nil {
			return nil, err
		}
	}
	for _, event := range step.Escalations {
		if err := s.recordEscalationTx(ctx, tx, actor, event, delivery); err != nil {
			return nil, err
		}
	}
	// Emit the complete set. A first-response warning must not replace the
	// resolution clock or lower the work item's version in the browser.
	if step.Notify {
		payload, err := protojson.Marshal(&v1.WorkItem{Id: wi.Id, TenantId: wi.TenantId, DisplayKey: wi.DisplayKey, SlaTimers: wi.SlaTimers})
		if err != nil {
			return nil, err
		}
		kinds := []string{}
		for _, event := range step.Escalations {
			kinds = append(kinds, event.ThresholdKind)
		}
		if len(kinds) == 0 {
			kinds = append(kinds, "state_changed")
		}
		for _, kind := range kinds {
			if _, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID: wi.TenantId, NATSSubject: fmt.Sprintf("openmsp.%s.work_items", wi.TenantId), Visibility: wi.Visibility, EntityType: "work_item",
				EntityID: wi.Id, EntityVersion: wi.Version, Operation: "state_change", PayloadJSON: payload, CEType: "io.openmsp.v1.sla." + kind,
			}); err != nil {
				return nil, err
			}
		}
	}
	return step.Escalations, nil
}

func (s *Store) recordEscalationTx(ctx context.Context, tx pgx.Tx, actor string, event sla.Escalation, delivery func(sla.Escalation) ([]byte, error)) error {
	msg := event.Message()
	if _, err := tx.Exec(ctx, `
 INSERT INTO public.work_item_timeline_entries (
 id,tenant_id,work_item_id,entry_type,visibility,author_pseudonym_id,author_kind,body_tokenized_md)
 VALUES($1,$2,$3,'state_transition','tenant_internal',$4,'system',$5)
 `, id.NewV7(), event.TenantID, event.WorkItemID, actor, msg); err != nil {
		return err
	}
	payload, err := delivery(event)
	if err != nil {
		return err
	}
	if len(payload) > 0 {
		if err := queueDeliveryTx(ctx, tx, id.NewV7(), event.TenantID, Independent, payload); err != nil {
			return err
		}
	}
	pre, err := s.preparePreSealedAudit(ctx, &AuditAppendInput{
		TenantID: event.TenantID, ActorPseudonymID: actor, ActorKind: "system", Action: "sla." + event.ThresholdKind, TargetURI: "openmsp://work_item/" + event.WorkItemID,
		ForensicPayload: event.AuditDetail(),
	})
	if err != nil {
		return err
	}
	_, err = s.commitChainBoundAuditTx(ctx, tx, pre)
	return err
}
