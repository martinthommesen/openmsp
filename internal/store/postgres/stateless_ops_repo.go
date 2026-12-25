package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/serviceorder"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// =============================================================================
// Unified Work Items, Order Items, SLA Timers, Timelines, Links & Swarms
// =============================================================================

// Updates leave existing pins untouched. Creation supplies one pin per
// blueprint, including offerings used only on child order lines.
type ruleColumns struct {
	major, minor, override any
	rules                  []byte
}

func pinColumns(pins blueprint.Pins, blueprintID string) (ruleColumns, error) {
	if blueprintID == "" || pins == nil {
		return ruleColumns{}, nil
	}
	pin := pins[blueprintID]
	if !pin.Matches(blueprintID) {
		return ruleColumns{}, blueprint.ErrMissingPin
	}
	body, err := json.Marshal(pin)
	if err != nil {
		return ruleColumns{}, err
	}
	out := ruleColumns{major: pin.Major, minor: pin.Minor, rules: body}
	if pin.OverrideVersion > 0 {
		out.override = pin.OverrideVersion
	}
	return out, nil
}

func upsertWorkItemCoreTx(
	ctx context.Context,
	tx pgx.Tx,
	wi *v1.WorkItem,
	pins blueprint.Pins,
	expectedPrevVersion int64,
) error {
	wiID := strings.TrimSpace(wi.Id)
	if wiID == "" || !id.IsUUID(wiID) {
		wiID = id.NewV7()
		wi.Id = wiID
	}
	if !id.IsUUID(wi.RequesterPseudonymId) {
		wi.RequesterPseudonymId = id.CanonicalOrV5("actor", wi.RequesterPseudonymId)
	}
	if wi.AssigneePseudonymId != "" && !id.IsUUID(wi.AssigneePseudonymId) {
		wi.AssigneePseudonymId = id.CanonicalOrV5("actor", wi.AssigneePseudonymId)
	}
	displayKey := strings.TrimSpace(wi.DisplayKey)
	if displayKey == "" {
		if err := tx.QueryRow(ctx, `SELECT app.allocate_display_key($1::UUID, $2::work_item_kind)`, wi.TenantId, ToSQLWorkItemKind(wi.Kind)).Scan(&displayKey); err != nil {
			return fmt.Errorf("allocate display_key: %w", err)
		}
		wi.DisplayKey = displayKey
	}
	impacted := wi.ImpactedCfsUris
	if impacted == nil {
		impacted = []string{}
	}
	prio := wi.Priority
	if prio < 1 || prio > 5 {
		prio = 3
		wi.Priority = 3
	}
	sqlState, stErr := ValidateSQLLifecycleState(wi.Kind, wi.LifecycleState)
	if stErr != nil {
		return stErr
	}
	wi.LifecycleState = FromSQLLifecycleState(sqlState)
	wi.Version = max(int64(1), wi.Version)
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER && wi.LifecycleState == "OPEN" && strings.TrimSpace(wi.TemporalWorkflowId) == "" {
		wi.TemporalWorkflowId = serviceorder.WorkflowID(wi.TenantId, wiID)
	}

	var plannedStart, plannedEnd, actualStart, actualEnd, resolvedAt, closedAt any
	if wi.PlannedStartAt != nil {
		plannedStart = wi.PlannedStartAt.AsTime()
	}
	if wi.PlannedEndAt != nil {
		plannedEnd = wi.PlannedEndAt.AsTime()
	}
	if wi.ActualStartAt != nil {
		actualStart = wi.ActualStartAt.AsTime()
	}
	if wi.ActualEndAt != nil {
		actualEnd = wi.ActualEndAt.AsTime()
	}
	if wi.ResolvedAt != nil {
		resolvedAt = wi.ResolvedAt.AsTime()
	}
	if wi.ClosedAt != nil {
		closedAt = wi.ClosedAt.AsTime()
	}

	root, err := pinColumns(pins, wi.BlueprintId)
	if err != nil {
		return err
	}

	var createdAt, updatedAt time.Time
	var persistedVersion int64
	// A create expects no prior version. Updates must match the locked row.
	err = tx.QueryRow(ctx, `
			INSERT INTO public.work_items (
				id, tenant_id, sub_unit_id, kind, display_key, title, description_tokenized_md,
				lifecycle_state, status_change_reason, severity, priority, visibility,
				requester_pseudonym_id, assigned_team_id, assignee_pseudonym_id,
				primary_resource_uri, impacted_cfs_uris, blueprint_id, pinned_override_id, pinned_override_version,
				blueprint_major_version, blueprint_minor_version, tenant_override_version, pinned_effective_schema,
				custom_fields, planned_start_at, planned_end_at, actual_start_at, actual_end_at,
				change_type, risk_level, sla_policy_id, temporal_workflow_id, version, resolved_at, closed_at
			) VALUES (
				$1::UUID, $2::UUID, $3, $4::work_item_kind, $5, $6, $7,
				$8, $9, $10::severity_level, $11, $12::visibility_tier,
				$13::UUID, $14, $15,
				$16, $17, $18, $19, NULLIF($20, 0),
				$21, $22, $23, $24::JSONB,
				$25::JSONB, $26, $27, $28, $29,
				$30, $31, $32, $33, $34, $35, $36
			)
			ON CONFLICT (id) DO UPDATE
			   SET sub_unit_id = EXCLUDED.sub_unit_id,
			       title = EXCLUDED.title,
			       description_tokenized_md = EXCLUDED.description_tokenized_md,
			       lifecycle_state = EXCLUDED.lifecycle_state,
			       status_change_reason = EXCLUDED.status_change_reason,
			       severity = EXCLUDED.severity,
			       priority = EXCLUDED.priority,
			       visibility = EXCLUDED.visibility,
			       assigned_team_id = EXCLUDED.assigned_team_id,
			       assignee_pseudonym_id = EXCLUDED.assignee_pseudonym_id,
			       primary_resource_uri = EXCLUDED.primary_resource_uri,
			       impacted_cfs_uris = EXCLUDED.impacted_cfs_uris,
			       custom_fields = EXCLUDED.custom_fields,
			       planned_start_at = EXCLUDED.planned_start_at,
			       planned_end_at = EXCLUDED.planned_end_at,
			       actual_start_at = EXCLUDED.actual_start_at,
			       actual_end_at = EXCLUDED.actual_end_at,
			       change_type = EXCLUDED.change_type,
			       risk_level = EXCLUDED.risk_level,
			       sla_policy_id = EXCLUDED.sla_policy_id,
			       temporal_workflow_id = COALESCE(EXCLUDED.temporal_workflow_id, public.work_items.temporal_workflow_id),
			       version = public.work_items.version + 1,
			       resolved_at = COALESCE(EXCLUDED.resolved_at, public.work_items.resolved_at),
			       closed_at = COALESCE(EXCLUDED.closed_at, public.work_items.closed_at),
			       updated_at = now()
			 WHERE public.work_items.version = $37
			RETURNING version, created_at, updated_at
		`,
		wiID, wi.TenantId, nullableUUID(wi.SubUnitId), ToSQLWorkItemKind(wi.Kind),
		displayKey, wi.Title, wi.DescriptionTokenizedMd,
		sqlState, wi.StatusChangeReason, ToSQLSeverity(wi.Severity), prio, ToSQLVisibility(wi.Visibility),
		wi.RequesterPseudonymId, nullableUUID(wi.AssignedTeamId), nullableUUID(wi.AssigneePseudonymId),
		nullableString(wi.PrimaryResourceUri), impacted, nullableUUID(wi.BlueprintId),
		nullableUUID(wi.PinnedOverrideId), wi.PinnedOverrideVersion,
		root.major, root.minor, root.override, root.rules,
		jsonOrEmptyObject(wi.CustomFieldsJson), plannedStart, plannedEnd, actualStart, actualEnd,
		nullableString(wi.ChangeType), nullableString(wi.RiskLevel), nullableUUID(wi.SlaPolicyId),
		nullableString(wi.TemporalWorkflowId), wi.Version, resolvedAt, closedAt,
		expectedPrevVersion,
	).Scan(&persistedVersion, &createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: work_item %s expected version %d", ErrVersionConflict, wiID, expectedPrevVersion)
	}
	if err != nil {
		return fmt.Errorf("upsert work_item %s: %w", displayKey, err)
	}

	wi.Version = persistedVersion
	wi.CreatedAt = timestamppb.New(createdAt)
	wi.UpdatedAt = timestamppb.New(updatedAt)

	for idx, item := range wi.OrderItems {
		itemID := item.Id
		if itemID == "" || !id.IsUUID(itemID) {
			itemID = id.NewV7()
			item.Id = itemID
		}
		code := strings.TrimSpace(item.ItemCode)
		if code == "" {
			code = fmt.Sprintf("item-%d", idx+1)
			item.ItemCode = code
		}
		actionStr := serviceorder.Action(item.OrderAction)
		if actionStr == "" {
			return fmt.Errorf("service order item %q requires a valid action", code)
		}
		itemState, iStErr := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, item.ItemState)
		if iStErr != nil {
			return fmt.Errorf("service_order_item %s: %w", code, iStErr)
		}
		item.ItemState = orderItemState(itemState)
		relies := item.ReliesOnItemCodes
		if relies == nil {
			relies = []string{}
		}
		line, err := pinColumns(pins, item.BlueprintId)
		if err != nil {
			return fmt.Errorf("service order item %s: %w", code, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.service_order_items (
				id, tenant_id, order_work_item_id, item_code, order_action, item_state,
				blueprint_id, blueprint_major_version, blueprint_minor_version, tenant_override_version, pinned_effective_schema,
				target_cfs_uri, service_characteristics, relies_on_item_codes, temporal_child_wf_id
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5, $6,
				$7, $8, $9, $10, $11::JSONB,
				$12, $13::JSONB, $14, $15
			)
			ON CONFLICT (tenant_id, order_work_item_id, item_code) DO UPDATE
			   SET item_state = EXCLUDED.item_state,
			       target_cfs_uri = COALESCE(EXCLUDED.target_cfs_uri, public.service_order_items.target_cfs_uri),
			       temporal_child_wf_id = COALESCE(EXCLUDED.temporal_child_wf_id, public.service_order_items.temporal_child_wf_id),
			       updated_at = now()
		`,
			itemID, wi.TenantId, wiID, code, actionStr, itemState,
			nullableUUID(item.BlueprintId), line.major, line.minor, line.override, line.rules,
			nullableString(item.TargetCfsUri),
			jsonOrEmptyObject(item.ServiceCharacteristicsJson), relies, nullableString(item.TemporalChildWfId),
		); err != nil {
			return fmt.Errorf("upsert service_order_item %s: %w", code, err)
		}
	}

	// Existing timers are advanced under the work item lock. A command's
	// copy can predate a monitor tick at the same work item version.
	if expectedPrevVersion > 0 {
		return nil
	}

	for _, timer := range wi.SlaTimers {
		if timer == nil || timer.TargetDurationSecs <= 0 {
			continue
		}
		metric := strings.ToLower(strings.TrimSpace(timer.MetricKind))
		lastResumed := wi.CreatedAt.AsTime()
		if timer.LastResumedAt != nil {
			lastResumed = timer.LastResumedAt.AsTime()
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.work_item_sla_timers (
				id, tenant_id, work_item_id, metric_kind, target_duration_secs,
				accumulated_active_secs, clock_running, last_resumed_at, paused_at,
				projected_breach_at, warned_75_pct, warned_90_pct, breached, completed_at
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5,
				$6, $7, $8, $9,
				$10, $11, $12, $13, $14
			)
		`,
			id.NewV7(), wi.TenantId, wiID, metric, timer.TargetDurationSecs,
			timer.AccumulatedActiveSecs, timer.ClockRunning, lastResumed, nullableTimestamp(timer.PausedAt),
			nullableTimestamp(timer.ProjectedBreachAt), timer.Warned_75Pct, timer.Warned_90Pct, timer.Breached, nullableTimestamp(timer.CompletedAt),
		); err != nil {
			return fmt.Errorf("insert work_item_sla_timer %s: %w", metric, err)
		}
	}
	return nil
}

func emitWorkItemWALTx(ctx context.Context, tx pgx.Tx, wi *v1.WorkItem, prevVis *v1.VisibilityTier) error {
	if _, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID:           wi.TenantId,
		NATSSubject:        fmt.Sprintf("openmsp.%s.work_items", wi.TenantId),
		Visibility:         wi.Visibility,
		PreviousVisibility: prevVis,
		EntityType:         "work_item",
		EntityID:           wi.Id,
		EntityVersion:      wi.Version,
		Operation:          "upsert",
		PayloadJSON:        MarshalProtoWALPayload(wi),
		CEType:             hub.WorkItemUpserted,
	}); err != nil {
		return fmt.Errorf("emit wal_relay_event: %w", err)
	}

	return nil
}

func dispatchServiceOrderTx(ctx context.Context, tx pgx.Tx, wi *v1.WorkItem, plans serviceorder.Plans) error {
	input, err := serviceorder.Accepted(wi, plans)
	if err != nil {
		return err
	}
	for _, item := range input.Items {
		plan, err := json.Marshal(item.Plan)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO public.service_order_operations (tenant_id,order_work_item_id,item_code,plan) VALUES ($1,$2,$3,$4::jsonb)", wi.TenantId, wi.Id, item.ItemCode, plan); err != nil {
			return fmt.Errorf("pin fulfillment plan: %w", err)
		}
	}
	wfPayload, err := json.Marshal(map[string]any{
		"dispatchKind": "service_order", "tenantId": wi.TenantId, "workflowId": wi.TemporalWorkflowId,
		"taskQueue": serviceorder.Queue, "workflowName": serviceorder.Workflow, "serviceOrderInput": input,
	})
	if err != nil {
		return err
	}
	if _, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID:      wi.TenantId,
		NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", wi.TenantId),
		Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		EntityType:    "temporal_dispatch",
		EntityID:      wi.TemporalWorkflowId,
		EntityVersion: 1,
		Operation:     "start_workflow",
		PayloadJSON:   wfPayload,
		CEType:        "io.openmsp.v1.temporal.start_workflow",
	}); err != nil {
		return fmt.Errorf("emit temporal service_order start_workflow: %w", err)
	}
	return nil
}

type CreateWorkItemAtomicInput struct {
	Plans    serviceorder.Plans
	WorkItem *v1.WorkItem
	Pins     blueprint.Pins
	EmitWAL  bool
	AuditIn  *AuditAppendInput
}

// CreateWorkItemAtomic inserts the item, pins, timers, audit and workflow event.
// The command owns replay of the full RPC response.
func (s *Store) CreateWorkItemAtomic(ctx context.Context, sess SessionContext, in CreateWorkItemAtomicInput) (*v1.WorkItem, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, in.AuditIn)
	if err != nil {
		return nil, nil, err
	}
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if in.Pins == nil {
			in.Pins = blueprint.Pins{}
		}
		root := in.Pins[in.WorkItem.BlueprintId]
		in.WorkItem.PinnedOverrideId = root.OverrideID
		in.WorkItem.PinnedOverrideVersion = root.OverrideVersion
		if err := upsertWorkItemCoreTx(ctx, tx, in.WorkItem, in.Pins, 0); err != nil {
			return err
		}
		if in.EmitWAL {
			if err := emitWorkItemWALTx(ctx, tx, in.WorkItem, nil); err != nil {
				return err
			}
			// Only an open order starts fulfillment. Historical imports emit a projection only.
			if in.WorkItem.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER && in.WorkItem.LifecycleState == "OPEN" {
				if err := dispatchServiceOrderTx(ctx, tx, in.WorkItem, in.Plans); err != nil {
					return err
				}
			}
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return in.WorkItem, sealed, nil
}

// UpdateWorkItemCASInput drives atomic, SQL-CAS-guarded work item updates/transitions paired with
// optional timeline comments, incident page auto-resolution, WAL emission, and audit sealing (`B02`, `B04`, `B33`).
type UpdateWorkItemCASInput struct {
	WorkItem                *v1.WorkItem
	ExpectedVersion         int64
	PrevVisibility          *v1.VisibilityTier
	TimelineEntry           *v1.TimelineEntry
	AutoResolvePagesActorID string
	BuildPageSignalJSON     func(pageID, wfID string) []byte
	EmitWAL                 bool
	AuditIn                 *AuditAppendInput
}

// UpdateWorkItemCAS executes a parent-locked (`FOR UPDATE`), SQL-version-guarded (`WHERE version = $expected`)
// update to `work_items`, reconciles children, optionally appends a required transition comment (`B04`),
// optionally auto-resolves active incident pages inside the SAME transaction (`B33`), emits WAL,
// and commits the chain-bound audit seal atomically (`B02`, `B04`, `B33`).
func (s *Store) UpdateWorkItemCAS(ctx context.Context, sess SessionContext, in UpdateWorkItemCASInput) (*v1.WorkItem, []*v1.IncidentPage, *audit.Entry, error) {
	if in.ExpectedVersion <= 0 {
		return nil, nil, nil, fmt.Errorf("%w: expected_version must be >= 1", ErrVersionConflict)
	}
	preAudit, err := s.preparePreSealedAudit(ctx, in.AuditIn)
	if err != nil {
		return nil, nil, nil, err
	}
	var (
		resolvedPages []*v1.IncidentPage
		sealed        *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var curVersion int64
		var oldState, previousPolicy string
		if qErr := tx.QueryRow(ctx, `
			SELECT version, lifecycle_state, COALESCE(sla_policy_id::text,'')
			  FROM public.work_items
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, in.WorkItem.TenantId, in.WorkItem.Id).Scan(&curVersion, &oldState, &previousPolicy); qErr != nil {
			return qErr
		}
		if curVersion != in.ExpectedVersion {
			return fmt.Errorf("%w: work_item %s has version %d, expected %d", ErrVersionConflict, in.WorkItem.Id, curVersion, in.ExpectedVersion)
		}

		in.WorkItem.Version = in.ExpectedVersion + 1
		if err := upsertWorkItemCoreTx(ctx, tx, in.WorkItem, nil, in.ExpectedVersion); err != nil {
			return err
		}
		wi := in.WorkItem
		wi.SlaTimers = nil
		if err := hydrateTimersTx(ctx, tx, []string{wi.Id}, map[string]*v1.WorkItem{wi.Id: wi}); err != nil {
			return err
		}
		if FromSQLLifecycleState(oldState) != wi.LifecycleState || previousPolicy != wi.SlaPolicyId {
			if err := advanceTicketClockTx(ctx, tx, wi, previousPolicy, time.Now().UTC()); err != nil {
				return err
			}
		}
		if in.TimelineEntry != nil {
			if tErr := AppendTimelineEntryTx(ctx, tx, in.TimelineEntry); tErr != nil {
				return fmt.Errorf("append transition timeline entry: %w", tErr)
			}
		}
		if strings.TrimSpace(in.AutoResolvePagesActorID) != "" {
			var pErr error
			resolvedPages, pErr = AutoResolveIncidentPagesForTargetTx(
				ctx, tx, in.WorkItem.TenantId, in.WorkItem.Id, "", in.AutoResolvePagesActorID, in.BuildPageSignalJSON,
			)
			if pErr != nil {
				return fmt.Errorf("auto-resolve incident pages: %w", pErr)
			}
		}
		if in.EmitWAL {
			if err := emitWorkItemWALTx(ctx, tx, in.WorkItem, in.PrevVisibility); err != nil {
				return err
			}
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return in.WorkItem, resolvedPages, sealed, nil
}

// TransitionServiceOrderItemCAS locks the parent `work_items` row `FOR UPDATE`, transitions one
// `service_order_items` row, reconciles all sibling order items under the parent lock, updates the
// parent state + `version = version + 1`, and seals WAL + audit inside ONE ACID transaction (`B02`).
func (s *Store) TransitionServiceOrderItemCAS(
	ctx context.Context,
	sess SessionContext,
	tenantID, orderWorkItemID, itemCode, newItemState string,
	auditIn *AuditAppendInput,
) (*v1.WorkItem, *audit.Entry, error) {
	sqlItemState, stErr := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, newItemState)
	if stErr != nil {
		return nil, nil, stErr
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}

	var (
		out    *v1.WorkItem
		sealed *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		wi, qErr := scanWorkItemBaseRow(tx.QueryRow(ctx, `
			SELECT `+workItemSelectCols+`
			  FROM public.work_items
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, tenantID, orderWorkItemID).Scan)
		if qErr != nil {
			return qErr
		}
		var journal serviceorder.Journal
		if err := tx.QueryRow(ctx, "SELECT journal FROM public.service_order_operations WHERE tenant_id=$1 AND order_work_item_id=$2 AND item_code=$3 FOR UPDATE", tenantID, orderWorkItemID, itemCode).Scan(&journal); err != nil {
			return err
		}
		newParentState, newReason, err := serviceorder.ItemTransition(wi.LifecycleState, wi.StatusChangeReason, newItemState, journal)
		if err != nil {
			return err
		}
		tag, uErr := tx.Exec(ctx, `
			UPDATE public.service_order_items
			   SET item_state = $4,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID
			   AND order_work_item_id = $2::UUID
			   AND item_code = $3
		`, tenantID, orderWorkItemID, strings.TrimSpace(itemCode), sqlItemState)
		if uErr != nil {
			return uErr
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}

		if hErr := hydrateWorkItemChildrenTx(ctx, tx, []*v1.WorkItem{wi}); hErr != nil {
			return hErr
		}

		sqlParentState, pStErr := ValidateSQLLifecycleState(wi.Kind, newParentState)
		if pStErr != nil {
			return pStErr
		}

		var updAt time.Time
		var resolvedAt *time.Time
		if pErr := tx.QueryRow(ctx, `
			UPDATE public.work_items
			   SET lifecycle_state = $3,
			       status_change_reason = $4,
			       version = version + 1,
			       resolved_at = CASE WHEN $3 IN ('completed', 'failed', 'cancelled', 'compensation_failed') THEN COALESCE(resolved_at, now()) ELSE resolved_at END,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND version = $5
			 RETURNING version, updated_at, resolved_at
		`, tenantID, orderWorkItemID, sqlParentState, newReason, wi.Version).Scan(&wi.Version, &updAt, &resolvedAt); pErr != nil {
			if errors.Is(pErr, pgx.ErrNoRows) {
				return ErrVersionConflict
			}
			return pErr
		}
		wi.LifecycleState = FromSQLLifecycleState(sqlParentState)
		wi.StatusChangeReason = newReason
		wi.UpdatedAt = timestamppb.New(updAt)
		if resolvedAt != nil {
			wi.ResolvedAt = timestamppb.New(*resolvedAt)
		}
		if err := advanceTicketClockTx(ctx, tx, wi, wi.SlaPolicyId, updAt); err != nil {
			return err
		}

		if err := emitWorkItemWALTx(ctx, tx, wi, nil); err != nil {
			return err
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		out = wi
		return nil
	})
	return out, sealed, err
}

func (s *Store) GetWorkItemPin(ctx context.Context, sess SessionContext, tenantID, workItemID string) (blueprint.Pin, error) {
	var out blueprint.Pin
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var payload []byte
		var id string
		var major, minor, override int32
		err := tx.QueryRow(ctx, `
			SELECT COALESCE(blueprint_id::text,''),COALESCE(blueprint_major_version,0),
			    COALESCE(blueprint_minor_version,-1),COALESCE(tenant_override_version,0),
			    CASE WHEN jsonb_typeof(pinned_effective_schema->'base_transition_guard')='string'
                         AND jsonb_typeof(pinned_effective_schema->'ext_transition_guard')='string'
                         AND jsonb_typeof(pinned_effective_schema->'minor_version')='number'
                         AND COALESCE(pinned_effective_schema->>'override_id','')=COALESCE(pinned_override_id::text,'')
                         AND COALESCE(pinned_override_version,0)=COALESCE(tenant_override_version,0)
			         THEN pinned_effective_schema END
			FROM public.work_items WHERE tenant_id=$1::uuid AND id=$2::uuid`, tenantID, workItemID).Scan(&id, &major, &minor, &override, &payload)
		if err != nil {
			return err
		}
		if len(payload) == 0 {
			return blueprint.ErrMissingPin
		}
		if err := json.Unmarshal(payload, &out); err != nil {
			return fmt.Errorf("decode creation-time blueprint: %w", err)
		}
		if !out.Matches(id) || out.Major != major || out.Minor != minor || out.OverrideVersion != override {
			return blueprint.ErrMissingPin
		}
		return nil
	})
	return out, err
}

func scanWorkItemBaseRow(scan func(dest ...any) error) (*v1.WorkItem, error) {
	var (
		wi                                    v1.WorkItem
		kindStr, sqlState, sevStr, visStr     string
		createdAt, updatedAt                  time.Time
		plannedStart, plannedEnd, actualStart *time.Time
		actualEnd, resolvedAt, closedAt       *time.Time
	)
	if err := scan(
		&wi.Id, &wi.TenantId, &wi.SubUnitId, &kindStr, &wi.DisplayKey, &wi.Title, &wi.DescriptionTokenizedMd,
		&sqlState, &wi.StatusChangeReason, &sevStr, &wi.Priority, &visStr,
		&wi.RequesterPseudonymId, &wi.AssignedTeamId, &wi.AssigneePseudonymId,
		&wi.PrimaryResourceUri, &wi.ImpactedCfsUris, &wi.BlueprintId,
		&wi.PinnedOverrideId, &wi.PinnedOverrideVersion, (*blueprintDocument)(&wi.CustomFieldsJson),
		&wi.SlaPolicyId, &wi.TemporalWorkflowId,
		&plannedStart, &plannedEnd, &actualStart, &actualEnd,
		&wi.ChangeType, &wi.RiskLevel, &wi.Version,
		&createdAt, &updatedAt, &resolvedAt, &closedAt,
	); err != nil {
		return nil, err
	}
	wi.Kind = FromSQLWorkItemKind(kindStr)
	wi.LifecycleState = FromSQLLifecycleState(sqlState)
	wi.Severity = FromSQLSeverity(sevStr)
	wi.Visibility = FromSQLVisibility(visStr)
	wi.CreatedAt = timestamppb.New(createdAt)
	wi.UpdatedAt = timestamppb.New(updatedAt)
	if plannedStart != nil {
		wi.PlannedStartAt = timestamppb.New(*plannedStart)
	}
	if plannedEnd != nil {
		wi.PlannedEndAt = timestamppb.New(*plannedEnd)
	}
	if actualStart != nil {
		wi.ActualStartAt = timestamppb.New(*actualStart)
	}
	if actualEnd != nil {
		wi.ActualEndAt = timestamppb.New(*actualEnd)
	}
	if resolvedAt != nil {
		wi.ResolvedAt = timestamppb.New(*resolvedAt)
	}
	if closedAt != nil {
		wi.ClosedAt = timestamppb.New(*closedAt)
	}
	return &wi, nil
}

const workItemSelectCols = `
	id::TEXT, tenant_id::TEXT, COALESCE(sub_unit_id::TEXT, ''), kind::TEXT, display_key, title, description_tokenized_md,
	lifecycle_state, status_change_reason, severity::TEXT, priority, visibility::TEXT,
	requester_pseudonym_id::TEXT, COALESCE(assigned_team_id::TEXT, ''), COALESCE(assignee_pseudonym_id::TEXT, ''),
	COALESCE(primary_resource_uri, ''), impacted_cfs_uris, COALESCE(blueprint_id::TEXT, ''),
	COALESCE(pinned_override_id::TEXT, ''), COALESCE(pinned_override_version, 0), custom_fields::TEXT,
	COALESCE(sla_policy_id::TEXT, ''), COALESCE(temporal_workflow_id, ''),
	planned_start_at, planned_end_at, actual_start_at, actual_end_at,
	COALESCE(change_type, ''), COALESCE(risk_level, ''), version,
	created_at, updated_at, resolved_at, closed_at
`

func orderItemState(state string) string {
	if state == "acknowledged" {
		return "ACKNOWLEDGED"
	}
	return FromSQLLifecycleState(state)
}

const orderItemColumns = `id::TEXT, order_work_item_id::TEXT, item_code, order_action, item_state,
		       COALESCE(blueprint_id::TEXT, ''), COALESCE(target_cfs_uri, ''),
		       service_characteristics::TEXT, relies_on_item_codes, COALESCE(temporal_child_wf_id, ''),
		       created_at, updated_at`

func scanOrderItem(row pgx.Row) (*v1.ServiceOrderItem, string, error) {
	var oi v1.ServiceOrderItem
	var parentID, actionStr, stateStr string
	var createdAt, updatedAt time.Time
	if sErr := row.Scan(
		&oi.Id, &parentID, &oi.ItemCode, &actionStr, &stateStr,
		&oi.BlueprintId, &oi.TargetCfsUri, (*blueprintDocument)(&oi.ServiceCharacteristicsJson),
		&oi.ReliesOnItemCodes, &oi.TemporalChildWfId, &createdAt, &updatedAt,
	); sErr != nil {
		return nil, "", sErr
	}
	switch actionStr {
	case "modify":
		oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY
	case "delete":
		oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE
	case "noChange":
		oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE
	case "add":
		oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_ADD
	default:
		return nil, "", fmt.Errorf("invalid stored action %q", actionStr)
	}
	oi.ItemState = orderItemState(stateStr)
	oi.CreatedAt = timestamppb.New(createdAt)
	oi.UpdatedAt = timestamppb.New(updatedAt)
	return &oi, parentID, nil
}

func hydrateWorkItemChildrenTx(ctx context.Context, tx pgx.Tx, items []*v1.WorkItem) error {
	if len(items) == 0 {
		return nil
	}
	byID := make(map[string]*v1.WorkItem, len(items))
	ids := make([]string, 0, len(items))
	for _, wi := range items {
		byID[wi.Id] = wi
		ids = append(ids, wi.Id)
	}

	oRows, err := tx.Query(ctx, `
		SELECT `+orderItemColumns+`
		  FROM public.service_order_items
		 WHERE order_work_item_id = ANY($1::UUID[])
		 ORDER BY created_at ASC, item_code ASC
	`, ids)
	if err != nil {
		return err
	}
	for oRows.Next() {
		oi, parentID, sErr := scanOrderItem(oRows)
		if sErr != nil {
			oRows.Close()
			return sErr
		}
		if parent, ok := byID[parentID]; ok {
			parent.OrderItems = append(parent.OrderItems, oi)
		}
	}
	if err := oRows.Err(); err != nil {
		oRows.Close()
		return err
	}
	oRows.Close()

	return hydrateTimersTx(ctx, tx, ids, byID)
}

func hydrateTimersTx(ctx context.Context, tx pgx.Tx, ids []string, byID map[string]*v1.WorkItem) error {
	tRows, err := tx.Query(ctx, `
		SELECT work_item_id::TEXT, metric_kind, target_duration_secs, accumulated_active_secs,
		       clock_running, last_resumed_at, paused_at, projected_breach_at,
		       warned_75_pct, warned_90_pct, breached, completed_at
		  FROM public.work_item_sla_timers
		 WHERE work_item_id = ANY($1::UUID[])
		 ORDER BY metric_kind ASC
	`, ids)
	if err != nil {
		return err
	}
	for tRows.Next() {
		var parentID string
		var ts v1.SlaTimerSnapshot
		var lastResumed time.Time
		var pausedAt, breachAt, completedAt *time.Time
		if sErr := tRows.Scan(
			&parentID, &ts.MetricKind, &ts.TargetDurationSecs, &ts.AccumulatedActiveSecs,
			&ts.ClockRunning, &lastResumed, &pausedAt, &breachAt,
			&ts.Warned_75Pct, &ts.Warned_90Pct, &ts.Breached, &completedAt,
		); sErr != nil {
			tRows.Close()
			return sErr
		}
		ts.LastResumedAt = timestamppb.New(lastResumed)
		if pausedAt != nil {
			ts.PausedAt = timestamppb.New(*pausedAt)
		}
		if breachAt != nil {
			ts.ProjectedBreachAt = timestamppb.New(*breachAt)
		}
		if completedAt != nil {
			ts.CompletedAt = timestamppb.New(*completedAt)
		}
		if parent, ok := byID[parentID]; ok {
			parent.SlaTimers = append(parent.SlaTimers, &ts)
		}
	}
	tErr := tRows.Err()
	tRows.Close()
	return tErr
}

func (s *Store) GetWorkItem(ctx context.Context, sess SessionContext, tenantID, idOrDisplayKey string) (*v1.WorkItem, error) {
	idOrDisplayKey = strings.TrimSpace(idOrDisplayKey)
	var out *v1.WorkItem
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var row pgx.Row
		if id.IsUUID(idOrDisplayKey) {
			if strings.TrimSpace(tenantID) != "" {
				row = tx.QueryRow(ctx, `SELECT `+workItemSelectCols+` FROM public.work_items WHERE tenant_id = $1::UUID AND (id = NULLIF($2::TEXT, '')::UUID OR display_key = $2::TEXT)`, tenantID, idOrDisplayKey)
			} else {
				row = tx.QueryRow(ctx, `SELECT `+workItemSelectCols+` FROM public.work_items WHERE id = $1::UUID`, idOrDisplayKey)
			}
		} else {
			row = tx.QueryRow(ctx, `SELECT `+workItemSelectCols+` FROM public.work_items WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID) AND display_key = $2::TEXT`, strings.TrimSpace(tenantID), idOrDisplayKey)
		}
		wi, sErr := scanWorkItemBaseRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		if err := hydrateWorkItemChildrenTx(ctx, tx, []*v1.WorkItem{wi}); err != nil {
			return err
		}
		out = wi
		return nil
	})
	return out, err
}

func (s *Store) EmitTemporalDispatchEvent(
	ctx context.Context,
	sess SessionContext,
	tenantID, entityID, operation, ceType string,
	payloadJSON []byte,
) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
			TenantID:      tenantID,
			NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
			Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
			EntityType:    "temporal_dispatch",
			EntityID:      entityID,
			EntityVersion: 1,
			Operation:     operation,
			PayloadJSON:   payloadJSON,
			CEType:        ceType,
		})
		return err
	})
}
