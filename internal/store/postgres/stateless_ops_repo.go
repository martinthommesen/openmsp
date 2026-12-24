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
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// =============================================================================
// Unified Work Items, Order Items, SLA Timers, Timelines, Attachments, Links & Swarms
// =============================================================================

func (s *Store) VerifyOpenWorkItemForJIT(ctx context.Context, sess SessionContext, providerID, tenantID, workItemID string) (bool, error) {
	if !id.IsUUID(workItemID) {
		return false, nil
	}
	var ok bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT app.verify_open_work_item_for_jit($1::UUID, $2::UUID, $3::UUID)`, providerID, tenantID, workItemID).Scan(&ok)
	})
	return ok, err
}

// WorkItemPinnedSchema holds the immutable blueprint & override version metadata captured
// when a work item or order item is created so subsequent minor releases or override edits
// never retroactively alter existing tickets (`B07`).
type WorkItemPinnedSchema struct {
	BlueprintMajorVersion     int32
	BlueprintMinorVersion     int32
	TenantOverrideVersion     int64
	PinnedEffectiveSchemaJSON []byte
}

func (s *Store) CreateOrUpsertWorkItem(ctx context.Context, sess SessionContext, wi *v1.WorkItem, emitWAL bool, auditIn *AuditAppendInput) (*audit.Entry, error) {
	return s.CreateOrUpsertWorkItemWithPrevVis(ctx, sess, wi, nil, emitWAL, auditIn)
}

func upsertWorkItemCoreTx(
	ctx context.Context,
	tx pgx.Tx,
	wi *v1.WorkItem,
	pinned *WorkItemPinnedSchema,
	enforceVersionCAS bool,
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
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER && strings.TrimSpace(wi.TemporalWorkflowId) == "" {
		wi.TemporalWorkflowId = "wf-order-" + strings.TrimSpace(wi.TenantId) + "-" + wiID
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

	var bpMajor, bpMinor any
	var ovVer any
	var pinnedSchema any
	if pinned != nil {
		if pinned.BlueprintMajorVersion > 0 {
			bpMajor = pinned.BlueprintMajorVersion
		}
		if pinned.BlueprintMajorVersion > 0 || pinned.BlueprintMinorVersion > 0 {
			bpMinor = pinned.BlueprintMinorVersion
		}
		if pinned.TenantOverrideVersion > 0 {
			ovVer = pinned.TenantOverrideVersion
		}
		if len(pinned.PinnedEffectiveSchemaJSON) > 0 {
			pinnedSchema = pinned.PinnedEffectiveSchemaJSON
		}
	}
	if ovVer == nil && wi.PinnedOverrideVersion > 0 {
		ovVer = int64(wi.PinnedOverrideVersion)
	}

	var createdAt, updatedAt time.Time
	var persistedVersion int64
	if enforceVersionCAS {
		// Optimistic concurrency CAS (`B02`):
		//  - New rows insert cleanly with `version = max(1, wi.Version)`.
		//  - Existing rows update ONLY WHEN `public.work_items.version = $expectedPrev`
		//    and atomically increment `version = public.work_items.version + 1` in SQL!
		//  - Zero matched rows on conflict returns `ErrVersionConflict`.
		err := tx.QueryRow(ctx, `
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
			bpMajor, bpMinor, ovVer, pinnedSchema,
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
	} else {
		err := tx.QueryRow(ctx, `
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
			RETURNING version, created_at, updated_at
		`,
			wiID, wi.TenantId, nullableUUID(wi.SubUnitId), ToSQLWorkItemKind(wi.Kind),
			displayKey, wi.Title, wi.DescriptionTokenizedMd,
			sqlState, wi.StatusChangeReason, ToSQLSeverity(wi.Severity), prio, ToSQLVisibility(wi.Visibility),
			wi.RequesterPseudonymId, nullableUUID(wi.AssignedTeamId), nullableUUID(wi.AssigneePseudonymId),
			nullableString(wi.PrimaryResourceUri), impacted, nullableUUID(wi.BlueprintId),
			nullableUUID(wi.PinnedOverrideId), wi.PinnedOverrideVersion,
			bpMajor, bpMinor, ovVer, pinnedSchema,
			jsonOrEmptyObject(wi.CustomFieldsJson), plannedStart, plannedEnd, actualStart, actualEnd,
			nullableString(wi.ChangeType), nullableString(wi.RiskLevel), nullableUUID(wi.SlaPolicyId),
			nullableString(wi.TemporalWorkflowId), wi.Version, resolvedAt, closedAt,
		).Scan(&persistedVersion, &createdAt, &updatedAt)
		if err != nil {
			return fmt.Errorf("upsert work_item %s: %w", displayKey, err)
		}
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
		actionStr := "add"
		switch item.OrderAction {
		case v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY:
			actionStr = "modify"
		case v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE:
			actionStr = "delete"
		case v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE:
			actionStr = "noChange"
		}
		itemState, iStErr := ValidateSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, item.ItemState)
		if iStErr != nil {
			return fmt.Errorf("service_order_item %s: %w", code, iStErr)
		}
		item.ItemState = FromSQLLifecycleState(itemState)
		relies := item.ReliesOnItemCodes
		if relies == nil {
			relies = []string{}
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
			nullableUUID(item.BlueprintId), bpMajor, bpMinor, ovVer, pinnedSchema,
			nullableString(item.TargetCfsUri),
			jsonOrEmptyObject(item.ServiceCharacteristicsJson), relies, nullableString(item.TemporalChildWfId),
		); err != nil {
			return fmt.Errorf("upsert service_order_item %s: %w", code, err)
		}
	}

	for _, timer := range wi.SlaTimers {
		if timer == nil || timer.TargetDurationSecs <= 0 {
			continue
		}
		metric := strings.TrimSpace(timer.MetricKind)
		if metric != "first_response" && metric != "resolution" {
			metric = "resolution"
		}
		lastResumed := time.Now().UTC()
		if timer.LastResumedAt != nil {
			lastResumed = timer.LastResumedAt.AsTime()
		}
		var pausedAt, breachAt, completedAt any
		if timer.PausedAt != nil {
			pausedAt = timer.PausedAt.AsTime()
		}
		if timer.ProjectedBreachAt != nil {
			breachAt = timer.ProjectedBreachAt.AsTime()
		}
		if timer.CompletedAt != nil {
			completedAt = timer.CompletedAt.AsTime()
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
			ON CONFLICT (tenant_id, work_item_id, metric_kind) DO UPDATE
			   SET accumulated_active_secs = EXCLUDED.accumulated_active_secs,
			       clock_running = EXCLUDED.clock_running,
			       last_resumed_at = EXCLUDED.last_resumed_at,
			       paused_at = EXCLUDED.paused_at,
			       projected_breach_at = EXCLUDED.projected_breach_at,
			       warned_75_pct = EXCLUDED.warned_75_pct,
			       warned_90_pct = EXCLUDED.warned_90_pct,
			       breached = EXCLUDED.breached,
			       completed_at = EXCLUDED.completed_at
		`,
			id.NewV7(), wi.TenantId, wiID, metric, timer.TargetDurationSecs,
			timer.AccumulatedActiveSecs, timer.ClockRunning, lastResumed, pausedAt,
			breachAt, timer.Warned_75Pct, timer.Warned_90Pct, timer.Breached, completedAt,
		); err != nil {
			return fmt.Errorf("upsert work_item_sla_timer %s: %w", metric, err)
		}
	}
	return nil
}

func emitWorkItemWALTx(ctx context.Context, tx pgx.Tx, wi *v1.WorkItem, prevVis *v1.VisibilityTier, isInitialCreate bool) error {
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
		CEType:             "io.openmsp.v1.work_item.upserted",
	}); err != nil {
		return fmt.Errorf("emit wal_relay_event: %w", err)
	}

	if isInitialCreate && prevVis == nil && wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER && wi.Version == 1 {
		itemsPayload := make([]map[string]any, 0, len(wi.OrderItems))
		for _, item := range wi.OrderItems {
			act := "add"
			switch item.OrderAction {
			case v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY:
				act = "modify"
			case v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE:
				act = "delete"
			case v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE:
				act = "noChange"
			}
			itemsPayload = append(itemsPayload, map[string]any{
				"itemCode":                   item.ItemCode,
				"orderAction":                act,
				"blueprintId":                item.BlueprintId,
				"targetCfsUri":               item.TargetCfsUri,
				"serviceCharacteristicsJson": item.ServiceCharacteristicsJson,
				"reliesOnItemCodes":          item.ReliesOnItemCodes,
			})
		}
		wfPayload, _ := json.Marshal(map[string]any{
			"dispatchKind": "service_order",
			"tenantId":     wi.TenantId,
			"workflowId":   wi.TemporalWorkflowId,
			"taskQueue":    "openmsp.core.catalog",
			"workflowName": "serviceOrderFulfillmentWorkflow",
			"serviceOrderInput": map[string]any{
				"tenantId":          wi.TenantId,
				"workItemId":        wi.Id,
				"title":             wi.Title,
				"blueprintId":       wi.BlueprintId,
				"targetResourceUri": wi.PrimaryResourceUri,
				"items":             itemsPayload,
			},
		})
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
	}
	return nil
}

// CreateOrUpsertWorkItemWithPrevVis inserts a new work item OR updates an existing work item
// with SQL optimistic concurrency CAS (`WHERE public.work_items.version = wi.Version - 1` and
// `SET version = version + 1`), rejecting stale concurrent edits with `ErrVersionConflict` (`B02`).
func (s *Store) CreateOrUpsertWorkItemWithPrevVis(ctx context.Context, sess SessionContext, wi *v1.WorkItem, prevVis *v1.VisibilityTier, emitWAL bool, auditIn *AuditAppendInput) (*audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, err
	}

	var sealedEntry *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		expectedPrev := wi.Version - 1
		if expectedPrev < 0 {
			expectedPrev = 0
		}
		if err := upsertWorkItemCoreTx(ctx, tx, wi, nil, true, expectedPrev); err != nil {
			return err
		}
		if emitWAL {
			if err := emitWorkItemWALTx(ctx, tx, wi, prevVis, wi.Version == 1); err != nil {
				return err
			}
		}
		if preAudit != nil {
			e, err := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if err != nil {
				return err
			}
			sealedEntry = &e
		}
		return nil
	})
	return sealedEntry, err
}

// CreateWorkItemAtomicInput drives idempotent, pinned-schema, audit-sealed work item creation (`B01`, `B04`, `B07`).
type CreateWorkItemAtomicInput struct {
	WorkItem       *v1.WorkItem
	PinnedSchema   *WorkItemPinnedSchema
	IdempotencyKey string
	ActorID        string
	RPCMethod      string
	RequestSHA256  string
	EmitWAL        bool
	AuditIn        *AuditAppendInput
}

// CreateWorkItemAtomic executes `command_idempotency_ledger` reservation/replay, work item +
// order items + SLA timers insertion with pinned blueprint/override schema, WAL emission, and
// audit sealing in ONE ACID PostgreSQL transaction (`B01`, `B04`, `B07`).
func (s *Store) CreateWorkItemAtomic(ctx context.Context, sess SessionContext, in CreateWorkItemAtomicInput) (*v1.WorkItem, *audit.Entry, bool, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, in.AuditIn)
	if err != nil {
		return nil, nil, false, err
	}
	var (
		out      *v1.WorkItem
		sealed   *audit.Entry
		replayed bool
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		idemKey := strings.TrimSpace(in.IdempotencyKey)
		rpcMethod := strings.TrimSpace(in.RPCMethod)
		if rpcMethod == "" {
			rpcMethod = "/openmsp.v1.OperationsService/CreateWorkItem"
		}
		if idemKey != "" {
			cached, hit, rErr := ReserveOrReplayIdempotentCommandTx(ctx, tx, in.WorkItem.TenantId, in.ActorID, rpcMethod, idemKey, in.RequestSHA256)
			if rErr != nil {
				return rErr
			}
			if hit {
				var replayWI v1.WorkItem
				if uErr := proto.Unmarshal(cached, &replayWI); uErr != nil {
					return fmt.Errorf("unmarshal cached idempotent work_item: %w", uErr)
				}
				out = &replayWI
				replayed = true
				return nil
			}
		}

		if err := upsertWorkItemCoreTx(ctx, tx, in.WorkItem, in.PinnedSchema, true, 0); err != nil {
			return err
		}
		if in.EmitWAL {
			if err := emitWorkItemWALTx(ctx, tx, in.WorkItem, nil, true); err != nil {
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
		if idemKey != "" {
			respBytes, mErr := proto.Marshal(in.WorkItem)
			if mErr != nil {
				return mErr
			}
			if cErr := CompleteIdempotentCommandTx(ctx, tx, in.WorkItem.TenantId, in.ActorID, rpcMethod, idemKey, "COMPLETED", respBytes); cErr != nil {
				return cErr
			}
		}
		out = in.WorkItem
		return nil
	})
	return out, sealed, replayed, err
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
		if qErr := tx.QueryRow(ctx, `
			SELECT version
			  FROM public.work_items
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, in.WorkItem.TenantId, in.WorkItem.Id).Scan(&curVersion); qErr != nil {
			return qErr
		}
		if curVersion != in.ExpectedVersion {
			return fmt.Errorf("%w: work_item %s has version %d, expected %d", ErrVersionConflict, in.WorkItem.Id, curVersion, in.ExpectedVersion)
		}

		in.WorkItem.Version = in.ExpectedVersion + 1
		if err := upsertWorkItemCoreTx(ctx, tx, in.WorkItem, nil, true, in.ExpectedVersion); err != nil {
			return err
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
			if err := emitWorkItemWALTx(ctx, tx, in.WorkItem, in.PrevVisibility, false); err != nil {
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
	tenantID, orderWorkItemID, itemCode, newItemState, targetCFSURI, childWorkflowID string,
	expectedParentVersion int64,
	reconcileParent func(parent *v1.WorkItem) (newParentState string, reason string),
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
		if expectedParentVersion > 0 && wi.Version != expectedParentVersion {
			return fmt.Errorf("%w: service_order %s has version %d, expected %d", ErrVersionConflict, orderWorkItemID, wi.Version, expectedParentVersion)
		}

		tag, uErr := tx.Exec(ctx, `
			UPDATE public.service_order_items
			   SET item_state = $4,
			       target_cfs_uri = COALESCE(NULLIF($5, ''), target_cfs_uri),
			       temporal_child_wf_id = COALESCE(NULLIF($6, ''), temporal_child_wf_id),
			       updated_at = now()
			 WHERE tenant_id = $1::UUID
			   AND order_work_item_id = $2::UUID
			   AND item_code = $3
		`, tenantID, orderWorkItemID, strings.TrimSpace(itemCode), sqlItemState, strings.TrimSpace(targetCFSURI), strings.TrimSpace(childWorkflowID))
		if uErr != nil {
			return uErr
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}

		if hErr := hydrateWorkItemChildrenTx(ctx, tx, []*v1.WorkItem{wi}); hErr != nil {
			return hErr
		}

		newParentState := wi.LifecycleState
		newReason := wi.StatusChangeReason
		if reconcileParent != nil {
			st, rsn := reconcileParent(wi)
			if strings.TrimSpace(st) != "" {
				newParentState = st
			}
			if strings.TrimSpace(rsn) != "" {
				newReason = rsn
			}
		}
		sqlParentState, pStErr := ValidateSQLLifecycleState(wi.Kind, newParentState)
		if pStErr != nil {
			return pStErr
		}

		var updAt time.Time
		if pErr := tx.QueryRow(ctx, `
			UPDATE public.work_items
			   SET lifecycle_state = $3,
			       status_change_reason = $4,
			       version = version + 1,
			       resolved_at = CASE WHEN $3 IN ('completed', 'failed', 'cancelled', 'compensation_failed') THEN COALESCE(resolved_at, now()) ELSE resolved_at END,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND version = $5
			 RETURNING version, updated_at
		`, tenantID, orderWorkItemID, sqlParentState, newReason, wi.Version).Scan(&wi.Version, &updAt); pErr != nil {
			if errors.Is(pErr, pgx.ErrNoRows) {
				return ErrVersionConflict
			}
			return pErr
		}
		wi.LifecycleState = FromSQLLifecycleState(sqlParentState)
		wi.StatusChangeReason = newReason
		wi.UpdatedAt = timestamppb.New(updAt)

		if err := emitWorkItemWALTx(ctx, tx, wi, nil, false); err != nil {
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

// GetWorkItemPinnedSchema retrieves the immutable blueprint version, override version, and
// resolved JSON schema snapshot pinned onto a work item at creation (`B07`).
func (s *Store) GetWorkItemPinnedSchema(ctx context.Context, sess SessionContext, tenantID, workItemID string) (WorkItemPinnedSchema, error) {
	var out WorkItemPinnedSchema
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var major, minor *int32
		var ovVer *int64
		var schemaBytes []byte
		if qErr := tx.QueryRow(ctx, `
			SELECT blueprint_major_version, blueprint_minor_version,
			       COALESCE(tenant_override_version, pinned_override_version::BIGINT),
			       pinned_effective_schema
			  FROM public.work_items
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, workItemID).Scan(&major, &minor, &ovVer, &schemaBytes); qErr != nil {
			return qErr
		}
		if major != nil {
			out.BlueprintMajorVersion = *major
		}
		if minor != nil {
			out.BlueprintMinorVersion = *minor
		}
		if ovVer != nil {
			out.TenantOverrideVersion = *ovVer
		}
		out.PinnedEffectiveSchemaJSON = schemaBytes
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
		&wi.PinnedOverrideId, &wi.PinnedOverrideVersion, &wi.CustomFieldsJson,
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
		SELECT id::TEXT, order_work_item_id::TEXT, item_code, order_action, item_state,
		       COALESCE(blueprint_id::TEXT, ''), COALESCE(target_cfs_uri, ''),
		       service_characteristics::TEXT, relies_on_item_codes, COALESCE(temporal_child_wf_id, ''),
		       created_at, updated_at
		  FROM public.service_order_items
		 WHERE order_work_item_id = ANY($1::UUID[])
		 ORDER BY created_at ASC, item_code ASC
	`, ids)
	if err != nil {
		return err
	}
	for oRows.Next() {
		var oi v1.ServiceOrderItem
		var parentID, actionStr, stateStr string
		var createdAt, updatedAt time.Time
		if sErr := oRows.Scan(
			&oi.Id, &parentID, &oi.ItemCode, &actionStr, &stateStr,
			&oi.BlueprintId, &oi.TargetCfsUri, &oi.ServiceCharacteristicsJson,
			&oi.ReliesOnItemCodes, &oi.TemporalChildWfId, &createdAt, &updatedAt,
		); sErr != nil {
			oRows.Close()
			return sErr
		}
		switch actionStr {
		case "modify":
			oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY
		case "delete":
			oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE
		case "noChange":
			oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE
		default:
			oi.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_ADD
		}
		oi.ItemState = FromSQLLifecycleState(stateStr)
		oi.CreatedAt = timestamppb.New(createdAt)
		oi.UpdatedAt = timestamppb.New(updatedAt)
		if parent, ok := byID[parentID]; ok {
			parent.OrderItems = append(parent.OrderItems, &oi)
		}
	}
	if err := oRows.Err(); err != nil {
		oRows.Close()
		return err
	}
	oRows.Close()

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

// WorkItemListFilter pushes ALL `ListWorkItems` predicates and pagination directly into SQL
// before hydrating `service_order_items` and `work_item_sla_timers` (`B15`).
type WorkItemListFilter struct {
	TenantID             string
	Kind                 v1.WorkItemKind
	LifecycleStates      []string
	OnlySLABreached      bool
	AssigneePseudonymID  string
	RequesterPseudonymID string
	AssignedTeamID       string
	SearchQuery          string
	PageSize             int
	Offset               int
}

func (s *Store) ListWorkItems(ctx context.Context, sess SessionContext) ([]*v1.WorkItem, error) {
	items, _, _, err := s.ListWorkItemsFiltered(ctx, sess, WorkItemListFilter{})
	return items, err
}

// ListWorkItemsFiltered executes SQL-pushed-down filtering, stable tenant-aware ordering
// (`priority ASC, tenant_id ASC, display_key ASC, id ASC`), and pagination BEFORE hydrating children (`B15`).
func (s *Store) ListWorkItemsFiltered(ctx context.Context, sess SessionContext, f WorkItemListFilter) ([]*v1.WorkItem, int64, bool, error) {
	var (
		clauses []string
		args    []any
	)
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if tid := strings.TrimSpace(f.TenantID); tid != "" {
		if !id.IsUUID(tid) {
			return nil, 0, false, nil
		}
		clauses = append(clauses, "w.tenant_id = "+addArg(tid)+"::UUID")
	}
	if f.Kind != v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED {
		clauses = append(clauses, "w.kind = "+addArg(ToSQLWorkItemKind(f.Kind))+"::work_item_kind")
	}
	if len(f.LifecycleStates) > 0 {
		var sqlStates []string
		for _, raw := range f.LifecycleStates {
			if t := strings.TrimSpace(raw); t != "" {
				sqlStates = append(sqlStates, t)
				sqlStates = append(sqlStates, ToSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, t))
				sqlStates = append(sqlStates, ToSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, t))
				sqlStates = append(sqlStates, ToSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_CHANGE, t))
			}
		}
		if len(sqlStates) > 0 {
			clauses = append(clauses, "w.lifecycle_state = ANY("+addArg(sqlStates)+"::TEXT[])")
		}
	}
	if f.OnlySLABreached {
		clauses = append(clauses, `EXISTS (
			SELECT 1
			  FROM public.work_item_sla_timers tm
			 WHERE tm.tenant_id = w.tenant_id
			   AND tm.work_item_id = w.id
			   AND tm.breached = true
		)`)
	}
	if assignee := strings.TrimSpace(f.AssigneePseudonymID); assignee != "" {
		if !id.IsUUID(assignee) {
			assignee = id.CanonicalOrV5("actor", assignee)
		}
		clauses = append(clauses, "w.assignee_pseudonym_id = "+addArg(assignee)+"::UUID")
	}
	if requester := strings.TrimSpace(f.RequesterPseudonymID); requester != "" {
		if !id.IsUUID(requester) {
			requester = id.CanonicalOrV5("actor", requester)
		}
		clauses = append(clauses, "w.requester_pseudonym_id = "+addArg(requester)+"::UUID")
	}
	if teamID := strings.TrimSpace(f.AssignedTeamID); teamID != "" {
		if !id.IsUUID(teamID) {
			return nil, 0, false, nil
		}
		clauses = append(clauses, "w.assigned_team_id = "+addArg(teamID)+"::UUID")
	}
	if sq := strings.TrimSpace(f.SearchQuery); sq != "" {
		p := addArg("%" + sq + "%")
		clauses = append(clauses, fmt.Sprintf("(w.display_key ILIKE %s OR w.title ILIKE %s OR w.description_tokenized_md ILIKE %s OR COALESCE(w.primary_resource_uri, '') ILIKE %s)", p, p, p, p))
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = " WHERE " + strings.Join(clauses, " AND ")
	}
	pageSQL := ""
	limit := f.PageSize
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	if limit > 0 {
		if limit > 500 {
			limit = 500
		}
		pageSQL = fmt.Sprintf(" LIMIT %s OFFSET %s", addArg(limit+1), addArg(offset))
	} else if offset > 0 {
		pageSQL = fmt.Sprintf(" OFFSET %s", addArg(offset))
	}

	var out []*v1.WorkItem
	var totalCount int64
	var hasMore bool
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT w.id::TEXT, w.tenant_id::TEXT, COALESCE(w.sub_unit_id::TEXT, ''), w.kind::TEXT, w.display_key, w.title, w.description_tokenized_md,
			       w.lifecycle_state, w.status_change_reason, w.severity::TEXT, w.priority, w.visibility::TEXT,
			       w.requester_pseudonym_id::TEXT, COALESCE(w.assigned_team_id::TEXT, ''), COALESCE(w.assignee_pseudonym_id::TEXT, ''),
			       COALESCE(w.primary_resource_uri, ''), w.impacted_cfs_uris, COALESCE(w.blueprint_id::TEXT, ''),
			       COALESCE(w.pinned_override_id::TEXT, ''), COALESCE(w.pinned_override_version, 0), w.custom_fields::TEXT,
			       COALESCE(w.sla_policy_id::TEXT, ''), COALESCE(w.temporal_workflow_id, ''),
			       w.planned_start_at, w.planned_end_at, w.actual_start_at, w.actual_end_at,
			       COALESCE(w.change_type, ''), COALESCE(w.risk_level, ''), w.version,
			       w.created_at, w.updated_at, w.resolved_at, w.closed_at,
			       COUNT(*) OVER()::BIGINT
			  FROM public.work_items w`+whereSQL+`
			 ORDER BY w.priority ASC, w.tenant_id ASC, w.display_key ASC, w.id ASC`+pageSQL, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var (
				wi                                    v1.WorkItem
				kindStr, sqlState, sevStr, visStr     string
				createdAt, updatedAt                  time.Time
				plannedStart, plannedEnd, actualStart *time.Time
				actualEnd, resolvedAt, closedAt       *time.Time
				rowTotal                              int64
			)
			if sErr := rows.Scan(
				&wi.Id, &wi.TenantId, &wi.SubUnitId, &kindStr, &wi.DisplayKey, &wi.Title, &wi.DescriptionTokenizedMd,
				&sqlState, &wi.StatusChangeReason, &sevStr, &wi.Priority, &visStr,
				&wi.RequesterPseudonymId, &wi.AssignedTeamId, &wi.AssigneePseudonymId,
				&wi.PrimaryResourceUri, &wi.ImpactedCfsUris, &wi.BlueprintId,
				&wi.PinnedOverrideId, &wi.PinnedOverrideVersion, &wi.CustomFieldsJson,
				&wi.SlaPolicyId, &wi.TemporalWorkflowId,
				&plannedStart, &plannedEnd, &actualStart, &actualEnd,
				&wi.ChangeType, &wi.RiskLevel, &wi.Version,
				&createdAt, &updatedAt, &resolvedAt, &closedAt,
				&rowTotal,
			); sErr != nil {
				rows.Close()
				return sErr
			}
			totalCount = rowTotal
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
			out = append(out, &wi)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if limit > 0 && len(out) > limit {
			hasMore = true
			out = out[:limit]
		}
		return hydrateWorkItemChildrenTx(ctx, tx, out)
	})
	return out, totalCount, hasMore, err
}

func (s *Store) AppendTimelineEntry(ctx context.Context, sess SessionContext, entry *v1.TimelineEntry, auditIn *AuditAppendInput) (*v1.TimelineEntry, *audit.Entry, error) {
	if entry.Id == "" || !id.IsUUID(entry.Id) {
		entry.Id = id.NewV7()
	}
	if !id.IsUUID(entry.AuthorPseudonymId) {
		entry.AuthorPseudonymId = id.CanonicalOrV5("actor", entry.AuthorPseudonymId)
	}
	entryType := strings.ToLower(strings.TrimSpace(entry.EntryType))
	switch entryType {
	case "state_transition", "agent_diagnostic", "swarm_broadcast", "approval_event":
	default:
		entryType = "comment"
	}
	authorKind := strings.ToLower(strings.TrimSpace(entry.AuthorKind))
	switch authorKind {
	case "ai_agent", "agent", "agent_worker":
		authorKind = "ai_agent"
	case "system":
		authorKind = "system"
	default:
		authorKind = "human"
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	var sealed *audit.Entry
	var createdAt time.Time
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO public.work_item_timeline_entries (
				id, tenant_id, work_item_id, entry_type, visibility, author_pseudonym_id, author_kind,
				from_lifecycle_state, to_lifecycle_state, status_change_reason, body_tokenized_md,
				email_message_id, email_in_reply_to, external_chat_thread_id
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5::visibility_tier, $6::UUID, $7,
				$8, $9, $10, $11,
				$12, $13, $14
			)
			RETURNING created_at
		`,
			entry.Id, entry.TenantId, entry.WorkItemId, entryType, ToSQLVisibility(entry.Visibility),
			entry.AuthorPseudonymId, authorKind,
			nullableString(entry.FromLifecycleState), nullableString(entry.ToLifecycleState),
			nullableString(entry.StatusChangeReason), entry.BodyTokenizedMd,
			nullableString(entry.EmailMessageId), nullableString(entry.EmailInReplyTo), nullableString(entry.ExternalChatThreadId),
		).Scan(&createdAt); err != nil {
			return err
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
	entry.EntryType = strings.ToUpper(entryType)
	entry.AuthorKind = authorKind
	entry.CreatedAt = timestamppb.New(createdAt)
	return entry, sealed, nil
}

func (s *Store) ListTimelineEntries(ctx context.Context, sess SessionContext, tenantID, workItemID string) ([]*v1.TimelineEntry, error) {
	var out []*v1.TimelineEntry
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, work_item_id::TEXT, entry_type, visibility::TEXT,
			       author_pseudonym_id::TEXT, author_kind, COALESCE(from_lifecycle_state, ''),
			       COALESCE(to_lifecycle_state, ''), COALESCE(status_change_reason, ''),
			       body_tokenized_md, COALESCE(email_message_id, ''), COALESCE(email_in_reply_to, ''),
			       COALESCE(external_chat_thread_id, ''), created_at
			  FROM public.work_item_timeline_entries
			 WHERE tenant_id = $1::UUID AND work_item_id = $2::UUID
			 ORDER BY created_at ASC
		`, tenantID, workItemID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var te v1.TimelineEntry
			var et, visStr string
			var createdAt time.Time
			if err := rows.Scan(
				&te.Id, &te.TenantId, &te.WorkItemId, &et, &visStr,
				&te.AuthorPseudonymId, &te.AuthorKind, &te.FromLifecycleState,
				&te.ToLifecycleState, &te.StatusChangeReason,
				&te.BodyTokenizedMd, &te.EmailMessageId, &te.EmailInReplyTo,
				&te.ExternalChatThreadId, &createdAt,
			); err != nil {
				return err
			}
			te.EntryType = strings.ToUpper(et)
			te.Visibility = FromSQLVisibility(visStr)
			te.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &te)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpsertAttachment(ctx context.Context, sess SessionContext, att *v1.Attachment, objectStoreKey string, auditIn *AuditAppendInput) (*v1.Attachment, *audit.Entry, error) {
	if att.Id == "" || !id.IsUUID(att.Id) {
		att.Id = id.NewV7()
	}
	if !id.IsUUID(att.UploadedByPseudonymId) {
		att.UploadedByPseudonymId = id.CanonicalOrV5("actor", att.UploadedByPseudonymId)
	}
	status := strings.ToLower(strings.TrimSpace(att.UploadStatus))
	switch status {
	case "verified", "quarantined":
	default:
		status = "pending_upload"
	}
	if objectStoreKey == "" {
		objectStoreKey = fmt.Sprintf("tenants/%s/attachments/%s", att.TenantId, att.Id)
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	var sealed *audit.Entry
	var createdAt time.Time
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO public.work_item_attachments (
				id, tenant_id, work_item_id, visibility, upload_status, filename,
				content_type, byte_size, sha256_digest, object_store_key, uploaded_by_pseudonym
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::visibility_tier, $5, $6,
				$7, $8, $9, $10, $11::UUID
			)
			ON CONFLICT (id) DO UPDATE
			   SET upload_status = EXCLUDED.upload_status
			RETURNING created_at
		`,
			att.Id, att.TenantId, att.WorkItemId, ToSQLVisibility(att.Visibility), status, att.Filename,
			att.ContentType, max(int64(0), att.ByteSize), att.Sha256Digest, objectStoreKey, att.UploadedByPseudonymId,
		).Scan(&createdAt); err != nil {
			return err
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
	att.UploadStatus = strings.ToUpper(status)
	att.CreatedAt = timestamppb.New(createdAt)
	return att, sealed, nil
}

type ExpiredPendingAttachment struct {
	ID             string
	TenantID       string
	ObjectStoreKey string
	CreatedAt      time.Time
}

func (s *Store) GetAttachmentWithObjectKey(ctx context.Context, sess SessionContext, tenantID, attachmentID string) (*v1.Attachment, string, error) {
	var att v1.Attachment
	var visStr, statStr, objectKey string
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, work_item_id::TEXT, visibility::TEXT, upload_status,
			       filename, COALESCE(verified_content_type, content_type), byte_size, sha256_digest,
			       object_store_key, uploaded_by_pseudonym::TEXT, created_at
			  FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, attachmentID).Scan(
			&att.Id, &att.TenantId, &att.WorkItemId, &visStr, &statStr,
			&att.Filename, &att.ContentType, &att.ByteSize, &att.Sha256Digest,
			&objectKey, &att.UploadedByPseudonymId, &createdAt,
		)
	})
	if err != nil {
		return nil, "", err
	}
	att.Visibility = FromSQLVisibility(visStr)
	if statStr == "verified" {
		att.UploadStatus = "CLEAN_VERIFIED"
	} else {
		att.UploadStatus = strings.ToUpper(statStr)
	}
	att.CreatedAt = timestamppb.New(createdAt)
	return &att, objectKey, nil
}

func (s *Store) GetAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID string) (*v1.Attachment, error) {
	att, _, err := s.GetAttachmentWithObjectKey(ctx, sess, tenantID, attachmentID)
	return att, err
}

func (s *Store) CountPendingAttachments(ctx context.Context, sess SessionContext, tenantID, uploaderPseudonymID string) (actorCount int64, tenantCount int64, err error) {
	actorUUID := uploaderPseudonymID
	if !id.IsUUID(actorUUID) {
		actorUUID = id.CanonicalOrV5("actor", actorUUID)
	}
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT
				COUNT(*) FILTER (WHERE uploaded_by_pseudonym = $2::UUID),
				COUNT(*)
			  FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID
			   AND upload_status = 'pending_upload'
		`, tenantID, actorUUID).Scan(&actorCount, &tenantCount)
	})
	return actorCount, tenantCount, err
}

func (s *Store) MarkAttachmentVerified(
	ctx context.Context,
	sess SessionContext,
	tenantID, attachmentID, verifiedContentType string,
	verifiedBytes int64,
	auditIn *AuditAppendInput,
) (*v1.Attachment, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, uErr := tx.Exec(ctx, `
			UPDATE public.work_item_attachments
			   SET upload_status         = 'verified',
			       verified_at           = now(),
			       verified_content_type = $3,
			       content_type          = $3,
			       byte_size             = $4,
			       quarantine_reason     = NULL
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND upload_status = 'pending_upload'
		`, tenantID, attachmentID, verifiedContentType, verifiedBytes)
		if uErr != nil {
			return uErr
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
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
	att, err := s.GetAttachment(ctx, sess, tenantID, attachmentID)
	return att, sealed, err
}

func (s *Store) QuarantineAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID, reason string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.work_item_attachments
			   SET upload_status     = 'quarantined',
			       quarantine_reason = $3
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND upload_status = 'pending_upload'
		`, tenantID, attachmentID, reason)
		return err
	})
}

func (s *Store) ListAttachments(ctx context.Context, sess SessionContext, tenantID, workItemID string) ([]*v1.Attachment, error) {
	var out []*v1.Attachment
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, work_item_id::TEXT, visibility::TEXT, upload_status,
			       filename, COALESCE(verified_content_type, content_type), byte_size, sha256_digest, uploaded_by_pseudonym::TEXT, created_at
			  FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID AND work_item_id = $2::UUID AND upload_status = 'verified'
			 ORDER BY created_at ASC
		`, tenantID, workItemID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var att v1.Attachment
			var visStr, statStr string
			var createdAt time.Time
			if err := rows.Scan(
				&att.Id, &att.TenantId, &att.WorkItemId, &visStr, &statStr,
				&att.Filename, &att.ContentType, &att.ByteSize, &att.Sha256Digest, &att.UploadedByPseudonymId, &createdAt,
			); err != nil {
				return err
			}
			att.Visibility = FromSQLVisibility(visStr)
			if statStr == "verified" {
				att.UploadStatus = "CLEAN_VERIFIED"
			} else {
				att.UploadStatus = strings.ToUpper(statStr)
			}
			att.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &att)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID string) error {
	return s.DeleteAttachmentWithHook(ctx, sess, tenantID, attachmentID, nil)
}

// MarkAttachmentPendingDelete executes Phase 1 of two-phase attachment deletion (`B19`):
// transitions the attachment row to `'pending_delete'` (hiding it immediately from `ListAttachments`)
// and commits BEFORE external S3 object deletion executes.
func (s *Store) MarkAttachmentPendingDelete(ctx context.Context, sess SessionContext, tenantID, attachmentID string) (string, error) {
	var objectKey string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			UPDATE public.work_item_attachments
			   SET upload_status     = 'pending_delete',
			       quarantine_reason = COALESCE(quarantine_reason, 'pending_delete')
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			 RETURNING object_store_key
		`, tenantID, attachmentID).Scan(&objectKey)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return pgx.ErrNoRows
		}
		return qErr
	})
	return objectKey, err
}

// FinalizePendingDeleteAttachment executes Phase 3 of two-phase attachment deletion (`B19`):
// removes the DB row once external S3 deletion has succeeded.
func (s *Store) FinalizePendingDeleteAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND upload_status IN ('pending_delete', 'PENDING_DELETE', 'quarantined')
		`, tenantID, attachmentID)
		return err
	})
}

// DeleteAttachmentWithHook executes two-phase `pending_delete` deletion (`B19`):
//  1. Marks the row `'pending_delete'` and commits tx 1 BEFORE invoking `beforeCommit` (S3 `DeleteObject`),
//     so a verified attachment can NEVER remain visible pointing to a deleted S3 blob if SQL commit fails.
//  2. Runs `beforeCommit` outside the DB transaction. If it fails transiently, the row stays
//     `'pending_delete'` for the background reaper to finish deleting the S3 blob and DB row.
//  3. Removes the `'pending_delete'` row in tx 2.
func (s *Store) DeleteAttachmentWithHook(
	ctx context.Context,
	sess SessionContext,
	tenantID, attachmentID string,
	beforeCommit func() error,
) error {
	if _, err := s.MarkAttachmentPendingDelete(ctx, sess, tenantID, attachmentID); err != nil {
		return err
	}
	if beforeCommit != nil {
		if hErr := beforeCommit(); hErr != nil {
			return hErr
		}
	}
	return s.FinalizePendingDeleteAttachment(ctx, sess, tenantID, attachmentID)
}

func (s *Store) DeleteQuarantinedAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND upload_status IN ('quarantined', 'pending_delete', 'PENDING_DELETE')
		`, tenantID, attachmentID)
		return err
	})
}

// ClaimExpiredPendingAttachments atomically claims expired `pending_upload` rows (transitioning
// them to `'quarantined'` via `FOR UPDATE SKIP LOCKED`), previously `'quarantined'` rows, AND
// interrupted two-phase `'pending_delete'` rows (`B19`) so the reaper cleans up all orphaned S3 blobs.
func (s *Store) ClaimExpiredPendingAttachments(ctx context.Context, sess SessionContext, olderThan time.Time, limit int) ([]ExpiredPendingAttachment, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []ExpiredPendingAttachment
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH claimed AS (
				SELECT id
				  FROM public.work_item_attachments
				 WHERE (
				       (upload_status = 'pending_upload' AND created_at <= $1)
				       OR upload_status IN ('quarantined', 'pending_delete', 'PENDING_DELETE')
				 )
				 ORDER BY created_at ASC, id ASC
				 LIMIT $2
				   FOR UPDATE SKIP LOCKED
			)
			UPDATE public.work_item_attachments a
			   SET upload_status     = CASE
			                               WHEN a.upload_status IN ('pending_delete', 'PENDING_DELETE') THEN 'pending_delete'
			                               ELSE 'quarantined'
			                           END,
			       quarantine_reason = COALESCE(a.quarantine_reason, 'expired_pending_upload')
			  FROM claimed
			 WHERE a.id = claimed.id
			 RETURNING a.id::TEXT, a.tenant_id::TEXT, a.object_store_key, a.created_at
		`, olderThan.UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ExpiredPendingAttachment
			if sErr := rows.Scan(&item.ID, &item.TenantID, &item.ObjectStoreKey, &item.CreatedAt); sErr != nil {
				return sErr
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) ListExpiredPendingAttachments(ctx context.Context, sess SessionContext, olderThan time.Time, limit int) ([]ExpiredPendingAttachment, error) {
	return s.ClaimExpiredPendingAttachments(ctx, sess, olderThan, limit)
}

func (s *Store) ListTenantAttachmentObjectKeys(ctx context.Context, sess SessionContext, tenantID string) ([]string, error) {
	var keys []string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT object_store_key
			  FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if sErr := rows.Scan(&k); sErr != nil {
				return sErr
			}
			if strings.TrimSpace(k) != "" {
				keys = append(keys, k)
			}
		}
		return rows.Err()
	})
	return keys, err
}

func (s *Store) DeleteTenantAttachmentRows(ctx context.Context, sess SessionContext, tenantID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.work_item_attachments WHERE tenant_id = $1::UUID`, tenantID)
		return err
	})
}

func (s *Store) ListSubjectAttachmentObjectKeys(ctx context.Context, sess SessionContext, tenantID, subjectPseudonymID string) ([]ExpiredPendingAttachment, error) {
	var out []ExpiredPendingAttachment
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, object_store_key, created_at
			  FROM public.work_item_attachments
			 WHERE tenant_id = $1::UUID
			   AND uploaded_by_pseudonym = $2::UUID
		`, tenantID, subjectPseudonymID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ExpiredPendingAttachment
			if sErr := rows.Scan(&item.ID, &item.TenantID, &item.ObjectStoreKey, &item.CreatedAt); sErr != nil {
				return sErr
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpsertWorkItemLink(ctx context.Context, sess SessionContext, tenantID string, link *v1.WorkItemLink) (*v1.WorkItemLink, error) {
	kind := strings.ToLower(strings.TrimSpace(link.LinkKind))
	switch kind {
	case "caused_by", "mitigated_by", "duplicate_of", "known_error_for", "blocks":
	default:
		kind = "caused_by"
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.work_item_links (tenant_id, source_work_item_id, link_kind, target_work_item_id)
			VALUES ($1::UUID, $2::UUID, $3, $4::UUID)
			ON CONFLICT (tenant_id, source_work_item_id, link_kind, target_work_item_id) DO UPDATE
			   SET link_kind = EXCLUDED.link_kind
			RETURNING created_at
		`, tenantID, link.SourceWorkItemId, kind, link.TargetWorkItemId).Scan(&createdAt)
	})
	if err != nil {
		return nil, err
	}
	link.LinkKind = kind
	link.CreatedAt = timestamppb.New(createdAt)
	return link, nil
}

func (s *Store) DeleteWorkItemLink(ctx context.Context, sess SessionContext, tenantID, srcID, kind, dstID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.work_item_links
			 WHERE tenant_id = $1::UUID AND source_work_item_id = $2::UUID AND link_kind = $3 AND target_work_item_id = $4::UUID
		`, tenantID, srcID, strings.ToLower(strings.TrimSpace(kind)), dstID)
		return err
	})
}

func (s *Store) ListWorkItemLinks(ctx context.Context, sess SessionContext, tenantID, workItemID string) ([]*v1.WorkItemLink, error) {
	var out []*v1.WorkItemLink
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT source_work_item_id::TEXT, link_kind, target_work_item_id::TEXT, created_at
			  FROM public.work_item_links
			 WHERE tenant_id = $1::UUID AND (source_work_item_id = $2::UUID OR target_work_item_id = $2::UUID)
			 ORDER BY created_at ASC
		`, tenantID, workItemID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l v1.WorkItemLink
			var createdAt time.Time
			if err := rows.Scan(&l.SourceWorkItemId, &l.LinkKind, &l.TargetWorkItemId, &createdAt); err != nil {
				return err
			}
			l.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &l)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) AttachToIncidentSwarm(ctx context.Context, sess SessionContext, providerID, masterTenantID, masterWorkItemID, childTenantID, childWorkItemID string, propagate bool) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.cross_tenant_incident_swarms (
				provider_id, master_tenant_id, master_work_item_id, child_tenant_id, child_work_item_id, propagate_sanitized_updates
			) VALUES ($1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6)
			ON CONFLICT (master_work_item_id, child_work_item_id) DO UPDATE
			   SET propagate_sanitized_updates = EXCLUDED.propagate_sanitized_updates
		`, providerID, masterTenantID, masterWorkItemID, childTenantID, childWorkItemID, propagate)
		return err
	})
}

func (s *Store) DetachFromIncidentSwarm(ctx context.Context, sess SessionContext, providerID, masterWorkItemID, childWorkItemID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.cross_tenant_incident_swarms
			 WHERE provider_id = $1::UUID AND master_work_item_id = $2::UUID AND child_work_item_id = $3::UUID
		`, providerID, masterWorkItemID, childWorkItemID)
		return err
	})
}

func (s *Store) ListIncidentSwarmChildren(ctx context.Context, sess SessionContext, providerID, masterTenantID, masterWorkItemID string) ([]*v1.SwarmChildSummary, error) {
	var out []*v1.SwarmChildSummary
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT s.child_tenant_id::TEXT, s.child_work_item_id::TEXT, w.display_key, w.lifecycle_state, s.propagate_sanitized_updates
			  FROM public.cross_tenant_incident_swarms s
			  JOIN public.work_items w ON w.tenant_id = s.child_tenant_id AND w.id = s.child_work_item_id
			 WHERE s.provider_id = $1::UUID
			   AND s.master_tenant_id = $2::UUID
			   AND s.master_work_item_id = $3::UUID
			 ORDER BY s.created_at ASC
		`, providerID, masterTenantID, masterWorkItemID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c v1.SwarmChildSummary
			var sqlState string
			if err := rows.Scan(&c.ChildTenantId, &c.ChildWorkItemId, &c.ChildDisplayKey, &sqlState, &c.PropagateSanitizedUpdates); err != nil {
				return err
			}
			c.LifecycleState = FromSQLLifecycleState(sqlState)
			out = append(out, &c)
		}
		return rows.Err()
	})
	return out, err
}

// =============================================================================
// TMF642 Alarms (`signals_alarms`)
// =============================================================================

// FindEligibleActiveIncidentForAlarm deterministically selects the highest-priority, oldest
// open `trouble_ticket` bound to `affectedResourceURI` (strictly excluding `service_order`
// and `change` items, as well as any terminal tickets) (`B03`).
func (s *Store) FindEligibleActiveIncidentForAlarm(ctx context.Context, sess SessionContext, tenantID, affectedResourceURI string) (*v1.WorkItem, error) {
	uri := strings.TrimSpace(affectedResourceURI)
	if !id.IsUUID(strings.TrimSpace(tenantID)) || uri == "" {
		return nil, pgx.ErrNoRows
	}
	var out *v1.WorkItem
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		wi, sErr := scanWorkItemBaseRow(tx.QueryRow(ctx, `
			SELECT `+workItemSelectCols+`
			  FROM public.work_items
			 WHERE tenant_id = $1::UUID
			   AND kind = 'trouble_ticket'
			   AND primary_resource_uri = $2
			   AND lifecycle_state NOT IN ('resolved', 'closed', 'cancelled', 'completed', 'rejected', 'aborted', 'compensation_failed')
			 ORDER BY priority ASC, created_at ASC, id ASC
			 LIMIT 1
		`, tenantID, uri).Scan)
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

func (s *Store) UpsertAlarmWithDedup(ctx context.Context, sess SessionContext, al *v1.Alarm, rawPayloadJSON []byte, emitWAL bool) (*v1.Alarm, bool, error) {
	if al.Id == "" || !id.IsUUID(al.Id) {
		al.Id = id.NewV7()
	}
	if len(rawPayloadJSON) == 0 {
		rawPayloadJSON = []byte("{}")
	}
	alarmType := strings.TrimSpace(al.AlarmType)
	if alarmType == "" {
		alarmType = "operationalViolation"
	}
	probCause := strings.TrimSpace(al.ProbableCause)
	if probCause == "" {
		probCause = "unspecified"
	}
	dedup := strings.TrimSpace(al.DedupFingerprint)
	if dedup == "" {
		dedup = al.ExternalAlarmId + "|" + al.AffectedResourceUri
		al.DedupFingerprint = dedup
	}
	corr := al.CorrelatedAlarmIds
	if corr == nil {
		corr = []string{}
	}

	var deduplicated bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// Serialize simultaneous first-arrival notifications with identical `(tenant_id, dedup_fingerprint)`
		// so concurrent alarm ingestion NEVER creates duplicate active alarm rows (`B03`).
		if _, lErr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('alarm_dedup:' || $1::TEXT || ':' || $2, 0))`, al.TenantId, dedup); lErr != nil {
			return fmt.Errorf("lock alarm dedup key: %w", lErr)
		}

		var existingID string
		var existingWorkItemID string
		var raisedAt time.Time
		err := tx.QueryRow(ctx, `
			SELECT id::TEXT, COALESCE(work_item_id::TEXT, ''), raised_at
			  FROM public.signals_alarms
			 WHERE tenant_id = $1::UUID
			   AND dedup_fingerprint = $2
			   AND alarm_state IN ('raised', 'updated')
			 ORDER BY raised_at ASC, id ASC
			 LIMIT 1
			   FOR UPDATE
		`, al.TenantId, dedup).Scan(&existingID, &existingWorkItemID, &raisedAt)
		if err == nil && existingID != "" {
			deduplicated = true
			al.Id = existingID
			if strings.TrimSpace(al.WorkItemId) == "" && existingWorkItemID != "" {
				al.WorkItemId = existingWorkItemID
			}
			if al.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
				al.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED
			}
			var clearedAt any
			if al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
				now := time.Now().UTC()
				clearedAt = now
				al.ClearedAt = timestamppb.New(now)
			}
			var updatedAt time.Time
			var persistedWorkItemID string
			if uErr := tx.QueryRow(ctx, `
				UPDATE public.signals_alarms
				   SET perceived_severity = $3::severity_level,
				       alarm_state = $4,
				       specific_problem = $5,
				       work_item_id = COALESCE(work_item_id, $6::UUID),
				       suppressed_by_maint = COALESCE($7::UUID, suppressed_by_maint),
				       cleared_at = COALESCE($8, cleared_at),
				       updated_at = now()
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
				 RETURNING COALESCE(work_item_id::TEXT, ''), updated_at
			`,
				al.TenantId, al.Id, ToSQLSeverity(al.PerceivedSeverity), ToSQLAlarmState(al.AlarmState),
				al.SpecificProblem, nullableUUID(al.WorkItemId), nullableUUID(al.SuppressedByMaintId), clearedAt,
			).Scan(&persistedWorkItemID, &updatedAt); uErr != nil {
				return uErr
			}
			al.WorkItemId = persistedWorkItemID
			al.RaisedAt = timestamppb.New(raisedAt)
			al.UpdatedAt = timestamppb.New(updatedAt)
		} else {
			var raised, updated time.Time
			if iErr := tx.QueryRow(ctx, `
				INSERT INTO public.signals_alarms (
					id, tenant_id, connector_binding_id, external_alarm_id, dedup_fingerprint,
					alarm_type, perceived_severity, alarm_state, ack_state, probable_cause,
					specific_problem, is_root_cause, correlated_alarm_ids, affected_resource_uri,
					proposed_repair, suppressed_by_maint, tokenized_payload, work_item_id
				) VALUES (
					$1::UUID, $2::UUID, $3, $4, $5,
					$6, $7::severity_level, $8, $9, $10,
					$11, $12, $13::UUID[], $14,
					$15, $16, $17::JSONB, $18
				)
				RETURNING raised_at, updated_at
			`,
				al.Id, al.TenantId, nullableUUID(al.ConnectorBindingId), al.ExternalAlarmId, dedup,
				alarmType, ToSQLSeverity(al.PerceivedSeverity), ToSQLAlarmState(al.AlarmState),
				ToSQLAlarmAckState(al.AckState), probCause, al.SpecificProblem, al.IsRootCause,
				corr, al.AffectedResourceUri, nullableString(al.ProposedRepair),
				nullableUUID(al.SuppressedByMaintId), rawPayloadJSON, nullableUUID(al.WorkItemId),
			).Scan(&raised, &updated); iErr != nil {
				return iErr
			}
			al.AlarmType = alarmType
			al.ProbableCause = probCause
			al.RaisedAt = timestamppb.New(raised)
			al.UpdatedAt = timestamppb.New(updated)
		}

		if emitWAL {
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      al.TenantId,
				NATSSubject:   fmt.Sprintf("openmsp.%s.alarms", al.TenantId),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				EntityType:    "alarm",
				EntityID:      al.Id,
				EntityVersion: 1,
				Operation:     "upsert",
				PayloadJSON:   MarshalProtoWALPayload(al),
				CEType:        "io.openmsp.v1.alarm.upserted",
			}); wErr != nil {
				return wErr
			}

			if !deduplicated && strings.TrimSpace(al.SuppressedByMaintId) == "" && strings.TrimSpace(al.WorkItemId) != "" && al.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
				wfID := "wf-triage-" + strings.TrimSpace(al.TenantId) + "-" + strings.TrimSpace(al.WorkItemId)
				wfPayload, _ := json.Marshal(map[string]any{
					"dispatchKind": "incident_triage",
					"tenantId":     al.TenantId,
					"workflowId":   wfID,
					"taskQueue":    "openmsp.core.triage",
					"workflowName": "incidentTriageWorkflow",
					"incidentInput": map[string]any{
						"tenantId":              al.TenantId,
						"workItemId":            al.WorkItemId,
						"alarmId":               al.Id,
						"connectorBindingId":    al.ConnectorBindingId,
						"affectedResourceUri":   al.AffectedResourceUri,
						"probableCause":         al.ProbableCause,
						"specificProblem":       al.SpecificProblem,
						"severity":              ToSQLSeverity(al.PerceivedSeverity),
						"taintedUntrustedInput": true,
					},
				})
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      al.TenantId,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", al.TenantId),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      wfID,
					EntityVersion: 1,
					Operation:     "start_workflow",
					PayloadJSON:   wfPayload,
					CEType:        "io.openmsp.v1.temporal.start_workflow",
				}); wErr != nil {
					return wErr
				}
			}
		}
		return nil
	})
	return al, deduplicated, err
}

func scanAlarmRow(scan func(dest ...any) error) (*v1.Alarm, error) {
	var (
		al                       v1.Alarm
		sevStr, stateStr, ackStr string
		ackAt, clearedAt         *time.Time
		raisedAt, updatedAt      time.Time
	)
	if err := scan(
		&al.Id, &al.TenantId, &al.ConnectorBindingId, &al.ExternalAlarmId, &al.DedupFingerprint,
		&al.AlarmType, &sevStr, &stateStr, &ackStr, &al.AckActorPseudonymId, &ackAt,
		&al.ProbableCause, &al.SpecificProblem, &al.IsRootCause, &al.CorrelatedAlarmIds,
		&al.AffectedResourceUri, &al.ProposedRepair, &al.SuppressedByMaintId, &al.WorkItemId,
		&raisedAt, &clearedAt, &updatedAt,
	); err != nil {
		return nil, err
	}
	al.PerceivedSeverity = FromSQLSeverity(sevStr)
	al.AlarmState = FromSQLAlarmState(stateStr)
	al.AckState = FromSQLAlarmAckState(ackStr)
	al.RaisedAt = timestamppb.New(raisedAt)
	al.UpdatedAt = timestamppb.New(updatedAt)
	if ackAt != nil {
		al.AckAt = timestamppb.New(*ackAt)
	}
	if clearedAt != nil {
		al.ClearedAt = timestamppb.New(*clearedAt)
	}
	return &al, nil
}

const alarmSelectCols = `
	id::TEXT, tenant_id::TEXT, COALESCE(connector_binding_id::TEXT, ''), external_alarm_id, dedup_fingerprint,
	alarm_type, perceived_severity::TEXT, alarm_state, ack_state, COALESCE(ack_actor_pseudonym::TEXT, ''), ack_at,
	probable_cause, specific_problem, is_root_cause,
	ARRAY(SELECT u::TEXT FROM unnest(correlated_alarm_ids) AS u),
	affected_resource_uri, COALESCE(proposed_repair, ''), COALESCE(suppressed_by_maint::TEXT, ''), COALESCE(work_item_id::TEXT, ''),
	raised_at, cleared_at, updated_at
`

func (s *Store) GetAlarm(ctx context.Context, sess SessionContext, tenantID, alarmID string) (*v1.Alarm, error) {
	var out *v1.Alarm
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+alarmSelectCols+` FROM public.signals_alarms WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, alarmID)
		var sErr error
		out, sErr = scanAlarmRow(row.Scan)
		return sErr
	})
	return out, err
}

func (s *Store) ListAlarms(ctx context.Context, sess SessionContext) ([]*v1.Alarm, error) {
	var out []*v1.Alarm
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+alarmSelectCols+` FROM public.signals_alarms ORDER BY raised_at DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			al, sErr := scanAlarmRow(rows.Scan)
			if sErr != nil {
				return sErr
			}
			out = append(out, al)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpdateAlarmState(ctx context.Context, sess SessionContext, tenantID, alarmID string, ack *bool, actorID string, clear bool, auditIn *AuditAppendInput) (*v1.Alarm, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	if actorID != "" && !id.IsUUID(actorID) {
		actorID = id.CanonicalOrV5("actor", actorID)
	}
	var out *v1.Alarm
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if ack != nil {
			ackStr := "unacknowledged"
			var ackActor any
			var ackTime any
			if *ack {
				ackStr = "acknowledged"
				ackActor = nullableUUID(actorID)
				ackTime = time.Now().UTC()
			}
			if _, err := tx.Exec(ctx, `
				UPDATE public.signals_alarms
				   SET ack_state = $3, ack_actor_pseudonym = $4, ack_at = $5, updated_at = now()
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, alarmID, ackStr, ackActor, ackTime); err != nil {
				return err
			}
		}
		if clear {
			if _, err := tx.Exec(ctx, `
				UPDATE public.signals_alarms
				   SET alarm_state = 'cleared', perceived_severity = 'cleared', cleared_at = now(), updated_at = now()
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, alarmID); err != nil {
				return err
			}
		}
		row := tx.QueryRow(ctx, `SELECT `+alarmSelectCols+` FROM public.signals_alarms WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, alarmID)
		var sErr error
		out, sErr = scanAlarmRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
			TenantID:      out.TenantId,
			NATSSubject:   fmt.Sprintf("openmsp.%s.alarms", out.TenantId),
			Visibility:    v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
			EntityType:    "alarm",
			EntityID:      out.Id,
			EntityVersion: 1,
			Operation:     "state_change",
			PayloadJSON:   MarshalProtoWALPayload(out),
			CEType:        "io.openmsp.v1.alarm.updated",
		}); wErr != nil {
			return wErr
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
	return out, sealed, err
}

// =============================================================================
// Agent Executions, Traces, Sliding Blast Budget & Idempotency Records
// =============================================================================

func (s *Store) CreateOrGetAgentExecution(ctx context.Context, sess SessionContext, ex *v1.AgentExecution, initialFrame *v1.AgentTraceFrame) (*v1.AgentExecution, error) {
	if ex.Id == "" || !id.IsUUID(ex.Id) {
		ex.Id = id.NewV7()
	}
	wfID := strings.TrimSpace(ex.TemporalWorkflowId)
	if wfID == "" {
		wfID = "wf-" + ex.Id
		ex.TemporalWorkflowId = wfID
	}
	runID := strings.TrimSpace(ex.TemporalRunId)
	if runID == "" {
		runID = "run-" + ex.Id
		ex.TemporalRunId = runID
	}
	model := strings.TrimSpace(ex.LlmProviderModel)
	if model == "" {
		model = "local_vllm"
		ex.LlmProviderModel = model
	}

	var out v1.AgentExecution
	var tierStr, statStr string
	var createdAt time.Time
	var completedAt *time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO public.agent_executions (
				id, tenant_id, work_item_id, temporal_workflow_id, temporal_run_id,
				effective_tier, tainted_untrusted_input, llm_provider_model, status,
				root_cause_tokenized_md, blast_radius_snapshot
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5,
				$6::autonomy_tier, $7, $8, $9,
				$10, $11::JSONB
			)
			ON CONFLICT (tenant_id, temporal_workflow_id) DO UPDATE
			   SET temporal_run_id = EXCLUDED.temporal_run_id,
			       status = CASE
			           WHEN public.agent_executions.temporal_run_id <> EXCLUDED.temporal_run_id THEN EXCLUDED.status
			           ELSE public.agent_executions.status
			       END,
			       completed_at = CASE
			           WHEN public.agent_executions.temporal_run_id <> EXCLUDED.temporal_run_id THEN NULL
			           ELSE public.agent_executions.completed_at
			       END
			RETURNING id::TEXT, tenant_id::TEXT, COALESCE(work_item_id::TEXT, ''),
			          temporal_workflow_id, temporal_run_id, effective_tier::TEXT,
			          tainted_untrusted_input, llm_provider_model, status,
			          COALESCE(root_cause_tokenized_md, ''), blast_radius_snapshot::TEXT,
			          created_at, completed_at
		`,
			ex.Id, ex.TenantId, nullableUUID(ex.WorkItemId), wfID, runID,
			ToSQLAutonomyTier(ex.EffectiveTier), ex.TaintedUntrustedInput, model,
			ToSQLAgentExecStatus(ex.Status), nullableString(ex.RootCauseTokenizedMd),
			jsonOrEmptyObject(ex.BlastRadiusSnapshotJson),
		).Scan(
			&out.Id, &out.TenantId, &out.WorkItemId,
			&out.TemporalWorkflowId, &out.TemporalRunId, &tierStr,
			&out.TaintedUntrustedInput, &out.LlmProviderModel, &statStr,
			&out.RootCauseTokenizedMd, &out.BlastRadiusSnapshotJson,
			&createdAt, &completedAt,
		)
		if err != nil {
			return err
		}
		if initialFrame != nil {
			_, _ = tx.Exec(ctx, `
				INSERT INTO public.agent_trace_frames (tenant_id, agent_execution_id, step_index, phase, summary, tokenized_detail_json)
				VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6::JSONB)
				ON CONFLICT (tenant_id, agent_execution_id, step_index) DO NOTHING
			`, out.TenantId, out.Id, max(int64(1), initialFrame.StepIndex), ToSQLTracePhase(initialFrame.Phase), initialFrame.Summary, jsonOrEmptyObject(initialFrame.TokenizedDetailJson))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out.EffectiveTier = FromSQLAutonomyTier(tierStr)
	out.Status = FromSQLAgentExecStatus(statStr)
	out.CreatedAt = timestamppb.New(createdAt)
	if completedAt != nil {
		out.CompletedAt = timestamppb.New(*completedAt)
	}
	return &out, nil
}

func (s *Store) GetAgentExecution(ctx context.Context, sess SessionContext, tenantID, execID string) (*v1.AgentExecution, error) {
	var out v1.AgentExecution
	var tierStr, statStr string
	var createdAt time.Time
	var completedAt *time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, COALESCE(work_item_id::TEXT, ''),
			       temporal_workflow_id, temporal_run_id, effective_tier::TEXT,
			       tainted_untrusted_input, llm_provider_model, status,
			       COALESCE(root_cause_tokenized_md, ''), blast_radius_snapshot::TEXT,
			       created_at, completed_at
			  FROM public.agent_executions
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, execID).Scan(
			&out.Id, &out.TenantId, &out.WorkItemId,
			&out.TemporalWorkflowId, &out.TemporalRunId, &tierStr,
			&out.TaintedUntrustedInput, &out.LlmProviderModel, &statStr,
			&out.RootCauseTokenizedMd, &out.BlastRadiusSnapshotJson,
			&createdAt, &completedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	out.EffectiveTier = FromSQLAutonomyTier(tierStr)
	out.Status = FromSQLAgentExecStatus(statStr)
	out.CreatedAt = timestamppb.New(createdAt)
	if completedAt != nil {
		out.CompletedAt = timestamppb.New(*completedAt)
	}
	return &out, nil
}

func (s *Store) ListAgentExecutions(ctx context.Context, sess SessionContext, tenantID, workItemID string) ([]*v1.AgentExecution, error) {
	var out []*v1.AgentExecution
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, COALESCE(work_item_id::TEXT, ''),
			       temporal_workflow_id, temporal_run_id, effective_tier::TEXT,
			       tainted_untrusted_input, llm_provider_model, status,
			       COALESCE(root_cause_tokenized_md, ''), blast_radius_snapshot::TEXT,
			       created_at, completed_at
			  FROM public.agent_executions
			 WHERE tenant_id = $1::UUID AND ($2::TEXT = '' OR work_item_id = NULLIF($2::TEXT, '')::UUID)
			 ORDER BY created_at DESC
		`, tenantID, strings.TrimSpace(workItemID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ex v1.AgentExecution
			var tierStr, statStr string
			var createdAt time.Time
			var completedAt *time.Time
			if err := rows.Scan(
				&ex.Id, &ex.TenantId, &ex.WorkItemId,
				&ex.TemporalWorkflowId, &ex.TemporalRunId, &tierStr,
				&ex.TaintedUntrustedInput, &ex.LlmProviderModel, &statStr,
				&ex.RootCauseTokenizedMd, &ex.BlastRadiusSnapshotJson,
				&createdAt, &completedAt,
			); err != nil {
				return err
			}
			ex.EffectiveTier = FromSQLAutonomyTier(tierStr)
			ex.Status = FromSQLAgentExecStatus(statStr)
			ex.CreatedAt = timestamppb.New(createdAt)
			if completedAt != nil {
				ex.CompletedAt = timestamppb.New(*completedAt)
			}
			out = append(out, &ex)
		}
		return rows.Err()
	})
	return out, err
}

// appendAgentTraceFramesTx locks the parent `agent_executions` row (`FOR UPDATE`),
// atomically reserves monotonic `step_index` values from `agent_executions.last_trace_step_index`,
// deduplicates retries via `frame_id` (`uidx_agent_trace_frames_frame_id`), and NEVER overwrites
// an existing frame written by a concurrent writer (`B17`).
func appendAgentTraceFramesTx(ctx context.Context, tx pgx.Tx, tenantID, execID string, frames []*v1.AgentTraceFrame) (int64, error) {
	if len(frames) == 0 {
		var curIdx int64
		_ = tx.QueryRow(ctx, `
			SELECT last_trace_step_index
			  FROM public.agent_executions
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, execID).Scan(&curIdx)
		return curIdx, nil
	}

	// Lock parent execution row to serialize concurrent frame appends across workers & pods (`B17`).
	var lastIdx int64
	if err := tx.QueryRow(ctx, `
		SELECT GREATEST(
			ae.last_trace_step_index,
			COALESCE((SELECT MAX(tf.step_index) FROM public.agent_trace_frames tf WHERE tf.tenant_id = ae.tenant_id AND tf.agent_execution_id = ae.id), 0)
		)
		  FROM public.agent_executions ae
		 WHERE ae.tenant_id = $1::UUID AND ae.id = $2::UUID
		 FOR UPDATE
	`, tenantID, execID).Scan(&lastIdx); err != nil {
		return 0, fmt.Errorf("lock agent_execution for trace append: %w", err)
	}

	for _, f := range frames {
		if f == nil {
			continue
		}
		frameID := strings.TrimSpace(f.FrameId)
		if frameID != "" {
			var existingStep int64
			qErr := tx.QueryRow(ctx, `
				SELECT step_index
				  FROM public.agent_trace_frames
				 WHERE tenant_id = $1::UUID
				   AND agent_execution_id = $2::UUID
				   AND frame_id = $3
			`, tenantID, execID, frameID).Scan(&existingStep)
			if qErr == nil {
				f.StepIndex = existingStep
				if existingStep > lastIdx {
					lastIdx = existingStep
				}
				continue
			}
			if !errors.Is(qErr, pgx.ErrNoRows) {
				return 0, qErr
			}
		}

		nextStep := lastIdx + 1
		if f.StepIndex > nextStep {
			nextStep = f.StepIndex
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.agent_trace_frames (
				tenant_id, agent_execution_id, step_index, frame_id, phase, summary, tokenized_detail_json
			) VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6, $7::JSONB)
			ON CONFLICT DO NOTHING
		`, tenantID, execID, nextStep, nullableString(frameID), ToSQLTracePhase(f.Phase), f.Summary, jsonOrEmptyObject(f.TokenizedDetailJson)); err != nil {
			return 0, err
		}
		f.StepIndex = nextStep
		lastIdx = nextStep
	}

	if _, err := tx.Exec(ctx, `
		UPDATE public.agent_executions
		   SET last_trace_step_index = GREATEST(last_trace_step_index, $3)
		 WHERE tenant_id = $1::UUID AND id = $2::UUID
	`, tenantID, execID, lastIdx); err != nil {
		return 0, err
	}
	return lastIdx, nil
}

// AppendAgentTraceFramesAtomic appends trace frames with atomic range reservation & `frame_id`
// deduplication and returns the committed `last_trace_step_index` directly (avoiding a full
// trace re-read on every append `B17`).
func (s *Store) AppendAgentTraceFramesAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, execID, status string,
	markCompleted bool,
	frames []*v1.AgentTraceFrame,
	auditIn *AuditAppendInput,
) (int64, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return 0, nil, err
	}
	var (
		committedStep int64
		sealed        *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if strings.TrimSpace(status) != "" {
			if markCompleted {
				if _, err := tx.Exec(ctx, `
					UPDATE public.agent_executions
					   SET status = $3, completed_at = COALESCE(completed_at, now())
					 WHERE tenant_id = $1::UUID AND id = $2::UUID
				`, tenantID, execID, ToSQLAgentExecStatus(status)); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(ctx, `
					UPDATE public.agent_executions
					   SET status = $3
					 WHERE tenant_id = $1::UUID AND id = $2::UUID
				`, tenantID, execID, ToSQLAgentExecStatus(status)); err != nil {
					return err
				}
			}
		}
		var fErr error
		committedStep, fErr = appendAgentTraceFramesTx(ctx, tx, tenantID, execID, frames)
		if fErr != nil {
			return fErr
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
	return committedStep, sealed, err
}

func (s *Store) UpdateAgentExecutionStatus(ctx context.Context, sess SessionContext, tenantID, execID, status string, markCompleted bool, frames []*v1.AgentTraceFrame, auditIn *AuditAppendInput) (*v1.AgentExecution, *audit.Entry, error) {
	_, sealed, err := s.AppendAgentTraceFramesAtomic(ctx, sess, tenantID, execID, status, markCompleted, frames, auditIn)
	if err != nil {
		return nil, nil, err
	}
	ex, err := s.GetAgentExecution(ctx, sess, tenantID, execID)
	return ex, sealed, err
}

func (s *Store) ListAgentTraceFrames(ctx context.Context, sess SessionContext, tenantID, execID string, sinceStep int64) ([]*v1.AgentTraceFrame, error) {
	var out []*v1.AgentTraceFrame
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT step_index, COALESCE(frame_id, ''), phase, summary, tokenized_detail_json::TEXT, created_at
			  FROM public.agent_trace_frames
			 WHERE tenant_id = $1::UUID AND agent_execution_id = $2::UUID AND step_index > $3
			 ORDER BY step_index ASC
		`, tenantID, execID, sinceStep)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f v1.AgentTraceFrame
			var phaseStr string
			var createdAt time.Time
			if err := rows.Scan(&f.StepIndex, &f.FrameId, &phaseStr, &f.Summary, &f.TokenizedDetailJson, &createdAt); err != nil {
				return err
			}
			f.Phase = FromSQLTracePhase(phaseStr)
			f.Timestamp = timestamppb.New(createdAt)
			out = append(out, &f)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) GetSlidingHourBlastUnitsUsed(ctx context.Context, sess SessionContext, tenantID string, since time.Time) (int32, error) {
	var total int64
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(SUM(blast_units_charged), 0)
			  FROM public.tier3_blast_budget_ledger
			 WHERE tenant_id = $1::UUID AND executed_at >= $2
		`, tenantID, since).Scan(&total)
	})
	return int32(total), err
}

func (s *Store) ChargeBlastBudgetUnits(ctx context.Context, sess SessionContext, tenantID, agentExecID, targetURI string, units int32) error {
	if units < 1 {
		units = 1
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.tier3_blast_budget_ledger (tenant_id, agent_execution_id, target_or_cfs_uri, blast_units_charged)
			VALUES ($1::UUID, $2::UUID, $3, $4)
		`, tenantID, agentExecID, targetURI, units)
		return err
	})
}

// =============================================================================
// Durable Command Idempotency Ledger (`public.command_idempotency_ledger`, `B01`)
// =============================================================================

func normalizeIdempotencyActor(actorID string) string {
	trimmed := strings.TrimSpace(actorID)
	if trimmed == "" {
		return "anonymous"
	}
	return trimmed
}

// ReserveOrReplayIdempotentCommandTx atomically claims `(tenant_id, actor_id, rpc_method, idempotency_key)`
// inside the caller's ACID transaction (`B01`).
//   - Returns `(nil, false, nil)` when freshly reserved (caller should execute the mutation and call
//     `CompleteIdempotentCommandTx` before committing).
//   - Returns `(cachedBytes, true, nil)` when a prior identical request already committed.
//   - Returns `ErrIdempotencyConflict` when the same key is reused with a different `requestSHA256`.
//   - Returns `ErrIdempotencyInFlight` when an identical key is currently `PENDING`.
func ReserveOrReplayIdempotentCommandTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, actorID, rpcMethod, idempotencyKey, requestSHA256 string,
) (cachedResponse []byte, replayed bool, err error) {
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return nil, false, nil
	}
	normActor := normalizeIdempotencyActor(actorID)
	normMethod := strings.TrimSpace(rpcMethod)
	normSHA := strings.TrimSpace(requestSHA256)

	// Evict any expired row for this exact key first.
	if _, dErr := tx.Exec(ctx, `
		DELETE FROM public.command_idempotency_ledger
		 WHERE tenant_id = $1::UUID
		   AND actor_id = $2
		   AND rpc_method = $3
		   AND idempotency_key = $4
		   AND expires_at <= now()
	`, tenantID, normActor, normMethod, key); dErr != nil {
		return nil, false, dErr
	}

	var insertedStatus string
	insErr := tx.QueryRow(ctx, `
		INSERT INTO public.command_idempotency_ledger (
			tenant_id, actor_id, rpc_method, idempotency_key, request_sha256, status_code
		) VALUES ($1::UUID, $2, $3, $4, $5, 'PENDING')
		ON CONFLICT (tenant_id, actor_id, rpc_method, idempotency_key) DO NOTHING
		RETURNING status_code
	`, tenantID, normActor, normMethod, key, normSHA).Scan(&insertedStatus)
	if insErr == nil {
		return nil, false, nil
	}
	if !errors.Is(insErr, pgx.ErrNoRows) {
		return nil, false, insErr
	}

	var storedSHA, storedStatus string
	var storedResp []byte
	if qErr := tx.QueryRow(ctx, `
		SELECT request_sha256, status_code, response_bytes
		  FROM public.command_idempotency_ledger
		 WHERE tenant_id = $1::UUID
		   AND actor_id = $2
		   AND rpc_method = $3
		   AND idempotency_key = $4
		 FOR UPDATE
	`, tenantID, normActor, normMethod, key).Scan(&storedSHA, &storedStatus, &storedResp); qErr != nil {
		return nil, false, qErr
	}
	if normSHA != "" && storedSHA != "" && storedSHA != normSHA {
		return nil, false, fmt.Errorf("%w: key %q for %s", ErrIdempotencyConflict, key, normMethod)
	}
	if strings.EqualFold(storedStatus, "COMPLETED") {
		return storedResp, true, nil
	}
	return nil, false, fmt.Errorf("%w: key %q for %s", ErrIdempotencyInFlight, key, normMethod)
}

// CompleteIdempotentCommandTx finalizes a reserved `command_idempotency_ledger` row with the
// exact serialized response inside the same ACID transaction as the mutation (`B01`).
func CompleteIdempotentCommandTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, actorID, rpcMethod, idempotencyKey, statusCode string,
	responseBytes []byte,
) error {
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return nil
	}
	if strings.TrimSpace(statusCode) == "" {
		statusCode = "COMPLETED"
	}
	_, err := tx.Exec(ctx, `
		UPDATE public.command_idempotency_ledger
		   SET status_code = $5,
		       response_bytes = $6,
		       updated_at = now()
		 WHERE tenant_id = $1::UUID
		   AND actor_id = $2
		   AND rpc_method = $3
		   AND idempotency_key = $4
	`, tenantID, normalizeIdempotencyActor(actorID), strings.TrimSpace(rpcMethod), key, statusCode, responseBytes)
	return err
}

// ExecuteIdempotentTx runs `mutateFn` atomically guarded by `command_idempotency_ledger` (`B01`),
// returning `replayed == true` with the cached protobuf response on retries and `ErrIdempotencyConflict`
// when an idempotency key is reused with a different request hash.
func (s *Store) ExecuteIdempotentTx(
	ctx context.Context,
	sess SessionContext,
	tenantID, actorID, rpcMethod, idempotencyKey, requestSHA256 string,
	mutateFn func(tx pgx.Tx) (proto.Message, error),
	out proto.Message,
) (bool, error) {
	var replayed bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		key := strings.TrimSpace(idempotencyKey)
		if key != "" {
			cached, hit, rErr := ReserveOrReplayIdempotentCommandTx(ctx, tx, tenantID, actorID, rpcMethod, key, requestSHA256)
			if rErr != nil {
				return rErr
			}
			if hit {
				if out != nil && len(cached) > 0 {
					if uErr := proto.Unmarshal(cached, out); uErr != nil {
						return fmt.Errorf("unmarshal cached idempotent response: %w", uErr)
					}
				}
				replayed = true
				return nil
			}
		}

		msg, mErr := mutateFn(tx)
		if mErr != nil {
			return mErr
		}
		var raw []byte
		if msg != nil {
			var pErr error
			raw, pErr = proto.Marshal(msg)
			if pErr != nil {
				return pErr
			}
			if out != nil && out != msg {
				if uErr := proto.Unmarshal(raw, out); uErr != nil {
					return uErr
				}
			}
		}
		if key != "" {
			if cErr := CompleteIdempotentCommandTx(ctx, tx, tenantID, actorID, rpcMethod, key, "COMPLETED", raw); cErr != nil {
				return cErr
			}
		}
		return nil
	})
	return replayed, err
}

// ReserveEventDispatch implements `temporal.EventDeduplicator` backed durably by
// `public.command_idempotency_ledger` across all control-plane replicas (`K07`).
func (s *Store) ReserveEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID string) (bool, error) {
	if strings.TrimSpace(eventID) == "" || !id.IsUUID(strings.TrimSpace(tenantID)) {
		return false, nil
	}
	sess := SessionContext{
		ScopeMode:           "system_projector",
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}
	var alreadyDispatched bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, hit, rErr := ReserveOrReplayIdempotentCommandTx(
			ctx, tx, tenantID, "system:temporal-bridge", "temporal:"+strings.TrimSpace(dispatchKind), strings.TrimSpace(eventID), strings.TrimSpace(workflowID),
		)
		if errors.Is(rErr, ErrIdempotencyInFlight) {
			alreadyDispatched = true
			return nil
		}
		if rErr != nil {
			return rErr
		}
		alreadyDispatched = hit
		return nil
	})
	return alreadyDispatched, err
}

// CompleteEventDispatch marks a durable Temporal dispatch event as `COMPLETED` (`K07`).
func (s *Store) CompleteEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID, runID string) error {
	if strings.TrimSpace(eventID) == "" || !id.IsUUID(strings.TrimSpace(tenantID)) {
		return nil
	}
	sess := SessionContext{
		ScopeMode:           "system_projector",
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}
	meta, _ := json.Marshal(map[string]string{"workflow_id": workflowID, "run_id": runID})
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return CompleteIdempotentCommandTx(ctx, tx, tenantID, "system:temporal-bridge", "temporal:"+strings.TrimSpace(dispatchKind), strings.TrimSpace(eventID), "COMPLETED", meta)
	})
}

// ReleaseEventDispatch deletes a `PENDING` reservation when a transient Temporal dispatch fails so
// JetStream redelivery can cleanly retry (`K07`).
func (s *Store) ReleaseEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, _ string) error {
	if strings.TrimSpace(eventID) == "" || !id.IsUUID(strings.TrimSpace(tenantID)) {
		return nil
	}
	sess := SessionContext{
		ScopeMode:           "system_projector",
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.command_idempotency_ledger
			 WHERE tenant_id = $1::UUID
			   AND actor_id = 'system:temporal-bridge'
			   AND rpc_method = $2
			   AND idempotency_key = $3
			   AND status_code = 'PENDING'
		`, tenantID, "temporal:"+strings.TrimSpace(dispatchKind), strings.TrimSpace(eventID))
		return err
	})
}

func (s *Store) LookupIdempotencyResponse(ctx context.Context, sess SessionContext, tenantID, actorID, procedure, idemKey string, out proto.Message) (bool, error) {
	if strings.TrimSpace(idemKey) == "" {
		return false, nil
	}
	if !id.IsUUID(actorID) {
		actorID = id.CanonicalOrV5("actor", actorID)
	}
	var raw []byte
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			SELECT response_bytes
			  FROM public.command_idempotency_ledger
			 WHERE tenant_id = $1::UUID
			   AND actor_id = $2
			   AND rpc_method = $3
			   AND idempotency_key = $4
			   AND status_code = 'COMPLETED'
			   AND expires_at > now()
		`, tenantID, actorID, procedure, idemKey).Scan(&raw)
		if qErr == nil && len(raw) > 0 {
			return nil
		}
		return tx.QueryRow(ctx, `
			SELECT response_protobuf
			  FROM public.idempotency_records
			 WHERE tenant_id = $1::UUID
			   AND actor_pseudonym_id = $2::UUID
			   AND rpc_procedure = $3
			   AND idempotency_key = $4
			   AND expires_at > now()
		`, tenantID, actorID, procedure, idemKey).Scan(&raw)
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if err := proto.Unmarshal(raw, out); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) SaveIdempotencyResponse(ctx context.Context, sess SessionContext, tenantID, actorID, procedure, idemKey, reqSHA string, resp proto.Message) error {
	if strings.TrimSpace(idemKey) == "" || resp == nil {
		return nil
	}
	if !id.IsUUID(actorID) {
		actorID = id.CanonicalOrV5("actor", actorID)
	}
	raw, err := proto.Marshal(resp)
	if err != nil {
		return err
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.command_idempotency_ledger (
				tenant_id, actor_id, rpc_method, idempotency_key, request_sha256, response_bytes, status_code
			) VALUES ($1::UUID, $2, $3, $4, $5, $6, 'COMPLETED')
			ON CONFLICT (tenant_id, actor_id, rpc_method, idempotency_key) DO NOTHING
		`, tenantID, actorID, procedure, idemKey, reqSHA, raw); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO public.idempotency_records (tenant_id, actor_pseudonym_id, rpc_procedure, idempotency_key, request_sha256, response_protobuf)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, actor_pseudonym_id, rpc_procedure, idempotency_key) DO NOTHING
		`, tenantID, actorID, procedure, idemKey, reqSHA, raw)
		return err
	})
}

// =============================================================================
// Four-Eyes Payload-Hash-Bound Approvals (`approval_requests` & `approval_decisions`)
// =============================================================================

func ToSQLApprovalSubjectKind(kind string) string {
	switch strings.ToUpper(strings.TrimSpace(kind)) {
	case "SERVICE_ORDER":
		return "service_order"
	case "CHANGE_CAB":
		return "change_cab"
	case "JIT_MSP_PEER":
		return "jit_msp_peer"
	case "JIT_BREAK_GLASS", "JIT_CUSTOMER_LOCKBOX":
		return "jit_customer_lockbox"
	default:
		return "agent_mcp_action"
	}
}

func FromSQLApprovalSubjectKind(sqlKind string) string {
	switch sqlKind {
	case "service_order":
		return "SERVICE_ORDER"
	case "change_cab":
		return "CHANGE_CAB"
	case "jit_msp_peer", "jit_customer_lockbox":
		return "JIT_BREAK_GLASS"
	default:
		return "AGENT_MCP_ACTION"
	}
}

func (s *Store) CreateApprovalRequest(ctx context.Context, sess SessionContext, apr *v1.ApprovalRequestSummary, idempotencyKey string) error {
	return s.CreateApprovalRequestWithAudit(ctx, sess, apr, "", idempotencyKey, false, nil)
}

func (s *Store) CreateApprovalRequestWithAudit(ctx context.Context, sess SessionContext, apr *v1.ApprovalRequestSummary, sqlSubjectKindOverride, idempotencyKey string, emitWAL bool, auditIn *AuditAppendInput) error {
	if apr.Id == "" || !id.IsUUID(apr.Id) {
		apr.Id = id.NewV7()
	}
	if !id.IsUUID(apr.RequesterPseudonymId) {
		apr.RequesterPseudonymId = id.CanonicalOrV5("actor", apr.RequesterPseudonymId)
	}
	sqlSubjectKind := ToSQLApprovalSubjectKind(apr.SubjectKind)
	if strings.TrimSpace(sqlSubjectKindOverride) != "" {
		sqlSubjectKind = ToSQLApprovalSubjectKind(sqlSubjectKindOverride)
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return err
	}

	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		expiresAt := time.Now().UTC().Add(45 * time.Minute)
		if apr.ExpiresAt != nil {
			expiresAt = apr.ExpiresAt.AsTime()
		}
		targetURIs := apr.TargetResourceUris
		if targetURIs == nil {
			targetURIs = []string{}
		}
		var reqCFS []string
		requireClient := false
		fallbackRel := "tenant_org#approve_tier2_remediation"
		if apr.Quorum != nil {
			reqCFS = apr.Quorum.AllProductionCfsUris
			requireClient = apr.Quorum.RequireClientProdCosign
			if apr.Quorum.FallbackSpicedbRelation != "" {
				fallbackRel = apr.Quorum.FallbackSpicedbRelation
			}
		}
		if reqCFS == nil {
			reqCFS = []string{}
		}
		if idempotencyKey == "" {
			idempotencyKey = "apr-idem-" + apr.Id
		}
		var createdAt time.Time
		err := tx.QueryRow(ctx, `
			INSERT INTO public.approval_requests (
				id, tenant_id, subject_kind, work_item_id, agent_execution_id,
				requester_pseudonym_id, mcp_tool_name, connector_binding_id, expected_target_precondition_revision,
				current_payload, current_payload_jcs_sha256,
				target_resource_uris, required_cfs_quorum_uris, require_client_prod_cosign,
				fallback_spicedb_object, blast_radius_report, opa_decision_trace,
				status, idempotency_key, expires_at
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5,
				$6::UUID, $7, $8, $9,
				$10::JSONB, $11,
				$12, $13, $14,
				$15, $16::JSONB, $17::JSONB,
				'pending', $18, $19
			)
			ON CONFLICT (tenant_id, idempotency_key) DO UPDATE
			   SET idempotency_key = public.approval_requests.idempotency_key
			RETURNING id::TEXT, created_at
		`,
			apr.Id, apr.TenantId, sqlSubjectKind, nullableUUID(apr.WorkItemId), nullableUUID(apr.AgentExecutionId),
			apr.RequesterPseudonymId, nullableString(apr.McpToolName),
			nullableUUID(apr.ConnectorBindingId), nullableString(apr.ExpectedTargetPreconditionRevision),
			jsonOrEmptyObject(apr.CurrentPayloadJson), apr.CurrentPayloadJcsSha256,
			targetURIs, reqCFS, requireClient,
			fallbackRel, jsonOrEmptyObject(apr.BlastRadiusReportJson), jsonOrEmptyObject(apr.OpaDecisionTraceJson),
			idempotencyKey, expiresAt,
		).Scan(&apr.Id, &createdAt)
		if err != nil {
			return err
		}
		apr.CreatedAt = timestamppb.New(createdAt)
		apr.ExpiresAt = timestamppb.New(expiresAt)
		if apr.Status == "" {
			apr.Status = "PENDING"
		}

		if emitWAL {
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      apr.TenantId,
				NATSSubject:   fmt.Sprintf("openmsp.%s.approvals", apr.TenantId),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				EntityType:    "approval_request",
				EntityID:      apr.Id,
				EntityVersion: 1,
				Operation:     "upsert",
				PayloadJSON:   MarshalProtoWALPayload(apr),
				CEType:        "io.openmsp.v1.approval.created",
			}); wErr != nil {
				return wErr
			}
		}
		if preAudit != nil {
			if _, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit); aErr != nil {
				return aErr
			}
		}
		return nil
	})
}

func hydrateApprovalDecisionsTx(ctx context.Context, tx pgx.Tx, items []*v1.ApprovalRequestSummary) error {
	if len(items) == 0 {
		return nil
	}
	byID := make(map[string]*v1.ApprovalRequestSummary, len(items))
	ids := make([]string, 0, len(items))
	for _, apr := range items {
		byID[apr.Id] = apr
		ids = append(ids, apr.Id)
	}
	rows, err := tx.Query(ctx, `
		SELECT id::TEXT, approval_request_id::TEXT, approver_pseudonym_id::TEXT,
		       approved_payload_jcs_sha256, approver_is_client_role, satisfied_cfs_uris,
		       approved, decision_reason, decided_at
		  FROM public.approval_decisions
		 WHERE approval_request_id = ANY($1::UUID[])
		 ORDER BY decided_at ASC
	`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var parentID string
		var d v1.ApprovalDecisionRecord
		var decidedAt time.Time
		if err := rows.Scan(
			&d.Id, &parentID, &d.ApproverPseudonymId, &d.ApprovedPayloadJcsSha256,
			&d.ApproverIsClientRole, &d.SatisfiedCfsUris, &d.Approved, &d.DecisionReason, &decidedAt,
		); err != nil {
			return err
		}
		d.DecidedAt = timestamppb.New(decidedAt)
		if parent, ok := byID[parentID]; ok {
			parent.Decisions = append(parent.Decisions, &d)
			if d.Approved && parent.Quorum != nil {
				for _, u := range d.SatisfiedCfsUris {
					already := false
					for _, existing := range parent.Quorum.SatisfiedCfsUris {
						if existing == u {
							already = true
							break
						}
					}
					if !already {
						parent.Quorum.SatisfiedCfsUris = append(parent.Quorum.SatisfiedCfsUris, u)
					}
				}
			}
		}
	}
	return rows.Err()
}

func extractPreconditionFromPayloadJSON(rawJSON string) string {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		return ""
	}
	if rv, ok := parsed["expected_resource_version"].(string); ok && strings.TrimSpace(rv) != "" {
		return strings.TrimSpace(rv)
	}
	if rev, ok := parsed["expected_current_revision"].(string); ok && strings.TrimSpace(rev) != "" {
		return strings.TrimSpace(rev)
	}
	return ""
}

func scanApprovalBaseRow(scan func(dest ...any) error) (*v1.ApprovalRequestSummary, string, []string, error) {
	var (
		apr                             v1.ApprovalRequestSummary
		sqlKind, fallbackRel, statusStr string
		reqCFS, modifierIDs             []string
		requireClient                   bool
		expiresAt, createdAt            time.Time
		resolvedAt                      *time.Time
	)
	if err := scan(
		&apr.Id, &apr.TenantId, &sqlKind, &apr.WorkItemId, &apr.AgentExecutionId,
		&apr.RequesterPseudonymId, &apr.McpToolName, &apr.ConnectorBindingId, &apr.ExpectedTargetPreconditionRevision,
		&apr.CurrentPayloadJson, &apr.CurrentPayloadJcsSha256,
		&apr.TargetResourceUris, &reqCFS, &requireClient, &fallbackRel,
		&apr.BlastRadiusReportJson, &apr.OpaDecisionTraceJson, &statusStr,
		&expiresAt, &createdAt, &resolvedAt, &apr.LastModifierPseudonymId, &modifierIDs,
	); err != nil {
		return nil, "", nil, err
	}
	apr.SubjectKind = FromSQLApprovalSubjectKind(sqlKind)
	apr.Status = strings.ToUpper(statusStr)
	apr.Quorum = &v1.RequiredApprovalQuorum{
		AllProductionCfsUris:    reqCFS,
		RequireClientProdCosign: requireClient,
		FallbackSpicedbRelation: fallbackRel,
		EnforceFourEyes:         true,
	}
	apr.ExpiresAt = timestamppb.New(expiresAt)
	apr.CreatedAt = timestamppb.New(createdAt)
	if resolvedAt != nil {
		apr.ResolvedAt = timestamppb.New(*resolvedAt)
	}
	return &apr, sqlKind, modifierIDs, nil
}

const approvalSelectCols = `
	id::TEXT, tenant_id::TEXT, subject_kind, COALESCE(work_item_id::TEXT, ''), COALESCE(agent_execution_id::TEXT, ''),
	requester_pseudonym_id::TEXT, COALESCE(mcp_tool_name, ''), COALESCE(connector_binding_id::TEXT, ''), COALESCE(expected_target_precondition_revision, ''),
	current_payload::TEXT, current_payload_jcs_sha256,
	target_resource_uris, required_cfs_quorum_uris, require_client_prod_cosign, fallback_spicedb_object,
	blast_radius_report::TEXT, opa_decision_trace::TEXT, status,
	expires_at, created_at, resolved_at, COALESCE(last_modifier_pseudonym_id::TEXT, ''),
	ARRAY(SELECT u::TEXT FROM unnest(modifier_pseudonym_ids) AS u)
`

func (s *Store) GetApprovalRequestWithMeta(ctx context.Context, sess SessionContext, tenantID, approvalID string) (*v1.ApprovalRequestSummary, string, []string, error) {
	var out *v1.ApprovalRequestSummary
	var sqlKind string
	var modifiers []string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var row pgx.Row
		if strings.TrimSpace(tenantID) != "" {
			row = tx.QueryRow(ctx, `SELECT `+approvalSelectCols+` FROM public.approval_requests WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, approvalID)
		} else {
			row = tx.QueryRow(ctx, `SELECT `+approvalSelectCols+` FROM public.approval_requests WHERE id = $1::UUID`, approvalID)
		}
		apr, k, mods, sErr := scanApprovalBaseRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		if err := hydrateApprovalDecisionsTx(ctx, tx, []*v1.ApprovalRequestSummary{apr}); err != nil {
			return err
		}
		out = apr
		sqlKind = k
		modifiers = mods
		return nil
	})
	return out, sqlKind, modifiers, err
}

func (s *Store) ListApprovalRequests(ctx context.Context, sess SessionContext, statusFilter string) ([]*v1.ApprovalRequestSummary, error) {
	var out []*v1.ApprovalRequestSummary
	normStatus := strings.ToLower(strings.TrimSpace(statusFilter))
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+approvalSelectCols+`
			  FROM public.approval_requests
			 WHERE ($1 = '' OR status = $1)
			 ORDER BY created_at DESC
		`, normStatus)
		if err != nil {
			return err
		}
		for rows.Next() {
			apr, _, _, sErr := scanApprovalBaseRow(rows.Scan)
			if sErr != nil {
				rows.Close()
				return sErr
			}
			out = append(out, apr)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		return hydrateApprovalDecisionsTx(ctx, tx, out)
	})
	return out, err
}

func (s *Store) ModifyApprovalPayload(ctx context.Context, sess SessionContext, tenantID, approvalID, modifierPseudonymID, newPayloadJSON, newJCSSHA256 string) error {
	_, _, err := s.ModifyApprovalPayloadWithAudit(ctx, sess, tenantID, approvalID, modifierPseudonymID, newPayloadJSON, newJCSSHA256, false, nil)
	return err
}

func (s *Store) ModifyApprovalPayloadWithAudit(ctx context.Context, sess SessionContext, tenantID, approvalID, modifierPseudonymID, newPayloadJSON, newJCSSHA256 string, emitWAL bool, auditIn *AuditAppendInput) (*v1.ApprovalRequestSummary, *audit.Entry, error) {
	if !id.IsUUID(modifierPseudonymID) {
		modifierPseudonymID = id.CanonicalOrV5("actor", modifierPseudonymID)
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	newPrecond := extractPreconditionFromPayloadJSON(newPayloadJSON)
	var updated *v1.ApprovalRequestSummary
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE public.approval_requests
			   SET current_payload = $3::JSONB,
			       current_payload_jcs_sha256 = $4,
			       last_modifier_pseudonym_id = $5::UUID,
			       expected_target_precondition_revision = $6
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND status = 'pending'
		`, tenantID, approvalID, []byte(newPayloadJSON), newJCSSHA256, modifierPseudonymID, nullableString(newPrecond))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("approval request not found or not pending")
		}
		row := tx.QueryRow(ctx, `SELECT `+approvalSelectCols+` FROM public.approval_requests WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, approvalID)
		apr, _, _, sErr := scanApprovalBaseRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		updated = apr
		if emitWAL {
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      tenantID,
				NATSSubject:   fmt.Sprintf("openmsp.%s.approvals", tenantID),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				EntityType:    "approval_request",
				EntityID:      approvalID,
				EntityVersion: 1,
				Operation:     "upsert",
				PayloadJSON:   MarshalProtoWALPayload(updated),
				CEType:        "io.openmsp.v1.approval.modified",
			}); wErr != nil {
				return wErr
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
	return updated, sealed, err
}

func (s *Store) CastApprovalDecision(ctx context.Context, sess SessionContext, tenantID, approvalID, approverID, requesterID, expectedJCSSHA256 string, isClientRole, approved bool, reason string) error {
	if !id.IsUUID(approverID) {
		approverID = id.CanonicalOrV5("actor", approverID)
	}
	if !id.IsUUID(requesterID) {
		requesterID = id.CanonicalOrV5("actor", requesterID)
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.approval_decisions (
				id, tenant_id, approval_request_id, approver_pseudonym_id, requester_pseudonym_id,
				approved_payload_jcs_sha256, approver_is_client_role, approved, decision_reason
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID,
				$6, $7, $8, $9
			)
		`, id.NewV7(), tenantID, approvalID, approverID, requesterID, expectedJCSSHA256, isClientRole, approved, reason)
		return err
	})
}

func (s *Store) CastApprovalDecisionWithQuorumCheck(
	ctx context.Context,
	sess SessionContext,
	tenantID, approvalID, approverID, requesterID, expectedJCSSHA256 string,
	isClientRole, approved bool,
	satisfiedCFSURIs []string,
	reason string,
	evaluateFinalStatus func(apr *v1.ApprovalRequestSummary, sqlSubjectKind string) (newSQLStatus string),
	emitWAL bool,
	auditIn *AuditAppendInput,
) (*v1.ApprovalRequestSummary, bool, *audit.Entry, error) {
	return s.CastApprovalDecisionAtomic(
		ctx,
		sess,
		tenantID,
		approvalID,
		approverID,
		requesterID,
		expectedJCSSHA256,
		isClientRole,
		approved,
		satisfiedCFSURIs,
		reason,
		evaluateFinalStatus,
		emitWAL,
		auditIn,
		nil,
	)
}

// CastApprovalDecisionAtomic commits the quorum vote, audit seal, approval WAL event, AND optional
// post-resolution side-effects (`sealed_capability_token`, EdgeTask enqueue, `agent_executions` update,
// and zero-token `signal_approval` WAL outbox event) inside a single ACID transaction (`M3H-Q3`).
func (s *Store) CastApprovalDecisionAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, approvalID, approverID, requesterID, expectedJCSSHA256 string,
	isClientRole, approved bool,
	satisfiedCFSURIs []string,
	reason string,
	evaluateFinalStatus func(apr *v1.ApprovalRequestSummary, sqlSubjectKind string) (newSQLStatus string),
	emitWAL bool,
	auditIn *AuditAppendInput,
	onResolvedTx func(tx pgx.Tx, apr *v1.ApprovalRequestSummary, newSQLStatus string) error,
) (*v1.ApprovalRequestSummary, bool, *audit.Entry, error) {
	if !id.IsUUID(approverID) {
		approverID = id.CanonicalOrV5("actor", approverID)
	}
	if !id.IsUUID(requesterID) {
		requesterID = id.CanonicalOrV5("actor", requesterID)
	}
	if satisfiedCFSURIs == nil {
		satisfiedCFSURIs = []string{}
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, false, nil, err
	}

	var updated *v1.ApprovalRequestSummary
	var quorumSatisfied bool
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.approval_decisions (
				id, tenant_id, approval_request_id, approver_pseudonym_id, requester_pseudonym_id,
				approved_payload_jcs_sha256, approver_is_client_role, satisfied_cfs_uris, approved, decision_reason
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID,
				$6, $7, $8, $9, $10
			)
		`, id.NewV7(), tenantID, approvalID, approverID, requesterID, expectedJCSSHA256, isClientRole, satisfiedCFSURIs, approved, reason); err != nil {
			return err
		}

		row := tx.QueryRow(ctx, `SELECT `+approvalSelectCols+` FROM public.approval_requests WHERE tenant_id = $1::UUID AND id = $2::UUID FOR UPDATE`, tenantID, approvalID)
		apr, sqlKind, _, sErr := scanApprovalBaseRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		if err := hydrateApprovalDecisionsTx(ctx, tx, []*v1.ApprovalRequestSummary{apr}); err != nil {
			return err
		}

		newStatus := "pending"
		if !approved {
			newStatus = "rejected"
		} else if evaluateFinalStatus != nil {
			if st := evaluateFinalStatus(apr, sqlKind); st != "" {
				newStatus = st
			}
		}

		if newStatus != "pending" {
			var resolvedAt time.Time
			if err := tx.QueryRow(ctx, `
				UPDATE public.approval_requests
				   SET status = $3, resolved_at = now()
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
				 RETURNING resolved_at
			`, tenantID, approvalID, newStatus).Scan(&resolvedAt); err != nil {
				return err
			}
			apr.Status = strings.ToUpper(newStatus)
			apr.ResolvedAt = timestamppb.New(resolvedAt)
			quorumSatisfied = newStatus == "approved"
		}
		updated = apr

		if emitWAL {
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      tenantID,
				NATSSubject:   fmt.Sprintf("openmsp.%s.approvals", tenantID),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				EntityType:    "approval_request",
				EntityID:      approvalID,
				EntityVersion: int64(len(apr.Decisions) + 1),
				Operation:     "state_change",
				PayloadJSON:   MarshalProtoWALPayload(updated),
				CEType:        "io.openmsp.v1.approval.decided",
			}); wErr != nil {
				return wErr
			}
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		if newStatus != "pending" && onResolvedTx != nil {
			// Elevate transaction-local scope mode to `system_projector` (keeping `write_tenant_id`
			// and `authorized_tenant_ids` locked to `tenantID`) so client_approver final votes
			// can atomically enqueue EdgeTasks, seal capability tokens, and emit Temporal dispatch events.
			if _, gErr := tx.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', true)`); gErr != nil {
				return gErr
			}
			if cbErr := onResolvedTx(tx, updated, newStatus); cbErr != nil {
				return cbErr
			}
		}
		return nil
	})
	return updated, quorumSatisfied, sealed, err
}

func StoreApprovalSealedCapabilityTx(ctx context.Context, tx pgx.Tx, tenantID, approvalID, sealedToken, dispatchedEdgeTaskID string) error {
	_, err := tx.Exec(ctx, `
		UPDATE public.approval_requests
		   SET sealed_capability_token = $3,
		       dispatched_edge_task_id = $4
		 WHERE tenant_id = $1::UUID AND id = $2::UUID
	`, tenantID, approvalID, nullableString(sealedToken), nullableString(dispatchedEdgeTaskID))
	return err
}

func (s *Store) GetSealedApprovalCapability(ctx context.Context, sess SessionContext, tenantID, approvalID string) (agentExecID, sealedToken, status string, err error) {
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(agent_execution_id::TEXT, ''), COALESCE(sealed_capability_token, ''), status
			  FROM public.approval_requests
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, approvalID).Scan(&agentExecID, &sealedToken, &status)
	})
	return agentExecID, sealedToken, status, err
}

func UpdateAgentExecutionStatusTx(ctx context.Context, tx pgx.Tx, tenantID, execID, status string, markCompleted bool, frames []*v1.AgentTraceFrame) error {
	if strings.TrimSpace(execID) == "" {
		return nil
	}
	if strings.TrimSpace(status) != "" {
		sqlStatus := ToSQLAgentExecStatus(status)
		if markCompleted {
			if _, err := tx.Exec(ctx, `
				UPDATE public.agent_executions
				   SET status = $3, completed_at = COALESCE(completed_at, now())
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, execID, sqlStatus); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `
				UPDATE public.agent_executions
				   SET status = $3
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, execID, sqlStatus); err != nil {
				return err
			}
		}
	}
	if len(frames) > 0 {
		if _, err := appendAgentTraceFramesTx(ctx, tx, tenantID, execID, frames); err != nil {
			return err
		}
	}
	return nil
}

func AppendTimelineEntryTx(ctx context.Context, tx pgx.Tx, entry *v1.TimelineEntry) error {
	if entry == nil || strings.TrimSpace(entry.WorkItemId) == "" {
		return nil
	}
	entryID := entry.Id
	if entryID == "" || !id.IsUUID(entryID) {
		entryID = id.NewV7()
	}
	authorID := entry.AuthorPseudonymId
	if !id.IsUUID(authorID) {
		authorID = id.CanonicalOrV5("actor", authorID)
	}
	entryType := strings.ToLower(strings.TrimSpace(entry.EntryType))
	switch entryType {
	case "comment", "state_transition", "agent_diagnostic", "swarm_broadcast", "approval_event":
	case "state_change", "sla_event", "alarm_event":
		entryType = "state_transition"
	case "agent_action":
		entryType = "agent_diagnostic"
	default:
		entryType = "comment"
	}
	authorKind := strings.ToLower(strings.TrimSpace(entry.AuthorKind))
	switch authorKind {
	case "ai_agent", "agent", "agent_worker", "system_temporal_worker":
		authorKind = "ai_agent"
	case "system", "system_projector", "connector":
		authorKind = "system"
	default:
		authorKind = "human"
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO public.work_item_timeline_entries (
			id, tenant_id, work_item_id, entry_type, visibility,
			author_pseudonym_id, author_kind, body_tokenized_md
		) VALUES (
			$1::UUID, $2::UUID, $3::UUID, $4, $5::visibility_tier,
			$6::UUID, $7, $8
		)
	`, entryID, entry.TenantId, entry.WorkItemId, entryType, ToSQLVisibility(entry.Visibility), authorID, authorKind, entry.BodyTokenizedMd)
	return err
}

func ConsumeCapabilityJTIIdempotentTx(ctx context.Context, tx pgx.Tx, tenantID, jti, agentExecID string, expiresAt time.Time, allowSameExecRetry bool) (bool, error) {
	execUUID := strings.TrimSpace(agentExecID)
	if execUUID != "" && !id.IsUUID(execUUID) {
		execUUID = ""
	}
	var existingExec string
	err := tx.QueryRow(ctx, `
		INSERT INTO public.consumed_capability_tokens (tenant_id, jti, agent_execution_id, expires_at)
		VALUES ($1::UUID, $2, $3, $4)
		ON CONFLICT (tenant_id, jti) DO NOTHING
		RETURNING COALESCE(agent_execution_id::TEXT, '')
	`, tenantID, jti, nullableUUID(execUUID), expiresAt).Scan(&existingExec)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if !allowSameExecRetry || execUUID == "" {
		return false, nil
	}
	if qErr := tx.QueryRow(ctx, `
		SELECT COALESCE(agent_execution_id::TEXT, '')
		  FROM public.consumed_capability_tokens
		 WHERE tenant_id = $1::UUID AND jti = $2
	`, tenantID, jti).Scan(&existingExec); qErr != nil {
		return false, nil
	}
	return existingExec != "" && existingExec == execUUID, nil
}

// CancelAgentExecutionAtomic cancels the `agent_executions` row, cancels any queued/leased
// `edge_tasks`, expires pending `approval_requests`, seals the audit entry, and writes the
// run-scoped `cancel_workflow` WAL event (carrying explicit `runId`, `K07`) inside a single ACID transaction (`M3H-Q9`).
func (s *Store) CancelAgentExecutionAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, execID string,
	auditIn *AuditAppendInput,
) (*v1.AgentExecution, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var wfID, runID string
		if qErr := tx.QueryRow(ctx, `
			UPDATE public.agent_executions
			   SET status = 'cancelled', completed_at = COALESCE(completed_at, now())
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING COALESCE(temporal_workflow_id, ''), COALESCE(temporal_run_id, '')
		`, tenantID, execID).Scan(&wfID, &runID); qErr != nil {
			return qErr
		}
		if _, gErr := tx.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', true)`); gErr != nil {
			return gErr
		}
		if _, eErr := tx.Exec(ctx, `
			UPDATE public.edge_tasks
			   SET status = 'cancelled', completed_at = now()
			 WHERE tenant_id = $1::UUID
			   AND agent_execution_id = $2::UUID
			   AND status IN ('queued', 'leased')
		`, tenantID, execID); eErr != nil {
			return eErr
		}
		if _, aErr := tx.Exec(ctx, `
			UPDATE public.approval_requests
			   SET status = 'expired', resolved_at = now()
			 WHERE tenant_id = $1::UUID
			   AND agent_execution_id = $2::UUID
			   AND status = 'pending'
		`, tenantID, execID); aErr != nil {
			return aErr
		}
		if strings.TrimSpace(wfID) != "" {
			cancelJSON, _ := json.Marshal(map[string]any{
				"dispatchKind": "cancel_workflow",
				"tenantId":     tenantID,
				"workflowId":   strings.TrimSpace(wfID),
				"runId":        strings.TrimSpace(runID),
			})
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      tenantID,
				NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
				EntityType:    "temporal_dispatch",
				EntityID:      strings.TrimSpace(wfID),
				EntityVersion: 1,
				Operation:     "signal_workflow",
				PayloadJSON:   cancelJSON,
				CEType:        "io.openmsp.v1.temporal.cancel_workflow",
			}); wErr != nil {
				return wErr
			}
		}
		if preAudit != nil {
			e, cErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if cErr != nil {
				return cErr
			}
			sealed = &e
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	ex, err := s.GetAgentExecution(ctx, sess, tenantID, execID)
	return ex, sealed, err
}

// =============================================================================
// Stateless Multi-Replica Edge Task Queue (`public.edge_tasks`)
// =============================================================================

func EnqueueEdgeTaskTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, edgeZone, agentExecID, rawTokenID, mutationClass, idempotencyKey string,
	env *v1.EdgeTaskEnvelope,
) (string, error) {
	expireAt := time.Now().UTC().Add(10 * time.Minute)
	if env.ExpireExecutionAt != nil {
		expireAt = env.ExpireExecutionAt.AsTime()
	}
	mutClass := strings.TrimSpace(mutationClass)
	if mutClass == "" {
		mutClass = "destructive"
	}
	idemKey := strings.TrimSpace(idempotencyKey)
	if idemKey == "" {
		idemKey = strings.TrimSpace(env.IdempotencyKey)
	}
	_, _ = tx.Exec(ctx, `
		DELETE FROM public.edge_tasks
		 WHERE tenant_id = $1::UUID
		   AND status IN ('completed', 'cancelled', 'failed')
		   AND last_heartbeat_at < now() - INTERVAL '30 minutes'
	`, tenantID)

	if idemKey != "" {
		var existingRawID string
		if err := tx.QueryRow(ctx, `
			SELECT raw_token_id
			  FROM public.edge_tasks
			 WHERE tenant_id = $1::UUID AND idempotency_key = $2
			 LIMIT 1
		`, tenantID, idemKey).Scan(&existingRawID); err == nil && existingRawID != "" {
			return existingRawID, nil
		}
	}

	envBytes := MarshalProtoWALPayload(env)
	var insertedRawID string
	err := tx.QueryRow(ctx, `
		INSERT INTO public.edge_tasks (
			tenant_id, raw_token_id, edge_zone, agent_execution_id, mcp_tool_name,
			mutation_class, idempotency_key, lease_epoch,
			envelope_json, status, expire_execution_at, last_heartbeat_at
		) VALUES (
			$1::UUID, $2, $3, $4, $5,
			$6, $7, 0,
			$8::JSONB, 'queued', $9, now()
		)
		ON CONFLICT DO NOTHING
		RETURNING raw_token_id
	`, tenantID, rawTokenID, edgeZone, nullableUUID(agentExecID), env.McpToolName, mutClass, nullableString(idemKey), envBytes, expireAt).Scan(&insertedRawID)
	if err == nil {
		return insertedRawID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if idemKey != "" {
		if qErr := tx.QueryRow(ctx, `
			SELECT raw_token_id
			  FROM public.edge_tasks
			 WHERE tenant_id = $1::UUID AND (idempotency_key = $2 OR raw_token_id = $3)
			 LIMIT 1
		`, tenantID, idemKey, rawTokenID).Scan(&insertedRawID); qErr == nil && insertedRawID != "" {
			return insertedRawID, nil
		}
	}
	return rawTokenID, nil
}

func (s *Store) EnqueueEdgeTaskIdempotent(
	ctx context.Context,
	sess SessionContext,
	tenantID, edgeZone, agentExecID, rawTokenID, mutationClass, idempotencyKey string,
	env *v1.EdgeTaskEnvelope,
) (string, error) {
	var effectiveID string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var txErr error
		effectiveID, txErr = EnqueueEdgeTaskTx(ctx, tx, tenantID, edgeZone, agentExecID, rawTokenID, mutationClass, idempotencyKey, env)
		return txErr
	})
	return effectiveID, err
}

func (s *Store) EnqueueEdgeTask(ctx context.Context, sess SessionContext, tenantID, edgeZone, agentExecID, rawTokenID string, env *v1.EdgeTaskEnvelope) error {
	_, err := s.EnqueueEdgeTaskIdempotent(ctx, sess, tenantID, edgeZone, agentExecID, rawTokenID, "destructive", env.GetIdempotencyKey(), env)
	return err
}

type LapsedEdgeSignalInfo struct {
	WorkflowID       string
	AgentExecutionID string
	RawTaskTokenID   string
	MCPToolName      string
}

// PollNextEdgeTaskWithEpochSealer implements monotonic `lease_epoch` fencing AND at-most-once
// mutating lease safety (`M3H-Q9`):
//   - Tasks past `expire_execution_at` transition to `'cancelled'`.
//   - Unheartbeated `'leased'` mutating tasks (`mutation_class <> 'read_only' AND leased_until <= now`)
//     are NEVER re-leased to a second replica; they transition atomically to `'failed'` and emit
//     `LEASE_EXPIRED_UNKNOWN_OUTCOME` signals so operators reconcile rather than double-mutating.
//   - Queued tasks and lapsed `'read_only'` tasks increment `lease_epoch = lease_epoch + 1` and receive
//     a freshly sealed AEAD task token bound to `(tenant_id, edge_zone, lease_epoch)`.
func (s *Store) PollNextEdgeTaskWithEpochSealer(
	ctx context.Context,
	sess SessionContext,
	tenantID, edgeZone string,
	now time.Time,
	leaseDur time.Duration,
	sealFn func(rawTokenID string, leaseEpoch uint64) ([]byte, error),
) (*v1.EdgeTaskEnvelope, []LapsedEdgeSignalInfo, bool, error) {
	var outEnv *v1.EdgeTaskEnvelope
	var lapsedSignals []LapsedEdgeSignalInfo
	var found bool

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// 1. Auto-cancel tasks whose absolute execution TTL has expired.
		_, _ = tx.Exec(ctx, `
			UPDATE public.edge_tasks
			   SET status = 'cancelled', completed_at = $3
			 WHERE tenant_id = $1::UUID
			   AND edge_zone = $2
			   AND status IN ('queued', 'leased')
			   AND expire_execution_at <= $3
		`, tenantID, edgeZone, now)

		// 2. Fail closed on lapsed mutating leases (`at-most-once` mutation safety).
		lapsedRows, lErr := tx.Query(ctx, `
			UPDATE public.edge_tasks
			   SET status = 'failed', completed_at = $3
			 WHERE tenant_id = $1::UUID
			   AND edge_zone = $2
			   AND status = 'leased'
			   AND mutation_class <> 'read_only'
			   AND expire_execution_at > $3
			   AND leased_until <= $3
			 RETURNING raw_token_id, COALESCE(agent_execution_id::TEXT, ''), mcp_tool_name
		`, tenantID, edgeZone, now)
		if lErr != nil {
			return lErr
		}
		type lapsedRow struct {
			rawTok      string
			agentExecID string
			toolName    string
		}
		var lapsed []lapsedRow
		for lapsedRows.Next() {
			var lr lapsedRow
			if sErr := lapsedRows.Scan(&lr.rawTok, &lr.agentExecID, &lr.toolName); sErr != nil {
				lapsedRows.Close()
				return sErr
			}
			lapsed = append(lapsed, lr)
		}
		lapsedRows.Close()

		for _, lr := range lapsed {
			if lr.agentExecID == "" {
				continue
			}
			var wfID string
			_ = tx.QueryRow(ctx, `
				SELECT COALESCE(temporal_workflow_id, '')
				  FROM public.agent_executions
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, lr.agentExecID).Scan(&wfID)
			_ = UpdateAgentExecutionStatusTx(ctx, tx, tenantID, lr.agentExecID, "FAILED", true, []*v1.AgentTraceFrame{
				{
					Phase:               v1.TracePhase_TRACE_PHASE_ERROR,
					Summary:             fmt.Sprintf("Edge Worker (`%s`) heartbeat lease expired during mutating `%s`; halted at-most-once without re-dispatch (`LEASE_EXPIRED_UNKNOWN_OUTCOME`).", edgeZone, lr.toolName),
					TokenizedDetailJson: `{"plane":"EDGE_MTLS","status":"LEASE_EXPIRED_UNKNOWN_OUTCOME"}`,
				},
			})
			if strings.TrimSpace(wfID) != "" {
				sigPayload, _ := json.Marshal(map[string]any{
					"dispatchKind": "signal_edge",
					"tenantId":     tenantID,
					"workflowId":   strings.TrimSpace(wfID),
					"runId":        "",
					"signalName":   "openmsp.edge.completed",
					"edgeSignal": map[string]any{
						"tenantId":         tenantID,
						"agentExecutionId": lr.agentExecID,
						"edgeZone":         edgeZone,
						"rawTaskTokenId":   lr.rawTok,
						"mcpToolName":      lr.toolName,
						"succeeded":        false,
						"status":           "LEASE_EXPIRED_UNKNOWN_OUTCOME",
						"outputSummary":    "",
						"errorMessage":     "mutating edge task heartbeat lease expired; halted without re-leasing to prevent duplicate execution",
					},
				})
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      strings.TrimSpace(wfID),
					EntityVersion: 1,
					Operation:     "signal_workflow",
					PayloadJSON:   sigPayload,
					CEType:        "io.openmsp.v1.temporal.signal_workflow",
				}); wErr != nil {
					return wErr
				}
				lapsedSignals = append(lapsedSignals, LapsedEdgeSignalInfo{
					WorkflowID:       strings.TrimSpace(wfID),
					AgentExecutionID: lr.agentExecID,
					RawTaskTokenID:   lr.rawTok,
					MCPToolName:      lr.toolName,
				})
			}
		}

		// 3. Lease next queued task (or re-lease lapsed read_only task) with monotonic lease_epoch + 1.
		var rawTok string
		var rawJSON []byte
		var curEpoch int64
		qErr := tx.QueryRow(ctx, `
			SELECT raw_token_id, envelope_json, lease_epoch
			  FROM public.edge_tasks
			 WHERE tenant_id = $1::UUID
			   AND edge_zone = $2
			   AND expire_execution_at > $3
			   AND (
			       status = 'queued'
			       OR (status = 'leased' AND mutation_class = 'read_only' AND leased_until <= $3)
			   )
			 ORDER BY created_at ASC
			 LIMIT 1
			 FOR UPDATE SKIP LOCKED
		`, tenantID, edgeZone, now).Scan(&rawTok, &rawJSON, &curEpoch)
		if qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return nil
			}
			return qErr
		}
		var env v1.EdgeTaskEnvelope
		if uErr := protoJSONUnmarshal.Unmarshal(rawJSON, &env); uErr != nil {
			return uErr
		}
		nextEpoch := uint64(curEpoch + 1)
		if sealFn != nil {
			sealed, sErr := sealFn(rawTok, nextEpoch)
			if sErr != nil {
				return sErr
			}
			env.AeadSealedTaskToken = sealed
		}
		updatedEnvJSON := MarshalProtoWALPayload(&env)
		if _, err := tx.Exec(ctx, `
			UPDATE public.edge_tasks
			   SET status = 'leased',
			       lease_epoch = $3,
			       leased_until = $4,
			       last_heartbeat_at = $5,
			       envelope_json = $6::JSONB
			 WHERE tenant_id = $1::UUID AND raw_token_id = $2
		`, tenantID, rawTok, int64(nextEpoch), now.Add(leaseDur), now, updatedEnvJSON); err != nil {
			return err
		}
		outEnv = &env
		found = true
		return nil
	})
	if err != nil || !found {
		return nil, lapsedSignals, false, err
	}
	return outEnv, lapsedSignals, true, nil
}

func (s *Store) PollNextEdgeTask(ctx context.Context, sess SessionContext, tenantID, edgeZone string, now time.Time, leaseDur time.Duration) (*v1.EdgeTaskEnvelope, bool, error) {
	env, _, found, err := s.PollNextEdgeTaskWithEpochSealer(ctx, sess, tenantID, edgeZone, now, leaseDur, nil)
	return env, found, err
}

func (s *Store) HeartbeatEdgeTaskWithEpoch(ctx context.Context, sess SessionContext, tenantID, rawTokenID string, tokenEpoch uint64, now time.Time, leaseDur time.Duration) (bool, bool, error) {
	var found, cancelled bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var status string
		var dbEpoch int64
		var expireAt time.Time
		if err := tx.QueryRow(ctx, `
			SELECT status, lease_epoch, expire_execution_at
			  FROM public.edge_tasks
			 WHERE tenant_id = $1::UUID AND raw_token_id = $2
			   FOR UPDATE
		`, tenantID, rawTokenID).Scan(&status, &dbEpoch, &expireAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		found = true
		if status == "cancelled" || status == "failed" || now.After(expireAt) || (tokenEpoch > 0 && uint64(dbEpoch) != tokenEpoch) {
			cancelled = true
			return nil
		}
		if status != "completed" {
			_, err := tx.Exec(ctx, `
				UPDATE public.edge_tasks
				   SET leased_until = $3, last_heartbeat_at = $4
				 WHERE tenant_id = $1::UUID AND raw_token_id = $2
			`, tenantID, rawTokenID, now.Add(leaseDur), now)
			return err
		}
		return nil
	})
	return found, cancelled, err
}

func (s *Store) HeartbeatEdgeTask(ctx context.Context, sess SessionContext, tenantID, rawTokenID string, now time.Time, leaseDur time.Duration) (bool, bool, error) {
	return s.HeartbeatEdgeTaskWithEpoch(ctx, sess, tenantID, rawTokenID, 0, now, leaseDur)
}

func (s *Store) CancelEdgeTasksForAgentExecution(ctx context.Context, sess SessionContext, tenantID, agentExecID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.edge_tasks
			   SET status = 'cancelled', completed_at = now()
			 WHERE tenant_id = $1::UUID
			   AND agent_execution_id = $2::UUID
			   AND status IN ('queued', 'leased')
		`, tenantID, agentExecID)
		return err
	})
}

type EdgeTaskStateError struct {
	NotFound         bool
	AlreadyCompleted bool
	CancelledExpired bool
	StaleLeaseEpoch  bool
}

func (e *EdgeTaskStateError) Error() string {
	switch {
	case e.NotFound:
		return "edge task not found"
	case e.AlreadyCompleted:
		return "edge task already completed"
	case e.StaleLeaseEpoch:
		return "edge task lease_epoch fenced (stale worker attempt)"
	default:
		return "edge task was cancelled or expired"
	}
}

func (s *Store) CompleteEdgeTask(
	ctx context.Context,
	sess SessionContext,
	tenantID, edgeZone, rawTokenID string,
	succeeded bool,
	outputSummary, errMsg string,
	now time.Time,
	auditIn *AuditAppendInput,
) error {
	_, _, _, _, err := s.CompleteEdgeTaskWithSignalInfo(ctx, sess, tenantID, edgeZone, rawTokenID, succeeded, outputSummary, errMsg, now, auditIn)
	return err
}

func (s *Store) CompleteEdgeTaskWithSignalInfo(
	ctx context.Context,
	sess SessionContext,
	tenantID, edgeZone, rawTokenID string,
	succeeded bool,
	outputSummary, errMsg string,
	now time.Time,
	auditIn *AuditAppendInput,
) (temporalWorkflowID, temporalRunID, agentExecIDOut, toolNameOut string, err error) {
	statusLabel := "FAILED"
	if succeeded {
		statusLabel = "SUCCEEDED"
	}
	return s.CompleteEdgeTaskWithEpoch(ctx, sess, tenantID, edgeZone, rawTokenID, 0, succeeded, statusLabel, outputSummary, errMsg, now, auditIn)
}

func (s *Store) CompleteEdgeTaskWithEpoch(
	ctx context.Context,
	sess SessionContext,
	tenantID, edgeZone, rawTokenID string,
	tokenEpoch uint64,
	succeeded bool,
	statusLabel, outputSummary, errMsg string,
	now time.Time,
	auditIn *AuditAppendInput,
) (temporalWorkflowID, temporalRunID, agentExecIDOut, toolNameOut string, err error) {
	if strings.TrimSpace(statusLabel) == "" {
		if succeeded {
			statusLabel = "SUCCEEDED"
		} else {
			statusLabel = "FAILED"
		}
	}
	preAudit, pErr := s.preparePreSealedAudit(ctx, auditIn)
	if pErr != nil {
		return "", "", "", "", pErr
	}

	var agentExecID, toolName, status string
	var dbEpoch int64
	var expireAt time.Time
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			SELECT COALESCE(agent_execution_id::TEXT, ''), mcp_tool_name, status, lease_epoch, expire_execution_at
			  FROM public.edge_tasks
			 WHERE tenant_id = $1::UUID AND raw_token_id = $2
			   FOR UPDATE
		`, tenantID, rawTokenID).Scan(&agentExecID, &toolName, &status, &dbEpoch, &expireAt)
		if qErr != nil {
			if errors.Is(qErr, pgx.ErrNoRows) {
				return &EdgeTaskStateError{NotFound: true}
			}
			return qErr
		}
		if status == "completed" {
			return &EdgeTaskStateError{AlreadyCompleted: true}
		}
		if tokenEpoch > 0 && uint64(dbEpoch) != tokenEpoch {
			return &EdgeTaskStateError{StaleLeaseEpoch: true}
		}
		if status == "cancelled" || status == "failed" || now.After(expireAt) {
			return &EdgeTaskStateError{CancelledExpired: true}
		}
		nextTaskSQLStatus := "completed"
		if !succeeded {
			nextTaskSQLStatus = "failed"
		}
		// Note: keep successful tasks 'completed' and explicit reported failures 'completed' (so AlreadyCompleted
		// deduplicates retries cleanly!), while reserving 'failed' for server-fenced LEASE_EXPIRED_UNKNOWN_OUTCOME.
		nextTaskSQLStatus = "completed"
		if _, uErr := tx.Exec(ctx, `
			UPDATE public.edge_tasks
			   SET status = $3, last_heartbeat_at = $4, completed_at = $4
			 WHERE tenant_id = $1::UUID AND raw_token_id = $2
		`, tenantID, rawTokenID, nextTaskSQLStatus, now); uErr != nil {
			return uErr
		}

		if agentExecID != "" {
			_ = tx.QueryRow(ctx, `
				SELECT COALESCE(temporal_workflow_id, ''), COALESCE(temporal_run_id, '')
				  FROM public.agent_executions
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, agentExecID).Scan(&temporalWorkflowID, &temporalRunID)

			nextStatus := "failed"
			phase := "error"
			summary := fmt.Sprintf("Edge Worker (`%s`) reported `%s` failure (%s): %s", edgeZone, toolName, statusLabel, errMsg)
			detailBytes, _ := json.Marshal(map[string]string{"plane": "EDGE_MTLS", "status": statusLabel})
			if succeeded {
				nextStatus = "completed"
				phase = "complete"
				summary = fmt.Sprintf("Edge Worker (`%s`) completed `%s`: %s", edgeZone, toolName, outputSummary)
			}
			_, _ = tx.Exec(ctx, `
				UPDATE public.agent_executions
				   SET status = $3, completed_at = $4
				 WHERE tenant_id = $1::UUID AND id = $2::UUID
			`, tenantID, agentExecID, nextStatus, now)
			var nextIdx int64
			_ = tx.QueryRow(ctx, `SELECT COALESCE(MAX(step_index), 0) + 1 FROM public.agent_trace_frames WHERE tenant_id = $1::UUID AND agent_execution_id = $2::UUID`, tenantID, agentExecID).Scan(&nextIdx)
			_, _ = tx.Exec(ctx, `
				INSERT INTO public.agent_trace_frames (tenant_id, agent_execution_id, step_index, phase, summary, tokenized_detail_json)
				VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6::JSONB)
			`, tenantID, agentExecID, max(int64(1), nextIdx), phase, summary, detailBytes)

			if strings.TrimSpace(temporalWorkflowID) != "" {
				sigPayload, _ := json.Marshal(map[string]any{
					"dispatchKind": "signal_edge",
					"tenantId":     tenantID,
					"workflowId":   strings.TrimSpace(temporalWorkflowID),
					"runId":        "",
					"signalName":   "openmsp.edge.completed",
					"edgeSignal": map[string]any{
						"tenantId":         tenantID,
						"agentExecutionId": agentExecID,
						"edgeZone":         edgeZone,
						"rawTaskTokenId":   rawTokenID,
						"mcpToolName":      toolName,
						"succeeded":        succeeded,
						"status":           statusLabel,
						"outputSummary":    outputSummary,
						"errorMessage":     errMsg,
					},
				})
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      strings.TrimSpace(temporalWorkflowID),
					EntityVersion: 1,
					Operation:     "signal_workflow",
					PayloadJSON:   sigPayload,
					CEType:        "io.openmsp.v1.temporal.signal_workflow",
				}); wErr != nil {
					return wErr
				}
			}
		}
		if preAudit != nil {
			if preAudit.in.ForensicPayload == nil {
				preAudit.in.ForensicPayload = map[string]any{"tool": toolName, "succeeded": succeeded, "status": statusLabel}
			}
			if _, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit); aErr != nil {
				return aErr
			}
		}
		return nil
	})
	if err != nil {
		return "", "", "", "", err
	}
	return temporalWorkflowID, temporalRunID, agentExecID, toolName, nil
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

func (s *Store) ExpirePendingApprovalsForExecution(
	ctx context.Context,
	sess SessionContext,
	tenantID, agentExecID string,
) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.approval_requests
			   SET status = 'expired', resolved_at = now()
			 WHERE tenant_id = $1::UUID
			   AND agent_execution_id = $2::UUID
			   AND status = 'pending'
		`, tenantID, agentExecID)
		return err
	})
}
