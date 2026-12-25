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
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// =============================================================================
// 2. Durable On-Call Schedules, Time-Boxed Overrides, Escalations & Pages
// =============================================================================

func scanEscalationPolicy(sc rowScanner) (*v1.EscalationPolicy, error) {
	var pol v1.EscalationPolicy
	var rawSteps []byte
	var archivedAt *time.Time
	var updatedAt time.Time
	if err := sc.Scan(
		&pol.Id, &pol.TenantId, &pol.TeamId, &pol.Name, &rawSteps,
		&pol.RepeatCycles, &pol.AutoTriggerMaxPriority, &pol.TriggerOnSlaWarning,
		&pol.FinalStepTimeoutSeconds, &archivedAt, &pol.Version, &updatedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rawSteps, &pol.Steps); err != nil {
		return nil, fmt.Errorf("decode escalation policy steps: %w", err)
	}
	if len(pol.Steps) == 0 {
		return nil, errors.New("escalation policy has no steps")
	}
	if archivedAt != nil {
		pol.ArchivedAt = timestamppb.New(*archivedAt)
	}
	pol.UpdatedAt = timestamppb.New(updatedAt)
	return &pol, nil
}

const escalationPolicySelectCols = `
	id::TEXT, tenant_id::TEXT, team_id::TEXT, name, steps_json,
	repeat_cycles, auto_trigger_max_priority, trigger_on_sla_warning,
	final_step_timeout_seconds, archived_at, version, updated_at
`

// GetEscalationPolicy reads a single escalation policy by ID (including archived policies so
// historical incident pages remain interpretable `B27`).
func (s *Store) GetEscalationPolicy(ctx context.Context, sess SessionContext, tenantID, policyID string) (*v1.EscalationPolicy, error) {
	var out *v1.EscalationPolicy
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		pol, sErr := scanEscalationPolicy(tx.QueryRow(ctx, `
			SELECT `+escalationPolicySelectCols+`
			  FROM public.escalation_policies
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, policyID))
		if sErr != nil {
			return sErr
		}
		out = pol
		return nil
	})
	return out, err
}

func (s *Store) ListEscalationPolicies(ctx context.Context, sess SessionContext, tenantID, teamID string) ([]*v1.EscalationPolicy, error) {
	var out []*v1.EscalationPolicy
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT `+escalationPolicySelectCols+`
			  FROM public.escalation_policies
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR team_id = NULLIF($2::TEXT, '')::UUID)
			   AND archived_at IS NULL
			 ORDER BY name ASC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(teamID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			pol, sErr := scanEscalationPolicy(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, pol)
		}
		return rows.Err()
	})
	return out, err
}

const incidentPageSelectCols = `
	id::TEXT, tenant_id::TEXT, COALESCE(work_item_id::TEXT, ''), COALESCE(alarm_id::TEXT, ''),
	escalation_policy_id::TEXT, team_id::TEXT, status, current_step, current_cycle,
	COALESCE(delivery_status, 'PENDING'), COALESCE(pinned_policy_version, 0),
	COALESCE(pinned_steps_json, '[]'::JSONB), COALESCE(last_operation_id, ''),
	COALESCE(current_responder_pseudonym_id::TEXT, ''), temporal_workflow_id,
	summary, trigger_reason, COALESCE(acknowledged_by_pseudonym_id::TEXT, ''),
	visibility::TEXT, acknowledged_at, resolved_at, triggered_at, updated_at
`

type rowScanner interface {
	Scan(dest ...any) error
}

// IncidentPageWithSnapshot pairs an `IncidentPage` with its immutable pinned escalation policy
// step snapshot and last applied operation ID (`K26`, `K27`).
type IncidentPageWithSnapshot struct {
	Page            *v1.IncidentPage
	PinnedSteps     []*v1.EscalationStep
	PinnedStepsJSON []byte
	LastOperationID string
}

func scanIncidentPageSnapshotFromScanner(sc rowScanner) (*IncidentPageWithSnapshot, error) {
	var pg v1.IncidentPage
	var visStr string
	var pinnedStepsRaw []byte
	var lastOpID string
	var ackAt, resAt *time.Time
	var trigAt, updAt time.Time
	if err := sc.Scan(
		&pg.Id, &pg.TenantId, &pg.WorkItemId, &pg.AlarmId,
		&pg.EscalationPolicyId, &pg.TeamId, &pg.Status, &pg.CurrentStep, &pg.CurrentCycle,
		&pg.DeliveryStatus, &pg.PinnedPolicyVersion,
		&pinnedStepsRaw, &lastOpID,
		&pg.CurrentResponderPseudonymId, &pg.TemporalWorkflowId,
		&pg.Summary, &pg.TriggerReason, &pg.AcknowledgedByPseudonymId,
		&visStr, &ackAt, &resAt, &trigAt, &updAt,
	); err != nil {
		return nil, err
	}
	pg.Visibility = FromSQLVisibility(visStr)
	if ackAt != nil {
		pg.AcknowledgedAt = timestamppb.New(*ackAt)
	}
	if resAt != nil {
		pg.ResolvedAt = timestamppb.New(*resAt)
	}
	pg.TriggeredAt = timestamppb.New(trigAt)
	pg.UpdatedAt = timestamppb.New(updAt)
	var steps []*v1.EscalationStep
	if len(pinnedStepsRaw) > 0 {
		if err := json.Unmarshal(pinnedStepsRaw, &steps); err != nil {
			return nil, err
		}
	}
	return &IncidentPageWithSnapshot{
		Page:            &pg,
		PinnedSteps:     steps,
		PinnedStepsJSON: pinnedStepsRaw,
		LastOperationID: lastOpID,
	}, nil
}

func scanIncidentPageFromScanner(sc rowScanner) (*v1.IncidentPage, error) {
	snap, err := scanIncidentPageSnapshotFromScanner(sc)
	if err != nil {
		return nil, err
	}
	return snap.Page, nil
}

func normalizeIncidentPageSQLVisibility(v v1.VisibilityTier) string {
	if v == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		return "tenant_internal"
	}
	return ToSQLVisibility(v)
}

func normalizeDeliveryStatus(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "PENDING", "QUEUED", "SAVED_QUEUED", "DELIVERY_PENDING", "DELIVERED", "FAILED", "DELIVERY_FAILED", "SKIPPED":
		return strings.ToUpper(strings.TrimSpace(raw))
	default:
		return "PENDING"
	}
}

// TriggerIncidentPageAtomicWithNotification pins the policy snapshot, starts
// the workflow through the WAL relay and queues the initial notification.
func (s *Store) TriggerIncidentPageAtomicWithNotification(
	ctx context.Context,
	sess SessionContext,
	pg *v1.IncidentPage,
	teamVersion int64,
	walDispatchJSON []byte,
	initialNotif *OnCallNotificationRecord,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, bool, *audit.Entry, error) {
	if pg.Id == "" || !id.IsUUID(pg.Id) {
		pg.Id = id.NewV7()
	}
	if pg.Visibility == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		pg.Visibility = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	delivStatus := normalizeDeliveryStatus(pg.DeliveryStatus)
	initialOp := ""
	if initialNotif != nil {
		initialOp = initialNotif.OperationID
		delivStatus = "SAVED_QUEUED"
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, false, nil, err
	}

	var (
		stored       *v1.IncidentPage
		deduplicated bool
		sealed       *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// Lock the policy and destination through the page, notification and
		// workflow write. An unchanged policy can still point at a new receiver.
		var pinnedVer, currentTeam int64
		var pinnedSteps []byte
		var archivedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT p.version,p.steps_json,p.archived_at,t.version
            FROM public.escalation_policies p JOIN public.teams t
              ON t.tenant_id=p.tenant_id AND t.id=p.team_id
            WHERE p.tenant_id=$1 AND p.id=$2 AND t.id=$3 FOR SHARE OF p,t`,
			pg.TenantId, pg.EscalationPolicyId, pg.TeamId).Scan(&pinnedVer, &pinnedSteps, &archivedAt, &currentTeam); err != nil {
			return err
		}
		if archivedAt != nil {
			return ErrPolicyArchived
		}
		if currentTeam != teamVersion || pg.PinnedPolicyVersion != pinnedVer {
			return ErrVersionConflict
		}
		if id.IsUUID(strings.TrimSpace(pg.WorkItemId)) {
			existing, qErr := scanIncidentPageFromScanner(tx.QueryRow(ctx, `
				SELECT `+incidentPageSelectCols+`
				  FROM public.incident_pages
				 WHERE tenant_id = $1::UUID
				   AND work_item_id = $2::UUID
				   AND escalation_policy_id = $3::UUID
				   AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
				 ORDER BY triggered_at DESC
				 LIMIT 1
			`, pg.TenantId, strings.TrimSpace(pg.WorkItemId), pg.EscalationPolicyId))
			if qErr == nil && existing != nil {
				stored = existing
				deduplicated = true
				return nil
			}
			if qErr != nil && !errors.Is(qErr, pgx.ErrNoRows) {
				return qErr
			}
		}

		var trigAt, updAt time.Time
		insSQL := `
			INSERT INTO public.incident_pages (
				id, tenant_id, work_item_id, alarm_id, escalation_policy_id, team_id,
				status, current_step, current_cycle, delivery_status,
				pinned_policy_version, pinned_steps_json,
				current_responder_pseudonym_id, temporal_workflow_id,
				summary, trigger_reason, acknowledged_by_pseudonym_id, visibility, last_operation_id
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6::UUID,
				'TRIGGERED', $7, $8, $9,
				$10, $11::JSONB,
				$12::UUID, $13,
				$14, $15, NULL, $16::visibility_tier, $17
			)
		`
		if id.IsUUID(strings.TrimSpace(pg.WorkItemId)) {
			insSQL += `
			ON CONFLICT (tenant_id, work_item_id, escalation_policy_id)
			WHERE work_item_id IS NOT NULL AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
			DO NOTHING
			`
		}
		insSQL += ` RETURNING triggered_at, updated_at`

		insErr := tx.QueryRow(ctx, insSQL,
			pg.Id, pg.TenantId, nullableUUID(pg.WorkItemId), nullableUUID(pg.AlarmId),
			pg.EscalationPolicyId, pg.TeamId, max(int32(1), pg.CurrentStep), max(int32(0), pg.CurrentCycle), delivStatus,
			pinnedVer, pinnedSteps,
			nullableUUID(pg.CurrentResponderPseudonymId), pg.TemporalWorkflowId,
			pg.Summary, pg.TriggerReason, normalizeIncidentPageSQLVisibility(pg.Visibility), initialOp,
		).Scan(&trigAt, &updAt)
		if errors.Is(insErr, pgx.ErrNoRows) && id.IsUUID(strings.TrimSpace(pg.WorkItemId)) {
			existing, qErr := scanIncidentPageFromScanner(tx.QueryRow(ctx, `
				SELECT `+incidentPageSelectCols+`
				  FROM public.incident_pages
				 WHERE tenant_id = $1::UUID
				   AND work_item_id = $2::UUID
				   AND escalation_policy_id = $3::UUID
				   AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
				 ORDER BY triggered_at DESC
				 LIMIT 1
			`, pg.TenantId, strings.TrimSpace(pg.WorkItemId), pg.EscalationPolicyId))
			if qErr != nil {
				return qErr
			}
			stored = existing
			deduplicated = true
			return nil
		}
		if insErr != nil {
			return insErr
		}

		pg.Status = "TRIGGERED"
		pg.CurrentStep = max(int32(1), pg.CurrentStep)
		pg.CurrentCycle = max(int32(0), pg.CurrentCycle)
		pg.DeliveryStatus = delivStatus
		pg.PinnedPolicyVersion = pinnedVer
		pg.TriggeredAt = timestamppb.New(trigAt)
		pg.UpdatedAt = timestamppb.New(updAt)
		stored = pg

		if initialNotif != nil {
			nCopy := *initialNotif
			nCopy.TenantID = pg.TenantId
			nCopy.PageID = pg.Id
			nCopy.PageStatus = pg.Status
			nCopy.CycleIndex, nCopy.StepNumber = pg.CurrentCycle, pg.CurrentStep
			if nErr := insertOnCallNotificationTx(ctx, tx, nCopy); nErr != nil {
				return nErr
			}
		}

		if len(walDispatchJSON) > 0 && strings.TrimSpace(pg.TemporalWorkflowId) != "" {
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      pg.TenantId,
				NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", pg.TenantId),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
				EntityType:    "temporal_dispatch",
				EntityID:      strings.TrimSpace(pg.TemporalWorkflowId),
				EntityVersion: 1,
				Operation:     "start_workflow",
				PayloadJSON:   walDispatchJSON,
				CEType:        "io.openmsp.v1.temporal.start_workflow",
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
	if err != nil {
		return nil, false, nil, err
	}
	return stored, deduplicated, sealed, nil
}

// AcknowledgeIncidentPageAtomic locks the target `incident_pages` row (`FOR UPDATE`), verifies
// `MSP_INTERNAL` visibility fencing, transitions to `ACKNOWLEDGED` or `RESOLVED`, emits a
// transactional `signal_workflow` WAL outbox event (`openmsp.oncall.ack`), and commits the
// chain-bound audit entry inside one transaction (`M5-P0-07`, `M5-P1-09`).
func (s *Store) AcknowledgeIncidentPageAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, pageID, actorPseudonymID string,
	resolve bool,
	callerIsMSP bool,
	buildSignalJSON func(wfID string) []byte,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}

	var (
		updated *v1.IncidentPage
		sealed  *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		cur, qErr := scanIncidentPageFromScanner(tx.QueryRow(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, tenantID, pageID))
		if qErr != nil {
			return qErr
		}
		if !callerIsMSP && cur.Visibility == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
			return pgx.ErrNoRows
		}

		if !oncall.CanRespond(cur.Status, resolve) {
			updated = cur
			return nil
		}
		now := time.Now().UTC()
		var ackAt, resAt *time.Time
		if cur.AcknowledgedAt != nil && cur.AcknowledgedAt.IsValid() {
			t := cur.AcknowledgedAt.AsTime().UTC()
			ackAt = &t
		} else {
			ackAt = &now
			cur.AcknowledgedAt = timestamppb.New(now)
			cur.AcknowledgedByPseudonymId = actorPseudonymID
		}
		if cur.ResolvedAt != nil && cur.ResolvedAt.IsValid() {
			t := cur.ResolvedAt.AsTime().UTC()
			resAt = &t
		}
		if resolve {
			cur.Status = "RESOLVED"
			if resAt == nil {
				resAt = &now
				cur.ResolvedAt = timestamppb.New(now)
			}
		} else if cur.Status != "RESOLVED" {
			cur.Status = "ACKNOWLEDGED"
		}

		var updAt time.Time
		if err := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = $3, delivery_status='SKIPPED',last_operation_id=NULL,
			       acknowledged_by_pseudonym_id = $4::UUID,
			       acknowledged_at = $5,
			       resolved_at = $6,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING updated_at
		`, tenantID, pageID, cur.Status, nullableUUID(cur.AcknowledgedByPseudonymId), ackAt, resAt).Scan(&updAt); err != nil {
			return err
		}
		cur.UpdatedAt = timestamppb.New(updAt)
		cur.DeliveryStatus = "SKIPPED"
		updated = cur

		if buildSignalJSON != nil && strings.TrimSpace(cur.TemporalWorkflowId) != "" {
			sigPayload := buildSignalJSON(strings.TrimSpace(cur.TemporalWorkflowId))
			if len(sigPayload) > 0 {
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      strings.TrimSpace(cur.TemporalWorkflowId),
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
	return updated, sealed, nil
}

// AdvanceIncidentPageStepInput drives atomic `(current_cycle, current_step, last_operation_id)`
// CAS progression on `incident_pages` paired with durable `oncall_notification_outbox` enqueueing (`K25`, `K26`, `K27`).
type AdvanceIncidentPageStepInput struct {
	TenantID        string
	PageID          string
	CycleIndex      int32
	NextStep        int32
	Exhausted       bool
	NextResponderID string
	OperationID     string
	Notification    *OnCallNotificationRecord
	AuditIn         *AuditAppendInput
}

type AdvanceIncidentPageStepResult struct {
	Page            *v1.IncidentPage
	AlreadyTerminal bool
	Duplicate       bool
}

// Classify compares an operation with the locked page. Exhaustion is a
// separate operation at the final step, so its retry can still need delivery.
func (in AdvanceIncidentPageStepInput) Classify(cur *v1.IncidentPage, lastOperationID string) (AdvanceIncidentPageStepResult, error) {
	res := AdvanceIncidentPageStepResult{Page: cur}
	if cur.Status == "ACKNOWLEDGED" || cur.Status == "RESOLVED" {
		res.AlreadyTerminal = true
		return res, nil
	}
	if in.OperationID != "" && in.OperationID == lastOperationID {
		res.Duplicate = true
		res.AlreadyTerminal = cur.Status == "EXHAUSTED"
		return res, nil
	}
	same := in.CycleIndex == cur.CurrentCycle && in.NextStep == cur.CurrentStep
	if cur.Status != "TRIGGERED" || in.OperationID == "" || (in.Exhausted && !same) ||
		(!in.Exhausted && (in.CycleIndex < cur.CurrentCycle || (in.CycleIndex == cur.CurrentCycle && in.NextStep <= cur.CurrentStep))) {
		return res, ErrStaleEscalationStep
	}
	return res, nil
}

func (s *Store) AdvanceIncidentPageStepCAS(ctx context.Context, sess SessionContext, in AdvanceIncidentPageStepInput) (*AdvanceIncidentPageStepResult, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, in.AuditIn)
	if err != nil {
		return nil, err
	}
	if in.CycleIndex < 0 {
		in.CycleIndex = 0
	}
	opID := strings.TrimSpace(in.OperationID)

	var res AdvanceIncidentPageStepResult
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		snap, qErr := scanIncidentPageSnapshotFromScanner(tx.QueryRow(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, in.TenantID, in.PageID))
		if qErr != nil {
			return qErr
		}
		cur := snap.Page
		res, qErr = in.Classify(cur, snap.LastOperationID)
		if qErr != nil || res.Duplicate || res.AlreadyTerminal {
			return qErr
		}
		targetStatus := "TRIGGERED"
		if in.Exhausted {
			targetStatus = "EXHAUSTED"
		}
		targetCycle, targetStep, targetResp := in.CycleIndex, in.NextStep, in.NextResponderID
		targetDeliv := "SKIPPED"
		if in.Notification != nil {
			targetDeliv = "SAVED_QUEUED"
		}

		var updAt time.Time
		uErr := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = $3,
			       current_cycle = $4,
			       current_step = $5,
			       current_responder_pseudonym_id = $6::UUID,
			       delivery_status = $7,
			       last_operation_id = $8,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND status = 'TRIGGERED'
			   AND current_cycle = $9
			   AND current_step = $10
			 RETURNING updated_at
		`, in.TenantID, in.PageID, targetStatus, targetCycle, targetStep, nullableUUID(targetResp), normalizeDeliveryStatus(targetDeliv), opID, cur.CurrentCycle, cur.CurrentStep).Scan(&updAt)
		if errors.Is(uErr, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		if uErr != nil {
			return uErr
		}

		cur.Status = targetStatus
		cur.CurrentCycle = targetCycle
		cur.CurrentStep = targetStep
		cur.CurrentResponderPseudonymId = targetResp
		cur.DeliveryStatus = normalizeDeliveryStatus(targetDeliv)
		cur.UpdatedAt = timestamppb.New(updAt)
		res.Page = cur

		if in.Notification != nil {
			nCopy := *in.Notification
			nCopy.TenantID, nCopy.PageID, nCopy.PageStatus = in.TenantID, in.PageID, targetStatus
			nCopy.CycleIndex, nCopy.StepNumber, nCopy.OperationID = targetCycle, targetStep, opID
			if err := insertOnCallNotificationTx(ctx, tx, nCopy); err != nil {
				return err
			}
		}
		if preAudit != nil {
			if _, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit); aErr != nil {
				return aErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &res, nil
}

// AutoResolveIncidentPagesForTargetTx resolves active (`TRIGGERED`/`ACKNOWLEDGED`) pages inside
// an existing caller transaction so work-item resolution and page resolution commit atomically (`B33`).
func AutoResolveIncidentPagesForTargetTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, workItemID, alarmID, actorPseudonymID string,
	buildSignalJSON func(pageID, wfID string) []byte,
) ([]*v1.IncidentPage, error) {
	cleanWI := strings.TrimSpace(workItemID)
	cleanAL := strings.TrimSpace(alarmID)
	if !id.IsUUID(cleanWI) {
		cleanWI = ""
	}
	if !id.IsUUID(cleanAL) {
		cleanAL = ""
	}
	if cleanWI == "" && cleanAL == "" {
		return nil, nil
	}

	rows, qErr := tx.Query(ctx, `
		SELECT `+incidentPageSelectCols+`
		  FROM public.incident_pages
		 WHERE tenant_id = $1::UUID
		   AND status IN ('TRIGGERED', 'ACKNOWLEDGED', 'EXHAUSTED')
		   AND (
		       ($2::TEXT <> '' AND work_item_id = NULLIF($2::TEXT, '')::UUID)
		       OR ($3::TEXT <> '' AND alarm_id = NULLIF($3::TEXT, '')::UUID)
		   )
		 FOR UPDATE
	`, tenantID, cleanWI, cleanAL)
	if qErr != nil {
		return nil, qErr
	}
	var active []*v1.IncidentPage
	for rows.Next() {
		pg, sErr := scanIncidentPageFromScanner(rows)
		if sErr != nil {
			rows.Close()
			return nil, sErr
		}
		active = append(active, pg)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	now := time.Now().UTC()
	var resolvedPages []*v1.IncidentPage
	for _, cur := range active {
		var ackAt, resAt, updAt time.Time
		if err := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = 'RESOLVED', delivery_status='SKIPPED', last_operation_id=NULL,
			       acknowledged_by_pseudonym_id = COALESCE(acknowledged_by_pseudonym_id, $3::UUID),
			       acknowledged_at = COALESCE(acknowledged_at, $4),
			       resolved_at = COALESCE(resolved_at, $4),
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING acknowledged_at, resolved_at, updated_at
		`, tenantID, cur.Id, nullableUUID(actorPseudonymID), now).Scan(&ackAt, &resAt, &updAt); err != nil {
			return nil, err
		}
		cur.Status = "RESOLVED"
		cur.DeliveryStatus = "SKIPPED"
		if cur.AcknowledgedByPseudonymId == "" {
			cur.AcknowledgedByPseudonymId = actorPseudonymID
		}
		cur.AcknowledgedAt = timestamppb.New(ackAt)
		cur.ResolvedAt = timestamppb.New(resAt)
		cur.UpdatedAt = timestamppb.New(updAt)
		resolvedPages = append(resolvedPages, cur)

		if buildSignalJSON != nil && strings.TrimSpace(cur.TemporalWorkflowId) != "" {
			sigPayload := buildSignalJSON(cur.Id, strings.TrimSpace(cur.TemporalWorkflowId))
			if len(sigPayload) > 0 {
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      strings.TrimSpace(cur.TemporalWorkflowId),
					EntityVersion: 1,
					Operation:     "signal_workflow",
					PayloadJSON:   sigPayload,
					CEType:        "io.openmsp.v1.temporal.signal_workflow",
				}); wErr != nil {
					return nil, wErr
				}
			}
		}
	}
	return resolvedPages, nil
}

// AutoResolveIncidentPagesForTarget resolves any active (`TRIGGERED`/`ACKNOWLEDGED`) pages linked
// to a resolved/closed WorkItem or cleared Alarm and emits durable `signal_oncall_ack` WAL events (`M5-P2-03`).
func (s *Store) AutoResolveIncidentPagesForTarget(
	ctx context.Context,
	sess SessionContext,
	tenantID, workItemID, alarmID, actorPseudonymID string,
	buildSignalJSON func(pageID, wfID string) []byte,
) ([]*v1.IncidentPage, error) {
	var resolvedPages []*v1.IncidentPage
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var txErr error
		resolvedPages, txErr = AutoResolveIncidentPagesForTargetTx(ctx, tx, tenantID, workItemID, alarmID, actorPseudonymID, buildSignalJSON)
		return txErr
	})
	return resolvedPages, err
}

func (s *Store) CountActiveIncidentPagesGlobal(ctx context.Context, sess SessionContext) (int64, error) {
	var cnt int64
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COUNT(*)
			  FROM public.incident_pages p
			  JOIN public.tenants t ON t.id = p.tenant_id
			 WHERE p.status IN ('TRIGGERED', 'ACKNOWLEDGED')
			   AND t.status = 'active'
		`).Scan(&cnt)
	})
	return cnt, err
}

// GetIncidentPageWithSnapshot fetches an incident page together with its pinned policy step snapshot (`K27`).
func (s *Store) GetIncidentPageWithSnapshot(ctx context.Context, sess SessionContext, tenantID, pageID string) (*IncidentPageWithSnapshot, error) {
	var out *IncidentPageWithSnapshot
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		snap, sErr := scanIncidentPageSnapshotFromScanner(tx.QueryRow(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND id = $2::UUID
		`, strings.TrimSpace(tenantID), strings.TrimSpace(pageID)))
		if sErr != nil {
			return sErr
		}
		out = snap
		return nil
	})
	return out, err
}

func (s *Store) GetIncidentPage(ctx context.Context, sess SessionContext, tenantID, pageID string) (*v1.IncidentPage, error) {
	pages, err := s.listIncidentPagesInternal(ctx, sess, tenantID, "", pageID)
	if err != nil {
		return nil, err
	}
	if len(pages) == 0 {
		return nil, pgx.ErrNoRows
	}
	return pages[0], nil
}

func (s *Store) ListIncidentPages(ctx context.Context, sess SessionContext, tenantID, statusFilter string) ([]*v1.IncidentPage, error) {
	return s.listIncidentPagesInternal(ctx, sess, tenantID, statusFilter, "")
}

func (s *Store) listIncidentPagesInternal(ctx context.Context, sess SessionContext, tenantID, statusFilter, pageID string) ([]*v1.IncidentPage, error) {
	var out []*v1.IncidentPage
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR status = UPPER($2::TEXT))
			   AND ($3::TEXT = '' OR id = NULLIF($3::TEXT, '')::UUID)
			 ORDER BY triggered_at DESC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(statusFilter), strings.TrimSpace(pageID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			pg, sErr := scanIncidentPageFromScanner(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, pg)
		}
		return rows.Err()
	})
	return out, err
}

type PrometheusFleetMetrics struct {
	TenantCount       int
	WorkItemCount     int
	AlarmCount        int
	ApprovalCount     int
	ActiveSLABreaches int
	WORMUnanchored    int64
	WALLagBytes       uint64
	SlotPresent       bool
	SlotName          string
}

// ReadPrometheusFleetMetrics computes all fleet-wide `:9090/metrics` gauges via `O(1)` SQL
// aggregate queries against real tables (`signals_alarms`, `app.get_audit_head_seq(t_id)`,
// `audit_merkle_anchors`) and slot-scoped logical WAL lag (`D15`, `D25`).
func (s *Store) ReadPrometheusFleetMetrics(ctx context.Context, providerID string) (PrometheusFleetMetrics, error) {
	return s.ReadPrometheusFleetMetricsForSlot(ctx, providerID, drivers.DefaultWALSlot)
}

// ReadPrometheusFleetMetricsForSlot computes fleet gauges and inspects logical replication lag
// scoped strictly to `(slot_name, current_database())`, exposing `SlotPresent` and propagating
// SQL errors instead of silently swallowing them (`D15`, `D25`).
func (s *Store) ReadPrometheusFleetMetricsForSlot(ctx context.Context, providerID, slotName string) (PrometheusFleetMetrics, error) {
	cleanSlot := strings.TrimSpace(slotName)
	if cleanSlot == "" {
		cleanSlot = drivers.DefaultWALSlot
	}
	m := PrometheusFleetMetrics{SlotName: cleanSlot}
	tenants, err := s.ListTenants(ctx, SessionContext{
		ScopeMode:  "system_projector",
		ProviderID: providerID,
	})
	if err != nil {
		return m, err
	}
	authIDs := make([]string, 0, len(tenants))
	for _, t := range tenants {
		if t != nil && t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
			authIDs = append(authIDs, t.Id)
		}
	}
	m.TenantCount = len(authIDs)

	sysSess := SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          providerID,
		AuthorizedTenantIDs: authIDs,
	}
	err = s.WithTxOptions(ctx, sysSess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if len(authIDs) > 0 {
			if qErr := tx.QueryRow(ctx, `
				SELECT
					(SELECT COUNT(*)::INT FROM public.work_items WHERE tenant_id = ANY($1::UUID[])),
					(SELECT COUNT(DISTINCT wi.id)::INT
					   FROM public.work_items wi
					   JOIN public.work_item_sla_timers tm
					     ON tm.tenant_id = wi.tenant_id AND tm.work_item_id = wi.id
					  WHERE wi.tenant_id = ANY($1::UUID[])
					    AND wi.lifecycle_state NOT IN ('resolved', 'closed', 'cancelled', 'completed', 'rejected', 'aborted', 'compensation_failed')
					    AND tm.breached = true),
					(SELECT COUNT(*)::INT FROM public.signals_alarms WHERE tenant_id = ANY($1::UUID[])),
					(SELECT COUNT(*)::INT FROM public.approval_requests WHERE tenant_id = ANY($1::UUID[])),
					(SELECT COALESCE(SUM(GREATEST(0::BIGINT, app.get_audit_head_seq(t_id) - COALESCE(a.max_to_seq, 0::BIGINT))), 0::BIGINT)
					   FROM unnest($1::UUID[]) AS t_id
					   LEFT JOIN (
					        SELECT tenant_id, MAX(to_seq) AS max_to_seq
					          FROM public.audit_merkle_anchors
					         WHERE tenant_id = ANY($1::UUID[])
					           AND upper(seal_status) = 'SEALED'
					         GROUP BY tenant_id
					   ) a ON a.tenant_id = t_id)
			`, authIDs).Scan(&m.WorkItemCount, &m.ActiveSLABreaches, &m.AlarmCount, &m.ApprovalCount, &m.WORMUnanchored); qErr != nil {
				return fmt.Errorf("read fleet aggregate metrics: %w", qErr)
			}
		}

		// Filter strictly by configured logical slot name AND current database (`D25`),
		// reporting both slot presence (`SlotPresent`) and any read failure.
		var lagSigned int64
		if lErr := tx.QueryRow(ctx, `
			SELECT COUNT(*) > 0,
			       COALESCE(MAX(GREATEST(0::BIGINT, pg_wal_lsn_diff(pg_current_wal_lsn(), COALESCE(confirmed_flush_lsn, restart_lsn, pg_current_wal_lsn()))::BIGINT)), 0::BIGINT)
			  FROM pg_replication_slots
			 WHERE slot_type = 'logical'
			   AND slot_name = $1
			   AND database = current_database()
		`, cleanSlot).Scan(&m.SlotPresent, &lagSigned); lErr != nil {
			return fmt.Errorf("read wal replication slot %q lag: %w", cleanSlot, lErr)
		}
		if lagSigned > 0 {
			m.WALLagBytes = uint64(lagSigned)
		}
		return nil
	})
	return m, err
}
