package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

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

func (s *Store) CreateApprovalRequest(ctx context.Context, sess SessionContext, apr *v1.ApprovalRequestSummary, auditIn *AuditAppendInput) (*audit.Entry, error) {
	if apr.Id == "" || !id.IsUUID(apr.Id) {
		apr.Id = id.NewV7()
	}
	if !id.IsUUID(apr.RequesterPseudonymId) {
		apr.RequesterPseudonymId = id.CanonicalOrV5("actor", apr.RequesterPseudonymId)
	}
	sqlSubjectKind := ToSQLApprovalSubjectKind(apr.SubjectKind)
	if apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign() {
		sqlSubjectKind = "jit_msp_peer"
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, err
	}
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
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
		// RPC keys are scoped to actor and method in the command ledger.
		// The approval row must never reuse another actor's operation.
		idempotencyKey := "approval-" + apr.Id
		var createdAt time.Time
		err := tx.QueryRow(ctx, `
			INSERT INTO public.approval_requests (
				id, tenant_id, subject_kind, work_item_id, agent_execution_id,
				requester_pseudonym_id, mcp_tool_name, connector_binding_id, expected_target_precondition_revision,
				current_payload, current_payload_jcs_sha256,
				target_resource_uris, required_cfs_quorum_uris, require_client_prod_cosign,
				fallback_spicedb_object, blast_radius_report, opa_decision_trace,
				status, idempotency_key, expires_at, connector_binding_version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5,
				$6::UUID, $7, $8, $9,
				$10::JSONB, $11,
				$12, $13, $14,
				$15, $16::JSONB, $17::JSONB,
				'pending', $18, $19, $20
			)
			RETURNING id::TEXT, created_at, version
		`,
			apr.Id, apr.TenantId, sqlSubjectKind, nullableUUID(apr.WorkItemId), nullableUUID(apr.AgentExecutionId),
			apr.RequesterPseudonymId, nullableString(apr.McpToolName),
			nullableUUID(apr.ConnectorBindingId), nullableString(apr.ExpectedTargetPreconditionRevision),
			jsonOrEmptyObject(apr.CurrentPayloadJson), apr.CurrentPayloadJcsSha256,
			targetURIs, reqCFS, requireClient,
			fallbackRel, jsonOrEmptyObject(apr.BlastRadiusReportJson), jsonOrEmptyObject(apr.OpaDecisionTraceJson),
			idempotencyKey, expiresAt, apr.ConnectorBindingVersion,
		).Scan(&apr.Id, &createdAt, &apr.Version)
		if err != nil {
			return err
		}
		if apr.AgentExecutionId != "" {
			if err := UpdateAgentExecutionStatusTx(ctx, tx, apr.TenantId, apr.AgentExecutionId, "AWAITING_HUMAN_APPROVAL", nil); err != nil {
				return err
			}
		}
		apr.CreatedAt = timestamppb.New(createdAt)
		apr.ExpiresAt = timestamppb.New(expiresAt)
		if apr.Status == "" {
			apr.Status = "PENDING"
		}

		if err := emitApprovalTx(ctx, tx, apr, "created", "upsert"); err != nil {
			return err
		}
		if preAudit != nil {
			entry, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &entry
		}
		return nil
	})
	return sealed, err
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
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, apr := range items {
		execution.UpdateQuorum(apr)
	}
	return nil
}

func scanApprovalBaseRow(scan func(dest ...any) error) (*v1.ApprovalRequestSummary, error) {
	var (
		apr                             v1.ApprovalRequestSummary
		sqlKind, fallbackRel, statusStr string
		reqCFS                          []string
		requireClient                   bool
		expiresAt, createdAt            time.Time
		resolvedAt                      *time.Time
	)
	if err := scan(
		&apr.Id, &apr.TenantId, &sqlKind, &apr.WorkItemId, &apr.AgentExecutionId,
		&apr.RequesterPseudonymId, &apr.McpToolName, &apr.ConnectorBindingId, &apr.ConnectorBindingVersion, &apr.ExpectedTargetPreconditionRevision,
		&apr.CurrentPayloadJson, &apr.CurrentPayloadJcsSha256,
		&apr.TargetResourceUris, &reqCFS, &requireClient, &fallbackRel,
		&apr.BlastRadiusReportJson, &apr.OpaDecisionTraceJson, &statusStr,
		&expiresAt, &createdAt, &resolvedAt, &apr.LastModifierPseudonymId, &apr.ModifierPseudonymIds, &apr.Version,
	); err != nil {
		return nil, err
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
	return &apr, nil
}

const approvalSelectCols = `
	id::TEXT, tenant_id::TEXT, subject_kind, COALESCE(work_item_id::TEXT, ''), COALESCE(agent_execution_id::TEXT, ''),
	requester_pseudonym_id::TEXT, COALESCE(mcp_tool_name, ''), COALESCE(connector_binding_id::TEXT, ''), connector_binding_version, COALESCE(expected_target_precondition_revision, ''),
	current_payload::TEXT, current_payload_jcs_sha256,
	target_resource_uris, required_cfs_quorum_uris, require_client_prod_cosign, fallback_spicedb_object,
	blast_radius_report::TEXT, opa_decision_trace::TEXT, status,
	expires_at, created_at, resolved_at, COALESCE(last_modifier_pseudonym_id::TEXT, ''),
	ARRAY(SELECT u::TEXT FROM unnest(modifier_pseudonym_ids) AS u), version
`

func (s *Store) GetApprovalRequest(ctx context.Context, sess SessionContext, tenantID, approvalID string) (*v1.ApprovalRequestSummary, error) {
	var out *v1.ApprovalRequestSummary
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+approvalSelectCols+` FROM public.approval_requests WHERE tenant_id=$1 AND id=$2`, tenantID, approvalID)
		apr, err := scanApprovalBaseRow(row.Scan)
		if err != nil {
			return err
		}
		out = apr
		return hydrateApprovalDecisionsTx(ctx, tx, []*v1.ApprovalRequestSummary{apr})
	})
	return out, err
}

type ApprovalList struct {
	// A peer may review temporary access without access to operational data.
	Operational, PeerOnly []string
	ReviewActor           string
	Status                string
	Offset, Limit         int
}

func (s *Store) ListApprovalRequests(ctx context.Context, sess SessionContext, q ApprovalList) ([]*v1.ApprovalRequestSummary, int64, error) {
	var items []*v1.ApprovalRequestSummary
	var total int64
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		const filter = ` FROM public.approval_requests
			WHERE ($1::text='' OR status=$1)
				AND ($1<>'pending' OR expires_at > now())
				AND (tenant_id=ANY($2::uuid[]) OR
					(tenant_id=ANY($3::uuid[]) AND subject_kind='jit_msp_peer' AND NOT require_client_prod_cosign
                        AND EXISTS (SELECT FROM public.tenants t WHERE t.id=approval_requests.tenant_id AND t.status='active')))
				AND ($4::uuid IS NULL OR requester_pseudonym_id<>$4)`
		args := []any{strings.ToLower(q.Status), q.Operational, q.PeerOnly, nullableUUID(q.ReviewActor)}
		query := `SELECT ` + approvalSelectCols + filter + ` ORDER BY created_at DESC,id DESC`
		if q.Limit > 0 {
			if err := tx.QueryRow(ctx, `SELECT count(*)`+filter, args...).Scan(&total); err != nil {
				return err
			}
			query += ` LIMIT $5 OFFSET $6`
			args = append(args, q.Limit, q.Offset)
		}
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		items, err = readApprovalsTx(ctx, tx, rows)
		if q.Limit == 0 {
			total = int64(len(items))
		}
		return err
	})
	return items, total, err
}

func readApprovalsTx(ctx context.Context, tx pgx.Tx, rows pgx.Rows) ([]*v1.ApprovalRequestSummary, error) {
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.ApprovalRequestSummary, error) {
		return scanApprovalBaseRow(row.Scan)
	})
	if err != nil {
		return nil, err
	}
	return items, hydrateApprovalDecisionsTx(ctx, tx, items)
}

func emitApprovalTx(ctx context.Context, tx pgx.Tx, apr *v1.ApprovalRequestSummary, event, operation string) error {
	_, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID: apr.TenantId, NATSSubject: fmt.Sprintf("openmsp.%s.approvals", apr.TenantId),
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, EntityType: "approval_request", EntityID: apr.Id, EntityVersion: apr.Version,
		Operation: operation, PayloadJSON: MarshalProtoWALPayload(apr), CEType: "io.openmsp.v1.approval." + event,
	})
	return err
}

func expireExecutionApprovalsTx(ctx context.Context, tx pgx.Tx, tenant, execution string) error {
	rows, err := tx.Query(ctx, `UPDATE public.approval_requests
		SET status='expired',resolved_at=now(),version=version+1
		WHERE tenant_id=$1 AND agent_execution_id=$2 AND status='pending'
		RETURNING `+approvalSelectCols, tenant, execution)
	if err != nil {
		return err
	}
	items, err := readApprovalsTx(ctx, tx, rows)
	if err != nil {
		return err
	}
	for _, apr := range items {
		if err := emitApprovalTx(ctx, tx, apr, "expired", "state_change"); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ModifyApprovalPayload(ctx context.Context, sess SessionContext, tenantID, approvalID, modifierPseudonymID, reviewedSHA string, edit execution.Amendment, auditIn *AuditAppendInput) (*v1.ApprovalRequestSummary, *audit.Entry, error) {
	if !id.IsUUID(modifierPseudonymID) {
		modifierPseudonymID = id.CanonicalOrV5("actor", modifierPseudonymID)
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	var updated *v1.ApprovalRequestSummary
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE public.approval_requests
			   SET version=version+1, current_payload = $3::JSONB,
			       current_payload_jcs_sha256 = $4,
			       last_modifier_pseudonym_id = $5::UUID,
			       blast_radius_report = $6::JSONB, opa_decision_trace = $7::JSONB
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND status = 'pending'
			   AND current_payload_jcs_sha256 = $8 AND current_payload_jcs_sha256<>$4 AND expires_at > clock_timestamp()
			   AND subject_kind = 'agent_mcp_action'
		`, tenantID, approvalID, []byte(edit.Payload), edit.Digest, modifierPseudonymID, jsonOrEmptyObject(edit.BlastRadius), jsonOrEmptyObject(edit.Decision), reviewedSHA)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("approval changed, expired or cannot be edited, review the latest request")
		}
		row := tx.QueryRow(ctx, `SELECT `+approvalSelectCols+` FROM public.approval_requests WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, approvalID)
		apr, sErr := scanApprovalBaseRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		updated = apr
		if err := emitApprovalTx(ctx, tx, updated, "modified", "upsert"); err != nil {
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
	return updated, sealed, err
}

func (s *Store) CastApprovalDecisionAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, approvalID, approverID, requesterID, expectedJCSSHA256 string,
	isClientRole, approved bool,
	satisfiedCFSURIs []string,
	reason string,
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
		apr, sErr := scanApprovalBaseRow(row.Scan)
		if sErr != nil {
			return sErr
		}
		if err := hydrateApprovalDecisionsTx(ctx, tx, []*v1.ApprovalRequestSummary{apr}); err != nil {
			return err
		}

		newStatus := "pending"
		if !approved {
			newStatus = "rejected"
		} else if execution.UpdateQuorum(apr) {
			newStatus = "approved"
		}

		var resolvedAt *time.Time
		if err := tx.QueryRow(ctx, `
			UPDATE public.approval_requests
			   SET status = $3, version=version+1,
			       resolved_at = CASE WHEN $3='pending' THEN NULL ELSE now() END
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND status='pending'
			   AND current_payload_jcs_sha256=$4 AND expires_at>clock_timestamp()
			 RETURNING resolved_at, version
		`, tenantID, approvalID, newStatus, expectedJCSSHA256).Scan(&resolvedAt, &apr.Version); err != nil {
			return err
		}
		apr.Status = strings.ToUpper(newStatus)
		if resolvedAt != nil {
			apr.ResolvedAt = timestamppb.New(*resolvedAt)
		}
		quorumSatisfied = newStatus == "approved"
		updated = apr

		if err := emitApprovalTx(ctx, tx, updated, "decided", "state_change"); err != nil {
			return err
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

// GetActionApprovalDecision waits for any vote already updating this row.
// An unlocked snapshot at the deadline could incorrectly expire an approved action.
func (s *Store) GetActionApprovalDecision(ctx context.Context, sess SessionContext, req *v1.GetActionApprovalDecisionRequest) (*v1.GetActionApprovalDecisionResponse, error) {
	var result *v1.GetActionApprovalDecisionResponse
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var status, payload, edgeID string
		var expires, now time.Time
		err := tx.QueryRow(ctx, `
            SELECT status, current_payload::text, COALESCE(dispatched_edge_task_id,''),expires_at,clock_timestamp()
              FROM public.approval_requests
             WHERE tenant_id=$1 AND id=$2 AND subject_kind='agent_mcp_action'
               AND agent_execution_id=$3 AND work_item_id IS NOT DISTINCT FROM NULLIF($4::text,'')::uuid
               FOR SHARE`, req.TenantId, req.ApprovalRequestId, req.AgentExecutionId, req.WorkItemId).Scan(&status, &payload, &edgeID, &expires, &now)
		if err != nil {
			return err
		}
		result, err = execution.ActionDecision(strings.ToUpper(status), payload, edgeID, expires, now)
		if err != nil || result.Outcome != v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_REJECTED {
			return err
		}
		// Query after taking the lock so we also see a just-committed rejection.
		return tx.QueryRow(ctx, `
            SELECT COALESCE(decision_reason,'')
              FROM public.approval_decisions
             WHERE tenant_id=$1 AND approval_request_id=$2 AND NOT approved
             ORDER BY decided_at DESC LIMIT 1`, req.TenantId, req.ApprovalRequestId).Scan(&result.DecisionReason)
	})
	return result, err
}
