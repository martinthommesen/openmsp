package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) authorizeSpiceDBApprovalVote(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	apr *v1.ApprovalRequestSummary,
	sharedInfraEscalation bool,
	isEligibleClient bool,
	now time.Time,
) ([]string, error) {
	// The in-memory role model has no peer relation graph. A persistent
	// deployment must also verify peer membership for cross-tenant reviews.
	if s.State.Drivers.Authz != drivers.AuthzSpiceDB && (s.State.PGStore == nil || !peerJIT(apr)) {
		return append([]string(nil), apr.GetQuorum().GetAllProductionCfsUris()...), nil
	}
	if s.State.Authz == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
	}
	provID, _ := s.State.ProviderIDs()

	if apr.SubjectKind == "JIT_BREAK_GLASS" {
		perm := "approve_jit_msp_peer"
		if apr.GetQuorum().GetRequireClientProdCosign() {
			perm = "approve_jit_customer_lockbox"
		}
		allowed, zed, err := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   tenantID,
			Permission:   perm,
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("SpiceDB denied %s on tenant %q", perm, tenantID))
		}
		return nil, nil
	}

	if sharedInfraEscalation && !isEligibleClient {
		allowed, zed, err := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg,
			ResourceID:   provID,
			Permission:   "approve_shared_infra_escalation",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("SpiceDB denied provider_org#approve_shared_infra_escalation"))
		}
	}

	tenantPerm := "approve_tier2_remediation"
	cfsPerm := "approve_production_mutation"
	if isEligibleClient {
		tenantPerm = "approve_client_only_remediation"
		cfsPerm = "approve_client_production_signoff"
	}

	var satisfied []string
	allProd := apr.GetQuorum().GetAllProductionCfsUris()
	if len(allProd) > 0 {
		for _, cfsURI := range allProd {
			cfsObj := authz.SafeObjectID("cfs:"+tenantID, cfsURI)
			okCFS, zed, cErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
				ResourceType: authz.TypeCustomerFacingService,
				ResourceID:   cfsObj,
				Permission:   cfsPerm,
				SubjectType:  authz.TypeUser,
				SubjectID:    caller.SubjectID,
				Consistency:  authz.ConsistencyFullyConsistent,
				Now:          now,
			})
			if cErr != nil {
				return nil, connect.NewError(connect.CodeUnavailable, cErr)
			}
			s.State.RecordZedToken(zed)
			if okCFS {
				satisfied = append(satisfied, cfsURI)
			}
		}
	}

	if len(satisfied) == 0 {
		allowed, zed, tErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   tenantID,
			Permission:   tenantPerm,
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if tErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, tErr)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("SpiceDB denied %s on tenant %q", tenantPerm, tenantID))
		}
		satisfied = append([]string(nil), allProd...)
	}
	return satisfied, nil
}

// parseApprovalAmendment enforces W01: amend requests (`amend_only=true` or non-nil
// `modified_payload_json`) MUST carry a non-blank, valid JSON payload whose canonical JCS
// digest differs from the current revision and MUST NEVER fall through to record a vote.
func parseApprovalAmendment(msg *v1.DecideApprovalRequestRequest, currentJCS string) (isAmend bool, canonicalNew []byte, newJCS string, err error) {
	if !msg.AmendOnly && msg.ModifiedPayloadJson == nil {
		return false, nil, "", nil
	}
	if msg.ModifiedPayloadJson == nil || strings.TrimSpace(*msg.ModifiedPayloadJson) == "" {
		return true, nil, "", connect.NewError(connect.CodeInvalidArgument, errors.New("modified_payload_json cannot be empty or whitespace when amending an approval payload"))
	}
	canonicalNew, newJCS, jcsErr := audit.CanonicalizeJCS(json.RawMessage(strings.TrimSpace(*msg.ModifiedPayloadJson)))
	if jcsErr != nil {
		return true, nil, "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid modified_payload_json: %w", jcsErr))
	}
	if newJCS == currentJCS {
		return true, nil, "", connect.NewError(connect.CodeInvalidArgument, errors.New("modified_payload_json does not change the canonical payload"))
	}
	return true, canonicalNew, newJCS, nil
}

// A decision is prepared against a snapshot. A proposal edit invalidates
// earlier votes. Rejections stay available when a connector or policy changes.
type approvalChoice struct {
	caller    CallerPrincipal
	request   *v1.DecideApprovalRequestRequest
	proposal  *v1.ApprovalRequestSummary
	execution *v1.AgentExecution
	edit      *execution.Amendment
	binding   *v1.ConnectorBinding
	client    bool
	services  []string
}

func (s *ControlPlaneServer) DecideApprovalRequest(ctx context.Context, req *connect.Request[v1.DecideApprovalRequestRequest]) (*connect.Response[v1.DecideApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	msg := req.Msg
	if strings.TrimSpace(msg.ExpectedPayloadJcsSha256) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_payload_jcs_sha256 from the reviewed proposal is required"))
	}
	tenant := s.State.ResolveTenantIDContext(ctx, msg.TenantId)
	return runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.IntelligenceServiceDecideApprovalRequestProcedure, msg.IdempotencyKey, msg, func(ctx context.Context) (*v1.DecideApprovalRequestResponse, error) {
		choice, err := s.prepareApprovalChoice(ctx, caller, tenant, msg)
		if err != nil {
			return nil, err
		}
		if s.State.PGStore != nil {
			return s.commitApprovalPostgres(ctx, choice)
		}
		return s.commitApprovalMemory(ctx, choice)
	})
}

func (s *ControlPlaneServer) approvalForDecision(ctx context.Context, sess postgres.SessionContext, approvalID string) (*v1.ApprovalRequestSummary, error) {
	if db := s.State.PGStore; db != nil {
		apr, err := db.GetApprovalRequest(ctx, sess, sess.WriteTenantID, approvalID)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return apr, nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	apr := s.State.approvals[approvalID]
	if apr == nil || apr.TenantId != sess.WriteTenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}
	now := time.Now().UTC()
	if apr.Status == "PENDING" && apr.ExpiresAt != nil && !now.Before(apr.ExpiresAt.AsTime()) {
		apr.Status = "EXPIRED"
		apr.ResolvedAt = timestamppb.New(now)
		s.State.emitApprovalLocked(apr)
	}
	return proto.Clone(apr).(*v1.ApprovalRequestSummary), nil
}

func (s *ControlPlaneServer) prepareApprovalChoice(ctx context.Context, caller CallerPrincipal, tenant string, msg *v1.DecideApprovalRequestRequest) (*approvalChoice, error) {
	prov, _ := s.State.ProviderIDs()
	sysSess := postgres.SessionContext{
		ScopeMode: "system_projector", ProviderID: prov,
		AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant,
	}
	apr, err := s.approvalForDecision(ctx, sysSess, msg.ApprovalRequestId)
	if err != nil {
		return nil, err
	}
	if apr == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}
	if !caller.IsMSP() || !peerJIT(apr) {
		if err := s.State.CheckPermissionContext(ctx, caller, tenant, PermReadOperational, true); err != nil {
			return nil, err
		}
	}
	shared := apr.GetQuorum().GetFallbackSpicedbRelation() == "provider_org#approve_shared_infra_escalation"
	client := caller.CanApproveClientQuorum() && caller.BoundTenantID == tenant
	if !caller.CanApproveMSPQuorum(shared) && !client {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not eligible to approve this quorum", caller.Role))
	}
	if apr.SubjectKind == "JIT_BREAK_GLASS" && apr.GetQuorum().GetRequireClientProdCosign() != client {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("temporary access requires the designated approver role"))
	}
	now := time.Now().UTC()
	if apr.Status != "PENDING" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("approval request is already %s", apr.Status))
	}
	if apr.ExpiresAt == nil || !now.Before(apr.ExpiresAt.AsTime()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval request has expired"))
	}
	if msg.ExpectedPayloadJcsSha256 != apr.CurrentPayloadJcsSha256 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the proposal changed, review the current payload"))
	}
	services, err := s.authorizeSpiceDBApprovalVote(ctx, caller, tenant, apr, shared, client, now)
	if err != nil {
		return nil, err
	}
	choice := &approvalChoice{caller: caller, request: msg, proposal: apr, client: client, services: services}
	amend, canonicalNew, newJCS, err := parseApprovalAmendment(msg, apr.CurrentPayloadJcsSha256)
	if err != nil {
		return nil, err
	}
	if amend {
		if apr.SubjectKind != "AGENT_MCP_ACTION" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("only proposed tool actions can be edited"))
		}
		if !caller.IsMSP() && caller.Role != "client_admin" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or client administrators may edit proposals"))
		}
		choice.edit = &execution.Amendment{Payload: string(canonicalNew), Digest: newJCS}
	} else if err := validateIndependentVote(apr, caller.SubjectID); err != nil {
		return nil, err
	}
	if apr.SubjectKind == "JIT_BREAK_GLASS" {
		return choice, nil
	}
	if apr.SubjectKind != "AGENT_MCP_ACTION" || apr.AgentExecutionId == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval requires a linked agent action"))
	}
	ex, err := s.State.currentExecution(ctx, sysSess, apr.AgentExecutionId)
	if err != nil {
		return nil, err
	}
	choice.execution = ex
	if ex.WorkItemId != apr.WorkItemId {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("work item does not match the agent execution"))
	}
	if amend || msg.Approved {
		if err := s.reassessApproval(ctx, choice, now); err != nil {
			return nil, err
		}
	}
	return choice, nil
}

func validateIndependentVote(apr *v1.ApprovalRequestSummary, subject string) error {
	if apr.GetQuorum().GetEnforceFourEyes() {
		if subject == id.CanonicalOrV5("actor", apr.RequesterPseudonymId) {
			return connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: requester cannot self-approve"))
		}
		for _, editor := range apr.ModifierPseudonymIds {
			if subject == id.CanonicalOrV5("actor", editor) {
				return connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: payload modifier cannot approve their own edit"))
			}
		}
	}
	for _, d := range apr.Decisions {
		if id.CanonicalOrV5("actor", d.ApproverPseudonymId) == subject && d.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
			return connect.NewError(connect.CodeAlreadyExists, errors.New("approver has already voted on this payload revision"))
		}
	}
	return nil
}

func (c *approvalChoice) auditDetails() (string, string, map[string]any) {
	target := "openmsp://approval/" + c.proposal.Id
	if c.edit != nil {
		return "approval.payload_modified", target, map[string]any{
			"previous_jcs_sha256": c.proposal.CurrentPayloadJcsSha256,
			"new_jcs_sha256":      c.edit.Digest,
			"modifier":            c.caller.SubjectID,
		}
	}
	return "approval.decided", target, map[string]any{
		"approved":   c.request.Approved,
		"jcs_sha256": c.proposal.CurrentPayloadJcsSha256,
	}
}

func (s *ControlPlaneServer) commitApprovalMemory(ctx context.Context, c *approvalChoice) (*v1.DecideApprovalRequestResponse, error) {
	state := s.State
	state.mu.Lock()
	defer state.mu.Unlock()
	apr := state.approvals[c.proposal.Id]
	now := time.Now().UTC()
	if apr == nil || apr.Status != "PENDING" || apr.TenantId != c.proposal.TenantId || apr.CurrentPayloadJcsSha256 != c.proposal.CurrentPayloadJcsSha256 || apr.ExpiresAt == nil || !now.Before(apr.ExpiresAt.AsTime()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval changed or expired, review the latest request"))
	}
	if c.execution != nil {
		if _, err := state.runningExecutionLocked(apr.TenantId, apr.AgentExecutionId); err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		if c.binding != nil && !proto.Equal(state.connectors[c.binding.Id], c.binding) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("connector changed during approval"))
		}
	}
	// Other reviewers may have contributed coverage while policy was evaluated.
	// Work on a copy of the latest votes until dispatch succeeds.
	apr = proto.Clone(apr).(*v1.ApprovalRequestSummary)
	action, target, metadata := c.auditDetails()
	res := &v1.DecideApprovalRequestResponse{Approval: apr}
	if c.edit != nil {
		applyAmendment(apr, c.caller.SubjectID, *c.edit)
	} else {
		if err := validateIndependentVote(apr, c.caller.SubjectID); err != nil {
			return nil, err
		}
		apr.Decisions = append(apr.Decisions, &v1.ApprovalDecisionRecord{
			Id:                       id.NewV7(),
			ApproverPseudonymId:      c.caller.SubjectID,
			ApprovedPayloadJcsSha256: apr.CurrentPayloadJcsSha256,
			ApproverIsClientRole:     c.client,
			SatisfiedCfsUris:         c.services,
			Approved:                 c.request.Approved,
			DecisionReason:           c.request.DecisionReason,
			DecidedAt:                timestamppb.New(now),
		})
		res.QuorumFullySatisfied = c.request.Approved && execution.UpdateQuorum(apr)
		if !c.request.Approved || res.QuorumFullySatisfied {
			apr.Status = "REJECTED"
			if res.QuorumFullySatisfied {
				apr.Status = "APPROVED"
			}
			apr.ResolvedAt = timestamppb.New(now)
			if apr.SubjectKind == "JIT_BREAK_GLASS" {
				if res.QuorumFullySatisfied {
					if err := s.approveJIT(ctx, apr, now); err != nil {
						return nil, err
					}
				}
			} else {
				dispatch, err := state.prepareApprovalDispatch(ctx, c, apr, now)
				if err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
				if err := dispatch.commitLocked(ctx, state, apr, now); err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
				res.CapabilityTokenJti, res.QueuedEdgeTaskId = dispatch.jti, dispatch.edgeID
			}
		}
	}
	state.approvals[apr.Id] = apr
	if c.execution != nil && apr.Status == "REJECTED" {
		state.expireExecutionApprovalsLocked(state.agentExecs[apr.AgentExecutionId])
	}
	state.emitApprovalLocked(apr)
	res.AuditSeal = state.appendAuditLocked(apr.TenantId, c.caller, action, target, metadata)
	res.Consistency = state.nextConsistency()
	res.Approval = proto.Clone(apr).(*v1.ApprovalRequestSummary)
	return res, nil
}

func applyAmendment(apr *v1.ApprovalRequestSummary, editor string, edit execution.Amendment) {
	apr.CurrentPayloadJson = edit.Payload
	apr.CurrentPayloadJcsSha256 = edit.Digest
	apr.BlastRadiusReportJson = edit.BlastRadius
	apr.OpaDecisionTraceJson = edit.Decision
	apr.Quorum.SatisfiedCfsUris = nil
	apr.Decisions = nil
	apr.LastModifierPseudonymId = editor
	if !slices.Contains(apr.ModifierPseudonymIds, editor) {
		apr.ModifierPseudonymIds = append(apr.ModifierPseudonymIds, editor)
	}
}

func (s *ControlPlaneServer) commitApprovalPostgres(ctx context.Context, c *approvalChoice) (*v1.DecideApprovalRequestResponse, error) {
	apr, caller, request := c.proposal, c.caller, c.request
	tenant := apr.TenantId
	provID, _ := s.State.ProviderIDs()
	sess := postgres.SessionContext{
		ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
		ProviderID:          provID,
		ActorPseudonymID:    caller.SubjectID,
		AuthorizedTenantIDs: []string{tenant},
		WriteTenantID:       tenant,
	}
	action, target, metadata := c.auditDetails()
	auditIn := s.State.BuildAuditInput(tenant, caller, action, target, metadata)
	res := &v1.DecideApprovalRequestResponse{}
	db := s.State.PGStore
	var sealed *audit.Entry
	var err error
	if c.edit != nil {
		res.Approval, sealed, err = db.ModifyApprovalPayload(ctx, sess, tenant, apr.Id, caller.SubjectID, apr.CurrentPayloadJcsSha256, *c.edit, &auditIn)
	} else {
		res.Approval, res.QuorumFullySatisfied, sealed, err = db.CastApprovalDecisionAtomic(
			ctx, sess, tenant, apr.Id, caller.SubjectID, apr.RequesterPseudonymId, apr.CurrentPayloadJcsSha256,
			c.client, request.Approved, c.services, request.DecisionReason, &auditIn,
			func(tx pgx.Tx, resolved *v1.ApprovalRequestSummary, _ string) error {
				if resolved.SubjectKind == "JIT_BREAK_GLASS" {
					return nil
				}
				dispatch, err := s.State.prepareApprovalDispatch(ctx, c, resolved, time.Now().UTC())
				if err != nil {
					return err
				}
				if err := dispatch.persist(ctx, tx, resolved); err != nil {
					return err
				}
				res.CapabilityTokenJti, res.QueuedEdgeTaskId = dispatch.jti, dispatch.edgeID
				return nil
			})
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("approver has already voted on this payload revision"))
		}
		if strings.Contains(strings.ToLower(err.Error()), "four-eyes") {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	if res.QuorumFullySatisfied && apr.SubjectKind == "JIT_BREAK_GLASS" {
		if err := s.approveJIT(ctx, res.Approval, time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	if sealed != nil {
		res.AuditSeal = auditEntryToProto(*sealed)
	}
	res.Consistency = s.State.nextConsistency()
	return res, nil
}

// GetActionApprovalDecision lets a worker verify both early notifications
// and timeouts using the exact execution and ticket that requested review.
func (s *ControlPlaneServer) GetActionApprovalDecision(ctx context.Context, req *connect.Request[v1.GetActionApprovalDecisionRequest]) (*connect.Response[v1.GetActionApprovalDecisionResponse], error) {
	m := req.Msg
	_, sess, err := s.executionWorker(ctx, req.Header(), m.TenantId)
	if err != nil {
		return nil, err
	}
	if !id.IsUUID(m.ApprovalRequestId) || !id.IsUUID(m.AgentExecutionId) || m.WorkItemId != "" && !id.IsUUID(m.WorkItemId) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("approval, execution and ticket IDs must be canonical UUIDs"))
	}
	var result *v1.GetActionApprovalDecisionResponse
	if db := s.State.PGStore; db != nil {
		result, err = db.GetActionApprovalDecision(ctx, sess, m)
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		a := s.State.approvals[m.ApprovalRequestId]
		if a == nil || a.SubjectKind != "AGENT_MCP_ACTION" || a.TenantId != m.TenantId || a.AgentExecutionId != m.AgentExecutionId || a.WorkItemId != m.WorkItemId {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("action approval not found"))
		}
		grant := s.State.approvalGrants[a.TenantId+"|"+a.Id]
		result, err = execution.ActionDecision(a.Status, a.CurrentPayloadJson, grant.edgeID, a.ExpiresAt.AsTime(), time.Now())
		if err == nil && a.Status == "REJECTED" && len(a.Decisions) > 0 {
			result.DecisionReason = a.Decisions[len(a.Decisions)-1].DecisionReason
		}
	}
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	return connect.NewResponse(result), nil
}
