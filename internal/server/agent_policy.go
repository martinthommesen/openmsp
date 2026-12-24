package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/policy"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type actionPolicy struct {
	tenant     *v1.Tenant
	blueprint  *policy.BlueprintInput
	override   *policy.OverrideInput
	windows    []*v1.MaintenanceWindow
	hourlyUsed int
}

func (a *actionPolicy) applyBlueprint(bp *v1.Blueprint, ov *v1.TenantBlueprintOverride) {
	a.blueprint = &policy.BlueprintInput{MaxAutonomyTier: autonomyTierToRegoString(bp.MaxAutonomyTier)}
	if ov != nil && ov.Enabled && ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		a.override = &policy.OverrideInput{AutonomyCap: autonomyTierToRegoString(ov.AutonomyCap)}
	}
}

// Missing policy data must never be interpreted as a more permissive tier.
// Load the exact blueprint revision on the ticket and the current tenant cap.
func (s *ControlPlaneServer) loadActionPolicy(ctx context.Context, tenantID, workItemID string, now time.Time) (actionPolicy, error) {
	var a actionPolicy
	db := s.State.PGStore
	if db == nil {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		tenant := s.State.tenants[tenantID]
		if tenant == nil {
			return a, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		a.tenant = proto.Clone(tenant).(*v1.Tenant)
		a.hourlyUsed = s.State.hourlyBlastUnitsUsedLocked(tenantID, now)
		a.windows = slices.Clone(s.State.maintWindows[tenantID])
		if workItemID == "" {
			return a, nil
		}
		wi := s.findWorkItemLocked(tenantID, workItemID)
		if wi == nil {
			return a, connect.NewError(connect.CodeFailedPrecondition, errors.New("execution ticket unavailable"))
		}
		if wi.BlueprintId != "" {
			bp := s.State.blueprints[wi.BlueprintId]
			if bp == nil {
				return a, connect.NewError(connect.CodeFailedPrecondition, errors.New("execution blueprint unavailable"))
			}
			a.applyBlueprint(bp, s.State.overrides[overrideKey(tenantID, bp.Key, bp.MajorVersion)])
		}
		return a, nil
	}
	prov, _ := s.State.ProviderIDs()
	sess := postgres.SessionContext{ProviderID: prov, ScopeMode: "system_projector", AuthorizedTenantIDs: []string{tenantID}}
	var err error
	if a.tenant, err = db.GetTenant(ctx, sess, tenantID); err != nil {
		return a, mapStoreErrorToConnect(err)
	}
	if a.windows, err = db.ListMaintenanceWindows(ctx, sess, tenantID); err != nil {
		return a, mapStoreErrorToConnect(err)
	}
	if a.hourlyUsed, err = db.SlidingHourUnits(ctx, sess, tenantID, now); err != nil {
		return a, mapStoreErrorToConnect(err)
	}
	if workItemID == "" {
		return a, nil
	}
	wi, err := db.GetWorkItem(ctx, sess, tenantID, workItemID)
	if err != nil {
		return a, mapStoreErrorToConnect(err)
	}
	if wi.BlueprintId == "" {
		return a, nil
	}
	bp, err := db.GetBlueprint(ctx, sess, wi.BlueprintId)
	if err != nil {
		return a, mapStoreErrorToConnect(err)
	}
	ovs, err := db.ListTenantBlueprintOverrides(ctx, sess, tenantID)
	if err != nil {
		return a, mapStoreErrorToConnect(err)
	}
	var ov *v1.TenantBlueprintOverride
	for _, entry := range ovs {
		if entry.BlueprintKey == bp.Key && entry.CompatibleMajorVersion == bp.MajorVersion {
			ov = entry
			break
		}
	}
	a.applyBlueprint(bp, ov)
	return a, nil
}

func activeWindow(mw *v1.MaintenanceWindow, now time.Time, kind string) bool {
	return mw != nil && mw.WindowKind == kind && mw.StartsAt != nil && mw.EndsAt != nil && !now.Before(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime())
}

func (a actionPolicy) frozen(uri string, now time.Time) bool {
	for _, mw := range a.windows {
		if activeWindow(mw, now, "change_freeze") && (len(mw.AffectedSidUris) == 0 || slices.Contains(mw.AffectedSidUris, uri)) {
			return true
		}
	}
	return false
}

type actionContext struct {
	input   policy.EvaluationInput
	targets []string
	report  graph.BlastRadiusReport
	binding *v1.ConnectorBinding
}

func (s *ControlPlaneServer) loadActionContext(
	ctx context.Context, caller CallerPrincipal, ex *v1.AgentExecution, bindingID, toolName, inputJSON string, confidence float64, now time.Time,
) (*actionContext, error) {
	cb, err := s.actionConnector(ctx, ex.TenantId, bindingID, toolName, inputJSON)
	if err != nil {
		return nil, err
	}
	facts, err := s.loadActionPolicy(ctx, ex.TenantId, ex.WorkItemId, now)
	if err != nil {
		return nil, err
	}
	tenant := facts.tenant
	_, rootInfraID := s.State.ProviderIDs()
	rawTargets := extractServerSideToolTargets(tenant.Id, inputJSON)
	var opaTargets []policy.TargetInput
	var targetURIs []string
	for _, rt := range rawTargets {
		opaTargets = append(opaTargets, policy.TargetInput{
			TenantID:             rt.TenantID,
			SidURI:               rt.URI,
			IsProviderRootInfra:  rt.TenantID == rootInfraID,
			InChangeFreezeWindow: facts.frozen(rt.URI, now),
		})
		if rt.TenantID == tenant.Id {
			targetURIs = append(targetURIs, rt.URI)
		}
	}

	brReport, err := s.State.ComputeBlastRadiusContext(
		ctx,
		caller,
		rootInfraID,
		tenant.Id,
		targetURIs,
		map[string]bool{tenant.Id: true},
		now,
	)

	if err != nil {
		return nil, err
	}
	var svcInputs []policy.ServiceImpactInput
	for _, svc := range brReport.AuthorizedImpacted {
		svcInputs = append(svcInputs, policy.ServiceImpactInput{
			CFSURI:                  svc.CFSURI,
			Environment:             svc.Environment,
			SLATier:                 svc.SLATier,
			VIPSubscriber:           svc.VIPSubscriber,
			RequireClientProdCosign: svc.RequireClientProdCosign,
			HasStaleTopologyHop:     svc.HasStaleTopologyHop,
		})

	}

	tenantStatus := "active"
	if tenant.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		tenantStatus = "suspended"
	}
	gov := tenant.GetAutonomyGovernance()
	evalIn := policy.EvaluationInput{
		Tenant: policy.TenantInput{
			ID:                 tenant.Id,
			Status:             tenantStatus,
			AutonomyTier:       autonomyTierToRegoString(tenant.DefaultAutonomyTier),
			ChangeFreezeActive: facts.frozen("", now),
			AutonomyGovernance: policy.GovernanceConfig{
				DeniedMCPTools:                 gov.GetDeniedMcpTools(),
				ProtectedResourceURIs:          gov.GetProtectedResourceUris(),
				Tier2MaxImpactedCFS:            int(gov.GetTier2MaxImpactedCfs()),
				Tier3MaxImpactedCFSPerCall:     int(gov.GetTier3MaxImpactedCfsPerCall()),
				Tier3HourlyCFSBlastBudget:      int(gov.GetTier3HourlyCfsBlastBudget()),
				MinAutoConfidence:              gov.GetMinAutoConfidence(),
				MinTier3Confidence:             gov.GetMinTier3Confidence(),
				RequireClientProductionSignoff: gov.GetRequireClientProductionSignoff(),
			},
		},
		Agent: policy.AgentInput{
			BoundTenantID:         ex.TenantId,
			Confidence:            confidence,
			TaintedUntrustedInput: ex.TaintedUntrustedInput,
		},
		Blueprint:      facts.blueprint,
		TenantOverride: facts.override,
		Tool: policy.ToolInput{
			Name:          toolName,
			MutationClass: ClassifyRegisteredMCPTool(toolName),
		},
		Targets: opaTargets,
		BlastRadius: policy.BlastRadiusInput{
			UnresolvedTargetCount:      brReport.RedactedSummary.UnresolvedTargetCount,
			TargetIsStale:              brReport.TargetIsStale,
			Tier3HourlyUnitsUsed:       facts.hourlyUsed,
			AuthorizedImpactedServices: svcInputs,
			RedactedSummary: policy.RedactedSummaryInput{
				RedactedTotalCFSCount:        brReport.RedactedSummary.RedactedTotalCFSCount,
				RedactedProductionCFSCount:   brReport.RedactedSummary.RedactedProductionCFSCount,
				RedactedPlatinumGoldCFSCount: brReport.RedactedSummary.RedactedPlatinumGoldCount,
				RedactedVIPCFSCount:          brReport.RedactedSummary.RedactedVIPCFSCount,
			},
		},
	}
	return &actionContext{input: evalIn, targets: targetURIs, report: brReport, binding: cb}, nil
}

func (a *actionContext) response(dec policy.Decision) *v1.EvaluateAgentActionResponse {
	return &v1.EvaluateAgentActionResponse{
		EffectiveTier:         regoStringToAutonomyTier(dec.EffectiveTier),
		AuthorizedBlastRadius: impactedServicesToProto(a.report.AuthorizedImpacted),
		RedactedBlastSummary:  blastSummaryToProto(a.report.RedactedSummary),
		RequiredQuorum: &v1.RequiredApprovalQuorum{
			AllProductionCfsUris:    dec.RequiredQuorum.AllProductionCFSURIs,
			RequireClientProdCosign: dec.RequiredQuorum.RequireClientProdCosign,
			FallbackSpicedbRelation: dec.RequiredQuorum.FallbackSpiceDBRelation,
			EnforceFourEyes:         dec.RequiredQuorum.EnforceFourEyes,
		},
		DenyReasons: dec.DenyReasons,
	}
}

// The worker checks the precondition captured during evaluation. An edit
// cannot create a second, conflicting precondition in the approved payload.
func toolPrecondition(body, explicit string) (string, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil || fields == nil {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("tool input must be a JSON object"))
	}
	revision := strings.TrimSpace(explicit)
	for _, field := range []string{"expected_resource_version", "expected_current_revision"} {
		raw, ok := fields[field]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" {
			return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s must be a non-empty string", field))
		}
		value = strings.TrimSpace(value)
		if revision != "" && value != revision {
			return "", connect.NewError(connect.CodeInvalidArgument, errors.New("tool precondition conflicts with the expected target revision"))
		}
		revision = value
	}
	return revision, nil
}

// A vote must resolve the exact binding chosen on evaluation. A missing
// binding is permitted only for tools with no connector selected.
func (s *ControlPlaneServer) actionConnector(ctx context.Context, tenantID, bindingID, toolName, payload string) (*v1.ConnectorBinding, error) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(toolName)), "k8s.") && !s.State.Drivers.K8sConnectorEnabled {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes remediation tools are disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
	}
	if bindingID != "" && !id.IsUUID(bindingID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("connector_binding_id must be a canonical UUID"))
	}
	var cb *v1.ConnectorBinding
	var err error
	if bindingID != "" {
		cb, err = s.State.operationalBinding(ctx, tenantID, bindingID)
	} else if s.State.PGStore != nil {
		prov, _ := s.State.ProviderIDs()
		sess := postgres.SessionContext{ScopeMode: "system_projector", ProviderID: prov, AuthorizedTenantIDs: []string{tenantID}}
		cb, err = s.findConnectorForToolPostgres(ctx, sess, tenantID, toolName, payload)
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		cb, err = s.findConnectorForToolLocked(tenantID, toolName, payload)
	}
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	if bindingID != "" {
		if cb == nil || cb.TenantId != tenantID || !cb.Enabled {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector_binding_id not found or disabled for tenant"))
		}
		if err := validateToolBinding(cb, toolName, payload); err != nil {
			return nil, err
		}
	}
	if cb == nil {
		return nil, nil
	}
	if cb.ConnectorType == "cloud.kubernetes" && !s.State.Drivers.K8sConnectorEnabled {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
	}
	return proto.Clone(cb).(*v1.ConnectorBinding), nil
}

func (s *State) runningExecutionLocked(tenantID, execID string) (*v1.AgentExecution, error) {
	ex := s.agentExecs[execID]
	if ex == nil || ex.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("valid same-tenant agent_execution_id is required"))
	}
	if ex.CompletedAt != nil || execution.IsTerminal(ex.Status) {
		return nil, execution.ErrAlreadyFinished
	}
	return ex, nil
}

// Serialise PostgreSQL evaluation and approval with cancellation. The memory
// store reads a copy here and checks the live execution again before committing.
func (s *State) currentExecution(ctx context.Context, sess postgres.SessionContext, execID string) (*v1.AgentExecution, error) {
	if s.PGStore != nil {
		ex, err := s.PGStore.LockRunningExecution(ctx, sess, sess.WriteTenantID, execID)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return ex, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ex, err := s.runningExecutionLocked(sess.WriteTenantID, execID)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	return proto.Clone(ex).(*v1.AgentExecution), nil
}

func (s *ControlPlaneServer) EvaluateAgentAction(ctx context.Context, req *connect.Request[v1.EvaluateAgentActionRequest]) (*connect.Response[v1.EvaluateAgentActionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	msg := req.Msg
	tenantID := s.State.ResolveTenantIDContext(ctx, msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}
	if math.IsNaN(msg.ModelReportedConfidence) || msg.ModelReportedConfidence < 0 || msg.ModelReportedConfidence > 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("model_reported_confidence must be between 0 and 1"))
	}
	raw, digest, err := audit.CanonicalizeJCS(json.RawMessage(msg.ProposedToolInputJson))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid proposed_tool_input_json: %w", err))
	}
	body := string(raw)
	revision, err := toolPrecondition(body, msg.ExpectedTargetPreconditionRevision)
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceEvaluateAgentActionProcedure, msg.IdempotencyKey, msg, func(ctx context.Context) (*v1.EvaluateAgentActionResponse, error) {
		db := s.State.PGStore
		sess, err := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
		if err != nil {
			return nil, err
		}
		ex, err := s.State.currentExecution(ctx, sess, msg.AgentExecutionId)
		if err != nil {
			return nil, err
		}
		if ex.WorkItemId != msg.WorkItemId {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("work item does not match the agent execution"))
		}
		now := time.Now().UTC()
		actionCtx, err := s.loadActionContext(ctx, caller, ex, strings.TrimSpace(msg.ConnectorBindingId), msg.McpToolName, body, msg.ModelReportedConfidence, now)
		if err != nil {
			return nil, err
		}
		in, targets, cb := actionCtx.input, actionCtx.targets, actionCtx.binding
		dec, err := s.State.OPA.Evaluate(ctx, in)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		if db == nil {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			if _, err := s.State.runningExecutionLocked(tenantID, ex.Id); err != nil {
				return nil, err
			}
		}
		subject := "openmsp://mcp/" + msg.McpToolName
		if dec.Outcome == "ALLOW_AUTO" && dec.BlastUnitsToCharge > 0 {
			limit := in.Tenant.AutonomyGovernance.Tier3HourlyCFSBlastBudget
			var reserved bool
			if db != nil {
				target := subject
				if len(targets) > 0 {
					target = targets[0]
				}
				reserved, err = db.ReserveBlastUnits(ctx, sess, tenantID, ex.Id, target, dec.BlastUnitsToCharge, limit, now)
				if err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
			} else {
				reserved = limit <= 0 || dec.BlastUnitsToCharge <= limit-s.State.hourlyBlastUnitsUsedLocked(tenantID, now)
			}
			if !reserved {
				in.RequireHumanReview = true
				dec, err = s.State.OPA.Evaluate(ctx, in)
				if err != nil {
					return nil, connect.NewError(connect.CodeInternal, err)
				}
				if dec.Outcome == "ALLOW_AUTO" {
					return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("policy did not enforce a required budget review"))
				}
				dec.DenyReasons = append(dec.DenyReasons, "tier3_hourly_cfs_blast_budget_exceeded")
			}
		}
		resp := actionCtx.response(dec)
		resp.ConnectorBindingId = cb.GetId()
		resp.ConnectorBindingVersion = cb.GetVersion()
		resp.ExpectedTargetPreconditionRevision = revision
		auditPayload := map[string]any{
			"outcome":              dec.Outcome,
			"effective_tier":       dec.EffectiveTier,
			"payload_jcs":          digest,
			"connector_binding_id": cb.GetId(),
			"deny_reasons":         dec.DenyReasons,
		}
		const action = "agent.action_evaluated"
		switch dec.Outcome {
		case "ALLOW_AUTO":
			resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO
			jti := id.NewV7()
			tok, err := s.State.Capabilities.Mint(crypto.CapabilityClaims{
				JTI:                     jti,
				TenantID:                tenantID,
				AgentExecutionID:        ex.Id,
				ConnectorBindingID:      cb.GetId(),
				ConnectorBindingVersion: cb.GetVersion(),
				MCPToolName:             msg.McpToolName,
				ApprovedInputSHA256:     digest,
				ExpiresAtUnix:           now.Add(10 * time.Minute).Unix(),
			})
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			if db == nil {
				s.State.recordBlastChargeLocked(tenantID, dec.BlastUnitsToCharge, now)
			}
			resp.ActionCapabilityToken, resp.CapabilityTokenJti = tok, jti
		case "REQUIRE_HUMAN_APPROVAL":
			resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL
			br, err := json.Marshal(resp.AuthorizedBlastRadius)
			if err != nil {
				return nil, err
			}
			trace, err := json.Marshal(dec)
			if err != nil {
				return nil, err
			}
			apr := &v1.ApprovalRequestSummary{
				Id:                                 id.NewV7(),
				TenantId:                           tenantID,
				SubjectKind:                        "AGENT_MCP_ACTION",
				WorkItemId:                         ex.WorkItemId,
				AgentExecutionId:                   ex.Id,
				RequesterPseudonymId:               caller.SubjectID,
				McpToolName:                        msg.McpToolName,
				ConnectorBindingId:                 cb.GetId(),
				ConnectorBindingVersion:            cb.GetVersion(),
				ExpectedTargetPreconditionRevision: revision,
				CurrentPayloadJson:                 body,
				CurrentPayloadJcsSha256:            digest,
				TargetResourceUris:                 targets,
				BlastRadiusReportJson:              string(br),
				OpaDecisionTraceJson:               string(trace),
				Quorum:                             proto.Clone(resp.RequiredQuorum).(*v1.RequiredApprovalQuorum),
				Status:                             "PENDING",
				ExpiresAt:                          timestamppb.New(now.Add(45 * time.Minute)),
				CreatedAt:                          timestamppb.New(now),
			}
			resp.ApprovalRequestId, resp.TemporalApprovalSignalName = apr.Id, temporal.SignalApprovalDecided
			if db != nil {
				auditIn := s.State.BuildAuditInput(tenantID, caller, action, subject, auditPayload)
				seal, err := db.CreateApprovalRequest(ctx, sess, apr, &auditIn)
				if err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
				resp.AuditSeal = auditEntryToProto(*seal)
				return resp, nil
			}
			s.State.approvals[apr.Id] = apr
			s.State.agentExecs[ex.Id].Status = "AWAITING_HUMAN_APPROVAL"
			s.State.emitApprovalLocked(apr)
		default:
			resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_DENY
		}
		if db == nil {
			resp.AuditSeal = s.State.appendAuditLocked(tenantID, caller, action, subject, auditPayload)
		} else {
			resp.AuditSeal, err = s.State.AppendAuditContext(ctx, sess, tenantID, caller, action, subject, auditPayload)
			if err != nil {
				return nil, mapStoreErrorToConnect(err)
			}
		}
		return resp, nil
	})
}

func sameURISet(a, b []string) bool {
	normalize := func(items []string) []string {
		out := slices.Clone(items)
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(normalize(a), normalize(b))
}

// A quorum authorizes a specific action. Recalculate the impact and
// reviewer requirements before recording an edit or an affirmative vote.
func (s *ControlPlaneServer) reassessApproval(ctx context.Context, c *approvalChoice, now time.Time) error {
	apr, caller, ex := c.proposal, c.caller, c.execution
	body := apr.CurrentPayloadJson
	if c.edit != nil {
		before, err := toolPrecondition(body, "")
		if err != nil {
			return err
		}
		body = c.edit.Payload
		after, err := toolPrecondition(body, "")
		if err != nil {
			return err
		}
		if before != after || after != "" && after != apr.ExpectedTargetPreconditionRevision {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("changing the target precondition requires a new evaluation"))
		}
	}
	actionCtx, err := s.loadActionContext(ctx, caller, ex, apr.ConnectorBindingId, apr.McpToolName, body, 0, now)
	if err != nil {
		return err
	}
	if actionCtx.binding.GetId() != apr.ConnectorBindingId || actionCtx.binding.GetVersion() != apr.ConnectorBindingVersion {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("the connector changed, request a new evaluation"))
	}
	in := actionCtx.input
	in.RequireHumanReview = true
	dec, err := s.State.OPA.Evaluate(ctx, in)
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	if dec.Outcome == "DENY" {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("action rejected by OPA policy: %s", strings.Join(dec.DenyReasons, ", ")))
	}
	q := apr.GetQuorum()
	if dec.Outcome != "REQUIRE_HUMAN_APPROVAL" ||
		!sameURISet(apr.TargetResourceUris, actionCtx.targets) ||
		!sameURISet(q.GetAllProductionCfsUris(), dec.RequiredQuorum.AllProductionCFSURIs) ||
		q.GetRequireClientProdCosign() != dec.RequiredQuorum.RequireClientProdCosign ||
		q.GetFallbackSpicedbRelation() != dec.RequiredQuorum.FallbackSpiceDBRelation ||
		q.GetEnforceFourEyes() != dec.RequiredQuorum.EnforceFourEyes {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("the targets or required reviewers changed, request a new evaluation"))
	}
	c.binding = actionCtx.binding
	if c.edit == nil {
		return nil
	}
	br, err := json.Marshal(impactedServicesToProto(actionCtx.report.AuthorizedImpacted))
	if err != nil {
		return err
	}
	trace, err := json.Marshal(dec)
	if err != nil {
		return err
	}
	c.edit.BlastRadius = string(br)
	c.edit.Decision = string(trace)
	return nil
}
