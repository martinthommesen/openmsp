package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/metering"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func formatUsageStatementSignFrame(tenantID, billingPeriod, jcsSHA256 string) []byte {
	cleanJCS := strings.ToLower(strings.TrimSpace(jcsSHA256))
	return []byte(fmt.Sprintf(
		"openmsp.metering.statement.v2|%d:%s|%d:%s|%d:%s",
		len(tenantID), tenantID,
		len(billingPeriod), billingPeriod,
		len(cleanJCS), cleanJCS,
	))
}

func resolveUsageBillingWindow(rawPeriod string, optStart, optEnd *timestamppb.Timestamp) (string, time.Time, time.Time, error) {
	period := strings.TrimSpace(rawPeriod)
	if period == "" && optStart != nil && optStart.IsValid() {
		period = optStart.AsTime().UTC().Format("2006-01")
	}
	if period == "" {
		period = time.Now().UTC().Format("2006-01")
	}
	start, end, err := metering.BillingWindow(period)
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}

	if optStart != nil || optEnd != nil {
		if optStart == nil || optEnd == nil || !optStart.IsValid() || !optEnd.IsValid() {
			return "", time.Time{}, time.Time{}, errors.New("when custom period_start or period_end is supplied, both must be valid UTC calendar-month boundary timestamps")
		}
		st := optStart.AsTime().UTC()
		en := optEnd.AsTime().UTC()
		if !st.Equal(start) || !en.Equal(end) {
			return "", time.Time{}, time.Time{}, fmt.Errorf("period_start (%s) and period_end (%s) must match canonical UTC calendar-month boundaries [%s, %s) for %s",
				st.Format(time.RFC3339), en.Format(time.RFC3339), start.Format(time.RFC3339), end.Format(time.RFC3339), period)
		}
	}
	return period, start, end, nil
}

// The memory store records exactly the changes needed for historical seat
// counts. Deleting the directory entry must not re-enable a deprovisioned seat.
type seatStatus struct {
	at     time.Time
	active bool
}

type seatHistory []seatStatus

func (h *seatHistory) record(at time.Time, active bool) {
	states := *h
	if len(states) == 0 || states[len(states)-1].active != active {
		*h = append(states, seatStatus{at: at, active: active})
	}
}

func (h seatHistory) activeBefore(end time.Time, initial bool) bool {
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].at.Before(end) {
			return h[i].active
		}
	}
	return initial
}

func (s *State) addWorkItemLocked(item *v1.WorkItem) {
	s.workItems[item.Id] = item
	if s.openingPriorities == nil {
		s.openingPriorities = make(map[string]int32)
	}
	s.openingPriorities[item.Id] = item.Priority
}

func addUsageTokens(total int64, raw json.RawMessage) int64 {
	value := strings.Trim(string(raw), `"`)
	if len(value) == 0 || len(value) > 18 {
		return total
	}
	n, err := strconv.ParseUint(value, 10, 63)
	if err != nil {
		return total
	}
	if int64(n) > math.MaxInt64-total {
		return math.MaxInt64
	}
	return total + int64(n)
}

func (s *State) aggregateMemoryUsageMetricsLocked(tenantID, providerID, billingPeriod string, periodStart, periodEnd time.Time) *v1.TenantUsageStatement {
	stmt := metering.NewStatement(tenantID, providerID, billingPeriod, periodStart, periodEnd)
	inMonth := func(ts *timestamppb.Timestamp) bool {
		return ts.IsValid() && !ts.AsTime().Before(periodStart) && ts.AsTime().Before(periodEnd)
	}
	for _, entry := range s.subjects[tenantID] {
		if entry != nil && entry.keyHistory.activeBefore(periodEnd, false) && entry.directoryHistory.activeBefore(periodEnd, true) {
			stmt.ActiveSubjectSeats++
		}
	}
	var excess int64
	for _, wi := range s.workItems {
		if wi == nil || wi.TenantId != tenantID {
			continue
		}
		if inMonth(wi.CreatedAt) {
			stmt.WorkItemsTotal++
			switch wi.Kind {
			case v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET:
				stmt.TroubleTicketsCount++
				if p := s.openingPriorities[wi.Id]; p == 1 || p == 2 {
					stmt.P1P2IncidentsCount++
				}
			case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
				stmt.ServiceOrdersCount++
			case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
				stmt.ChangesCount++
			case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
				stmt.ProblemsCount++
			}
		}
		for _, timer := range wi.SlaTimers {
			if !inMonth(timer.GetCompletedAt()) {
				continue
			}
			stmt.SlaEvaluatedCount++
			if timer.Breached {
				stmt.SlaBreachedCount++
				excess += max(0, int64(timer.AccumulatedActiveSecs)-int64(timer.TargetDurationSecs))
			} else {
				stmt.SlaMetCount++
			}
		}
	}
	stmt.SlaBreachedMinutesTotal = excess / 60
	stmt.SlaComplianceBasisPoints = metering.ComplianceBasisPoints(stmt.SlaMetCount, stmt.SlaEvaluatedCount)
	for _, ex := range s.agentExecs {
		if ex == nil || ex.TenantId != tenantID {
			continue
		}
		if inMonth(ex.CreatedAt) {
			stmt.AgentExecutionsTotal++
			switch ex.EffectiveTier {
			case v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT, v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS:
				stmt.AgentTier2Tier3AutonomousCount++
			case v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE, v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED:
				stmt.AgentTier0Tier1Count++
			}
		}
		for _, fr := range s.agentTraces[ex.Id] {
			if !inMonth(fr.GetTimestamp()) {
				continue
			}
			var usage struct {
				Prompt     json.RawMessage `json:"prompt_tokens"`
				Completion json.RawMessage `json:"completion_tokens"`
			}
			if json.Unmarshal([]byte(fr.TokenizedDetailJson), &usage) == nil {
				stmt.LlmPromptTokensTotal = addUsageTokens(stmt.LlmPromptTokensTotal, usage.Prompt)
				stmt.LlmCompletionTokensTotal = addUsageTokens(stmt.LlmCompletionTokensTotal, usage.Completion)
			}
		}
	}
	seen := make(map[string]struct{})
	for _, interval := range s.resourcePresence[tenantID] {
		if interval == nil || interval.CanonicalURI == "" || !interval.FirstObservedAt.Before(periodEnd) {
			continue
		}
		if end := interval.RetiredAt; end != nil && (!end.After(periodStart) || !end.After(interval.FirstObservedAt)) {
			continue
		}
		seen[interval.CanonicalURI] = struct{}{}
	}
	stmt.DiscoveredSidResourcesCount = int64(len(seen))
	return stmt
}

func (s *State) latestUsageRevisionLocked(tenant, period string) int64 {
	for _, cur := range s.usageStatements[tenant] {
		if cur.BillingPeriod == period {
			return cur.StatementRevision
		}
	}
	return 0
}

func (s *State) signUsageStatement(ctx context.Context, stmt *v1.TenantUsageStatement, revision int64) error {
	if s.KMS == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("usage signing service is unavailable"))
	}
	stmt.Id = id.NewV7()
	stmt.StatementRevision = revision
	stmt.GeneratedAt = timestamppb.New(time.Now().UTC().Truncate(time.Second))
	digest, err := metering.Digest(stmt)
	if err != nil {
		return err
	}
	sig, err := s.KMS.SignAuditFrame(ctx, formatUsageStatementSignFrame(stmt.TenantId, stmt.BillingPeriod, digest))
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, err)
	}
	stmt.JcsStatementSha256 = digest
	stmt.OpenbaoTransitHmac = sig
	return nil
}

func (s *ControlPlaneServer) GenerateTenantUsageStatement(ctx context.Context, req *connect.Request[v1.GenerateTenantUsageStatementRequest]) (*connect.Response[v1.GenerateTenantUsageStatementResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}

	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may generate canonical TMF635 tenant usage statements"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	provID, _ := s.State.ProviderIDs()
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}
	tMeta, exists, err := s.State.LookupTenantInternal(ctx, tenantID)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	if !exists || tMeta == nil || tMeta.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}

	billingPeriod, pStart, pEnd, wErr := resolveUsageBillingWindow(req.Msg.BillingPeriod, req.Msg.PeriodStart, req.Msg.PeriodEnd)
	if wErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, wErr)
	}

	if strings.TrimSpace(req.Msg.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("usage statement issuance requires an idempotency key"))
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceGenerateTenantUsageStatementProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.GenerateTenantUsageStatementResponse, error) {
		db := s.State.PGStore
		sess := postgres.SessionContext{ScopeMode: "system_projector", ActorRole: caller.Role, ProviderID: provID, ActorPseudonymID: caller.SubjectID, AuthorizedTenantIDs: []string{tenantID}, WriteTenantID: tenantID}
		var latest int64
		var stmt *v1.TenantUsageStatement
		var err error
		if db != nil {
			latest, err = db.LockUsagePeriod(ctx, sess, tenantID, billingPeriod)
			if err != nil {
				return nil, err
			}
		} else {
			s.State.mu.RLock()
			latest = s.State.latestUsageRevisionLocked(tenantID, billingPeriod)
			if latest == 0 || req.Msg.AllowNewRevision {
				stmt = s.State.aggregateMemoryUsageMetricsLocked(tenantID, provID, billingPeriod, pStart, pEnd)
			}
			s.State.mu.RUnlock()
		}
		if latest > 0 && !req.Msg.AllowNewRevision {
			return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("usage statement for %s already exists at revision %d (set allow_new_revision=true to issue a new revision)", billingPeriod, latest))
		}
		if db != nil {
			stmt, err = db.AggregateTenantUsageMetrics(ctx, sess, tenantID, provID, billingPeriod, pStart, pEnd)
			if err != nil {
				return nil, err
			}
		}
		if err := s.State.signUsageStatement(ctx, stmt, latest+1); err != nil {
			return nil, err
		}
		const action = "metering.usage_statement_generated"
		uri := "openmsp://usage_statement/" + stmt.Id
		payload := map[string]any{"billing_period": stmt.BillingPeriod, "statement_revision": stmt.StatementRevision, "statement_schema": stmt.StatementSchema, "jcs_statement_sha256": stmt.JcsStatementSha256, "active_seats": stmt.ActiveSubjectSeats, "work_items_total": stmt.WorkItemsTotal}
		res := &v1.GenerateTenantUsageStatementResponse{Statement: stmt}
		if db != nil {
			sess.ScopeMode = postgres.MapRoleToScopeMode(caller.Role)
			if err := db.InsertTenantUsageStatementRevision(ctx, sess, stmt); err != nil {
				return nil, err
			}
			res.AuditSeal, err = s.State.AppendAuditContext(ctx, sess, tenantID, caller, action, uri, payload)
			return res, err
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if s.State.latestUsageRevisionLocked(tenantID, billingPeriod) != latest {
			return nil, connect.NewError(connect.CodeAborted, errors.New("usage statement changed during generation, retry the request"))
		}
		s.State.usageStatements[tenantID] = append([]*v1.TenantUsageStatement{proto.Clone(stmt).(*v1.TenantUsageStatement)}, s.State.usageStatements[tenantID]...)
		s.State.TriggerWebhookForMemoryDeltaLocked(tenantID, v1.SyncCollection_SYNC_COLLECTION_UNSPECIFIED, 0, stmt)
		res.AuditSeal = s.State.appendAuditLocked(tenantID, caller, action, uri, payload)
		return res, nil
	})
}

func (s *ControlPlaneServer) authorizeUsageStatementReadSession(ctx context.Context, caller CallerPrincipal, tenantID string) (postgres.SessionContext, error) {
	if caller.Role == "compliance_auditor" {
		tenant, exists, _, canMeta, err := s.canInspectAuditTenantContext(ctx, caller, tenantID, "")
		if err != nil {
			return postgres.SessionContext{}, err
		}
		if !exists || !canMeta || tenant.GetStatus() == v1.TenantStatus_TENANT_STATUS_SHREDDED {
			return postgres.SessionContext{}, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor is not authorized for tenant"))
		}
		provID, _ := s.State.ProviderIDs()
		return postgres.SessionContext{
			ProviderID:          provID,
			ScopeMode:           "compliance_auditor",
			ActorRole:           caller.Role,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenantID},
		}, nil
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return postgres.SessionContext{}, err
	}
	if s.State.PGStore != nil {
		return s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
	}
	return postgres.SessionContext{}, nil
}

func sortUsageStatementsNewestFirst(list []*v1.TenantUsageStatement) {
	sort.Slice(list, func(i, j int) bool {
		pi := list[i].GetPeriodStart().AsTime()
		pj := list[j].GetPeriodStart().AsTime()
		if !pi.Equal(pj) {
			return pi.After(pj)
		}
		if list[i].StatementRevision != list[j].StatementRevision {
			return list[i].StatementRevision > list[j].StatementRevision
		}
		gi := list[i].GetGeneratedAt().AsTime()
		gj := list[j].GetGeneratedAt().AsTime()
		if !gi.Equal(gj) {
			return gi.After(gj)
		}
		return list[i].Id > list[j].Id
	})
}

func (s *ControlPlaneServer) ListTenantUsageStatements(ctx context.Context, req *connect.Request[v1.ListTenantUsageStatementsRequest]) (*connect.Response[v1.ListTenantUsageStatementsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	list, err := s.listUsageStatements(ctx, caller, tenantID)
	if err != nil {
		return nil, err
	}
	paged, pageResp, pageErr := paginateSlice(list, req.Msg.Page)
	if pageErr != nil {
		return nil, pageErr
	}
	return connect.NewResponse(&v1.ListTenantUsageStatementsResponse{
		Statements: paged,
		Page:       pageResp,
	}), nil
}

func (s *ControlPlaneServer) listUsageStatements(ctx context.Context, caller CallerPrincipal, tenantID string) ([]*v1.TenantUsageStatement, error) {
	sess, pErr := s.authorizeUsageStatementReadSession(ctx, caller, tenantID)
	if pErr != nil {
		return nil, pErr
	}
	var list []*v1.TenantUsageStatement
	if s.State.PGStore != nil {
		var lErr error
		list, lErr = s.State.PGStore.ListTenantUsageStatements(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, st := range s.State.usageStatements[tenantID] {
			if st != nil {
				list = append(list, proto.Clone(st).(*v1.TenantUsageStatement))
			}
		}
		s.State.mu.RUnlock()
		sortUsageStatementsNewestFirst(list)
	}
	return list, nil
}

func (s *ControlPlaneServer) verifyUsageStatementRecord(ctx context.Context, target *v1.TenantUsageStatement) (computedJCS string, digestValid bool, sigValid bool, err error) {
	computedJCS, err = metering.Digest(target)
	if err != nil {
		return "", false, false, err
	}
	digestValid = computedJCS == target.JcsStatementSha256
	if digestValid {
		if s.State.KMS == nil {
			return "", false, false, connect.NewError(connect.CodeUnavailable, errors.New("usage verification service is unavailable"))
		}
		ok, vErr := s.State.KMS.VerifyAuditFrame(
			ctx,
			formatUsageStatementSignFrame(target.TenantId, target.BillingPeriod, target.JcsStatementSha256),
			target.OpenbaoTransitHmac,
		)
		if vErr != nil {
			return "", false, false, connect.NewError(connect.CodeUnavailable, vErr)
		}
		sigValid = ok
	}
	return computedJCS, digestValid, sigValid, nil
}

func (s *ControlPlaneServer) VerifyUsageStatementSignature(ctx context.Context, req *connect.Request[v1.VerifyUsageStatementSignatureRequest]) (*connect.Response[v1.VerifyUsageStatementSignatureResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	stmtID := strings.TrimSpace(req.Msg.StatementId)
	if tenantID == "" || !id.IsUUID(stmtID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and statement_id are required"))
	}
	sess, pErr := s.authorizeUsageStatementReadSession(ctx, caller, tenantID)
	if pErr != nil {
		return nil, pErr
	}

	var target *v1.TenantUsageStatement
	if s.State.PGStore != nil {
		fetched, gErr := s.State.PGStore.GetTenantUsageStatementByID(ctx, sess, tenantID, stmtID)
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("usage statement not found"))
			}
			return nil, mapStoreErrorToConnect(gErr)
		}
		target = fetched
	} else {
		s.State.mu.RLock()
		for _, st := range s.State.usageStatements[tenantID] {
			if st != nil && st.Id == stmtID {
				target = proto.Clone(st).(*v1.TenantUsageStatement)
				break
			}
		}
		s.State.mu.RUnlock()
	}
	if target == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("usage statement not found"))
	}

	computedJCS, digestValid, sigValid, dErr := s.verifyUsageStatementRecord(ctx, target)
	if dErr != nil {
		return nil, mapStoreErrorToConnect(dErr)
	}

	return connect.NewResponse(&v1.VerifyUsageStatementSignatureResponse{
		SignatureValid:    sigValid,
		JcsDigestValid:    digestValid,
		ComputedJcsSha256: computedJCS,
		Statement:         target,
	}), nil
}
