package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) pagingTeam(ctx context.Context, sess postgres.SessionContext, tenantID, teamID string) (*v1.Team, error) {
	if db := s.State.PGStore; db != nil {
		return db.FindTeam(ctx, sess, tenantID, teamID)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	return proto.CloneOf(s.State.findTeamLocked(tenantID, teamID)), nil
}

// deriveTeamPagingWebhookSecret resolves either the team's explicit OpenBao KV v2
// `paging_webhook_secret_ref_uri` or derives a per-tenant, per-team RFC 5869 HKDF-SHA256
// signing secret from the KMS/OpenBao Transit root HMAC key (zero static secrets, `M5-P0-08`).
func (s *ControlPlaneServer) deriveTeamPagingWebhookSecret(ctx context.Context, tenantID, teamID, secretRefURI string) (string, error) {
	if strings.TrimSpace(secretRefURI) != "" {
		secret, err := s.State.resolveWebhookHMACSecret(ctx, tenantID, secretRefURI)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(secret) == "" {
			return "", errors.New("empty paging webhook secret from KV ref")
		}
		return secret, nil
	}
	if s.State.KMS == nil {
		return "", errors.New("KMS provider unavailable for paging webhook key derivation")
	}
	signCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	frame := []byte(fmt.Sprintf("openmsp.oncall.webhook_key.v1|%d:%s|%d:%s", len(tenantID), tenantID, len(teamID), teamID))
	ikm, err := s.State.KMS.SignAuditFrame(signCtx, frame)
	if err != nil || strings.TrimSpace(ikm) == "" {
		return "", fmt.Errorf("derive paging webhook IKM via KMS: %w", err)
	}
	// RFC 5869 HKDF-Extract + HKDF-Expand (SHA-256)
	extract := hmac.New(sha256.New, []byte("openmsp-oncall-paging-hkdf-salt-v1"))
	_, _ = extract.Write([]byte(ikm))
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	_, _ = expand.Write([]byte(fmt.Sprintf("openmsp-oncall-paging-expand-v1|%s|%s", tenantID, teamID)))
	_, _ = expand.Write([]byte{0x01})
	okm := expand.Sum(nil)
	return hex.EncodeToString(okm), nil
}

func buildOnCallOperationID(pageID string, cycleIndex, stepNumber int32, exhausted bool) string {
	if exhausted {
		return fmt.Sprintf("%s:c%d:s%d:exhausted", pageID, cycleIndex, stepNumber)
	}
	return fmt.Sprintf("%s:c%d:s%d", pageID, cycleIndex, stepNumber)
}

func buildPagingCloudEventEnvelope(ceType, operationID string, page *v1.IncidentPage, now time.Time) ([]byte, error) {
	ceID := "ce-oncall-" + operationID
	envelope := map[string]any{
		"specversion":     "1.0",
		"id":              ceID,
		"source":          "openmsp://tenant/" + page.TenantId + "/oncall",
		"type":            ceType,
		"datacontenttype": "application/json",
		"time":            now.UTC().Format(time.RFC3339),
		"data": map[string]any{
			"page_id":                        page.Id,
			"tenant_id":                      page.TenantId,
			"team_id":                        page.TeamId,
			"escalation_policy_id":           page.EscalationPolicyId,
			"work_item_id":                   page.WorkItemId,
			"alarm_id":                       page.AlarmId,
			"status":                         page.Status,
			"current_step":                   page.CurrentStep,
			"current_cycle":                  page.CurrentCycle,
			"pinned_policy_version":          page.PinnedPolicyVersion,
			"operation_id":                   operationID,
			"current_responder_pseudonym_id": page.CurrentResponderPseudonymId,
			"summary":                        page.Summary,
			"trigger_reason":                 page.TriggerReason,
		},
	}
	return json.Marshal(envelope)
}

func (s *ControlPlaneServer) sendPagingWebhookSync(ctx context.Context, claim postgres.OnCallNotificationRecord, teamID, secretRefURI string) (int32, string, error) {
	tenantID, webhookURL, operationID, bodyBytes := claim.TenantID, claim.WebhookURL, claim.OperationID, claim.PayloadJSON
	signingSecret, sErr := s.deriveTeamPagingWebhookSecret(ctx, tenantID, teamID, secretRefURI)
	if sErr != nil || signingSecret == "" {
		if sErr != nil {
			return 0, sErr.Error(), nil
		}
		return 0, "empty paging webhook signing secret", nil
	}
	requireHTTPS := s.State.Config.Profile == "production-ha" && !s.State.AllowLoopbackWebhooksForTest
	blockPrivate := !s.State.AllowLoopbackWebhooksForTest
	dCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	targetURL, client, pErr := resolveAndPinWebhookTransport(dCtx, webhookURL, requireHTTPS, blockPrivate)
	if pErr != nil || client == nil || targetURL == nil {
		if pErr != nil {
			return 0, pErr.Error(), nil
		}
		return 0, "failed to pin paging webhook transport", nil
	}
	// A queued page still belongs to its team if the responder has since
	// left. Send the team alert without directing anyone to the disabled user.
	current, redact, err := s.State.onCallDeliveryState(dCtx, claim)
	if err != nil || !current {
		return 0, "claim superseded", err
	}
	if redact {
		bodyBytes, err = withoutResponder(bodyBytes)
		if err != nil {
			return 0, "invalid paging event", err
		}
	}
	nowUnix := time.Now().Unix()
	sig := ComputeWebhookHMACSignature256(signingSecret, nowUnix, bodyBytes)
	httpReq, rErr := http.NewRequestWithContext(dCtx, http.MethodPost, targetURL.String(), bytes.NewReader(bodyBytes))
	if rErr != nil {
		return 0, rErr.Error(), nil
	}
	httpReq.Header.Set("Content-Type", "application/cloudevents+json")
	httpReq.Header.Set("X-OpenMSP-Timestamp", strconv.FormatInt(nowUnix, 10))
	httpReq.Header.Set("X-OpenMSP-Signature-256", sig)
	httpReq.Header.Set("X-OpenMSP-Operation-Id", operationID)
	httpReq.Header.Set("Idempotency-Key", operationID)
	resp, doErr := client.Do(httpReq)
	if doErr != nil {
		return 0, doErr.Error(), nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return int32(resp.StatusCode), "", nil
	}
	return int32(resp.StatusCode), fmt.Sprintf("paging webhook returned HTTP %d", resp.StatusCode), nil
}

func extractTeamIDFromOnCallPayload(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	var env struct {
		Data struct {
			TeamID string `json:"team_id"`
		} `json:"data"`
	}
	if json.Unmarshal(payload, &env) == nil {
		return strings.TrimSpace(env.Data.TeamID)
	}
	return ""
}

func (s *ControlPlaneServer) notificationForPage(ctx context.Context, sess postgres.SessionContext, page *v1.IncidentPage, event, op string, now time.Time) (*postgres.OnCallNotificationRecord, int64, error) {
	team, err := s.pagingTeam(ctx, sess, page.TenantId, page.TeamId)
	if err != nil {
		return nil, 0, err
	}
	if team == nil {
		return nil, 0, errors.New("paging team not found in tenant")
	}
	url := strings.TrimSpace(team.PagingWebhook)
	if url == "" {
		return nil, team.Version, nil
	}
	if page.Visibility == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
		_, rootInfraID := s.State.ProviderIDs()
		if page.TenantId != rootInfraID {
			return nil, team.Version, nil
		}
	}
	body, err := buildPagingCloudEventEnvelope("io.openmsp.oncall.page."+event+".v1", op, page, now)
	if err != nil {
		return nil, 0, err
	}
	return &postgres.OnCallNotificationRecord{
		ID: id.NewV7(), TenantID: page.TenantId, PageID: page.Id, PageStatus: page.Status,
		CycleIndex: page.CurrentCycle, StepNumber: page.CurrentStep, OperationID: op,
		WebhookURL: url, PayloadJSON: body, Status: "PENDING",
		NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
	}, team.Version, nil
}

// Call with the page lock held. The queue and the page transition become
// visible together, even when no receiver is configured for the new step.
func (s *State) setPageNotificationLocked(page *v1.IncidentPage, op string, n *postgres.OnCallNotificationRecord) {
	if s.incidentPageLastOpID == nil {
		s.incidentPageLastOpID = make(map[string]string)
	}
	if s.incidentPageLastOpID[page.Id] == op && op != "" {
		return
	}
	for _, prev := range s.oncallOutbox[page.Id] {
		if prev.Status == "PENDING" {
			prev.Cancel()
		}
	}
	s.incidentPageLastOpID[page.Id] = op
	page.DeliveryStatus = "SKIPPED"
	if n != nil {
		if s.oncallOutbox == nil {
			s.oncallOutbox = make(map[string][]*postgres.OnCallNotificationRecord)
		}
		copy := *n
		s.oncallOutbox[page.Id] = append(s.oncallOutbox[page.Id], &copy)
		page.DeliveryStatus = "SAVED_QUEUED"
	}
}

func (s *State) pageLocked(tenant, pageID string) *v1.IncidentPage {
	for _, pg := range s.incidentPages[tenant] {
		if pg.Id == pageID {
			return pg
		}
	}
	return nil
}

func (s *State) currentNotificationLocked(n *postgres.OnCallNotificationRecord) bool {
	page := s.pageLocked(n.TenantID, n.PageID)
	return page != nil && n.Status == "PENDING" && n.PageStatus == page.Status &&
		n.StepNumber == page.CurrentStep && n.CycleIndex == page.CurrentCycle &&
		n.OperationID == s.incidentPageLastOpID[n.PageID]
}

func (s *State) duePageLocked(n *postgres.OnCallNotificationRecord, operation string, cutoff, now time.Time) bool {
	if n.ClaimedUntil.After(now) || n.Status != "PENDING" {
		return false
	}
	if operation != "" && operation != n.OperationID || operation == "" && n.NextAttemptAt.After(cutoff) {
		return false
	}
	return s.currentNotificationLocked(n)
}

func (s *State) duePageTenants(ctx context.Context, cutoff time.Time) ([]string, error) {
	if s.PGStore != nil {
		provider, _ := s.ProviderIDs()
		return s.PGStore.ListTenantsWithDuePages(ctx, provider, cutoff)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	due := map[string]bool{}
	now := time.Now().UTC()
	for _, entries := range s.oncallOutbox {
		for _, n := range entries {
			if s.duePageLocked(n, "", cutoff, now) {
				due[n.TenantID] = true
			}
		}
	}
	return slices.Collect(maps.Keys(due)), nil
}

func (s *State) claimNotification(ctx context.Context, tenant, operationID string, due time.Time) (*postgres.OnCallNotificationRecord, error) {
	if s.PGStore != nil {
		return s.PGStore.ClaimOnCallNotification(ctx, s.tenantProjector(tenant), tenant, operationID, due)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, entries := range s.oncallOutbox {
		for _, n := range entries {
			if n.TenantID != tenant || !s.duePageLocked(n, operationID, due, now) {
				continue
			}
			n.ClaimID, n.ClaimedUntil = id.NewV7(), now.Add(postgres.OnCallLease)
			claim := *n
			return &claim, nil
		}
	}
	return nil, nil
}

func (s *State) activeClaimLocked(claim postgres.OnCallNotificationRecord) *postgres.OnCallNotificationRecord {
	for _, n := range s.oncallOutbox[claim.PageID] {
		if claim.ClaimID != "" && n.ID == claim.ID && n.ClaimID == claim.ClaimID && s.currentNotificationLocked(n) {
			return n
		}
	}
	return nil
}

func (s *State) onCallDeliveryState(ctx context.Context, claim postgres.OnCallNotificationRecord) (current, redact bool, err error) {
	if s.PGStore != nil {
		return s.PGStore.OnCallDeliveryState(ctx, s.tenantProjector(claim.TenantID), claim)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := s.activeClaimLocked(claim)
	if n == nil || !time.Now().Before(n.ClaimedUntil) {
		return false, false, nil
	}
	page := s.pageLocked(n.TenantID, n.PageID)
	return true, s.checkGrantLocked(n.TenantID, page.CurrentResponderPseudonymId) != nil, nil
}

func withoutResponder(payload []byte) ([]byte, error) {
	// Retain the immutable event id, operation id and original timestamp on retries.
	var event, data map[string]json.RawMessage
	if err := json.Unmarshal(payload, &event); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(event["data"], &data); err != nil {
		return nil, err
	}
	if data == nil {
		return nil, errors.New("missing paging event data")
	}
	data["current_responder_pseudonym_id"] = json.RawMessage(`""`)
	value, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	event["data"] = value
	return json.Marshal(event)
}

func (s *State) finishNotification(ctx context.Context, claim postgres.OnCallNotificationRecord, code int32, reason string, at time.Time) (bool, error) {
	if s.PGStore != nil {
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return s.PGStore.FinishOnCallNotification(writeCtx, s.tenantProjector(claim.TenantID), claim, code, reason, at)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.activeClaimLocked(claim)
	if n == nil {
		return false, nil
	}
	page := s.pageLocked(n.TenantID, n.PageID)
	page.DeliveryStatus = n.RecordAttempt(code, reason, at)
	page.UpdatedAt = timestamppb.New(at)
	return true, nil
}

func (s *ControlPlaneServer) deliverClaim(ctx context.Context, claim postgres.OnCallNotificationRecord, at time.Time) (bool, error) {
	started := time.Now()
	teamID := extractTeamIDFromOnCallPayload(claim.PayloadJSON)
	if teamID == "" {
		return false, errors.New("paging event is missing the destination team")
	}
	team, err := s.pagingTeam(ctx, s.State.tenantProjector(claim.TenantID), claim.TenantID, teamID)
	if err != nil {
		return false, err
	}
	attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var code int32
	reason := "paging destination changed"
	if team != nil && strings.TrimSpace(team.PagingWebhook) == claim.WebhookURL {
		code, reason, err = s.sendPagingWebhookSync(attemptCtx, claim, teamID, strings.TrimSpace(team.PagingWebhookSecretRefUri))
		if err != nil {
			return false, err
		}
	}
	recorded, err := s.State.finishNotification(ctx, claim, code, reason, at.Add(time.Since(started)))
	return recorded && code >= 200 && code < 300 && reason == "", err
}

func (s *ControlPlaneServer) deliverPageOperation(ctx context.Context, page *v1.IncidentPage, op string) (*v1.IncidentPage, error) {
	at := time.Now().UTC()
	n, err := s.State.claimNotification(ctx, page.TenantId, op, at)
	if err != nil {
		return nil, err
	}
	if n != nil {
		if _, err := s.deliverClaim(ctx, *n, time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	// The claim may belong to another request, or a resolution may have
	// cancelled it during dispatch. Only report the persisted outcome.
	if s.State.PGStore != nil {
		return s.State.PGStore.GetIncidentPage(ctx, s.State.tenantProjector(page.TenantId), page.TenantId, page.Id)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	cur := s.State.pageLocked(page.TenantId, page.Id)
	if cur == nil {
		return nil, errors.New("page missing after notification")
	}
	return proto.Clone(cur).(*v1.IncidentPage), nil
}

func (s *ControlPlaneServer) queuePageStatus(ctx context.Context, sess postgres.SessionContext, page *v1.IncidentPage) error {
	op := page.Id + ":" + page.Status
	n, _, err := s.notificationForPage(ctx, sess, page, strings.ToLower(page.Status), op, time.Now().UTC())
	if err != nil || n == nil {
		return err
	}
	if s.State.PGStore != nil {
		return s.State.PGStore.EnqueuePageStatus(ctx, sess, *n)
	}
	s.State.mu.Lock()
	pg := s.State.pageLocked(page.TenantId, page.Id)
	if pg != nil && pg.Status == page.Status {
		s.State.setPageNotificationLocked(pg, op, n)
	}
	s.State.mu.Unlock()
	_, err = s.deliverPageOperation(ctx, page, op)
	return err
}

func (s *State) ProcessPendingOnCallNotificationsAt(ctx context.Context, at time.Time) (int, int, error) {
	started := time.Now()
	at = at.UTC()
	tenants, err := s.duePageTenants(ctx, at)
	if err != nil {
		return 0, 0, err
	}
	cp := &ControlPlaneServer{State: s}
	return runDeliveries(ctx, &s.onCallCursor, tenants, func(tenant string, _ int) (deliveryCounts, error) {
		var result deliveryCounts
		var deliveryErr error
		for range 16 {
			if ctx.Err() != nil {
				return result, errors.Join(deliveryErr, ctx.Err())
			}
			claim, err := s.claimNotification(ctx, tenant, "", at)
			if err != nil {
				return result, errors.Join(deliveryErr, err)
			}
			if claim == nil {
				break
			}
			result.attempted++
			ok, err := cp.deliverClaim(ctx, *claim, at.Add(time.Since(started)))
			if err != nil {
				deliveryErr = errors.Join(deliveryErr, err)
			}
			if ok {
				result.delivered++
			}
		}
		return result, deliveryErr
	})
}
