package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestBusinessCalendarSLAEscalationPauseHolidayAndAudit(t *testing.T) {
	// 1. Pure Business-Calendar active seconds math across Oslo Mon-Fri 08:00-17:00 + May 18 holiday
	winJSON := `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`
	loc, err := time.LoadLocation("Europe/Oslo")
	if err != nil {
		t.Fatal(err)
	}
	// Friday 16:30 -> Monday 08:30 with Monday marked as holiday -> only 30m (1800s) on Friday!
	fri1630 := time.Date(2026, 5, 15, 16, 30, 0, 0, loc)
	mon0830 := time.Date(2026, 5, 18, 8, 30, 0, 0, loc)
	cal, err := sla.ParseCalendar("Europe/Oslo", winJSON, []string{"2026-05-18"})
	if err != nil {
		t.Fatal(err)
	}
	if got := cal.ActiveSeconds(fri1630, mon0830); got != 1800 {
		t.Fatalf("expected 1800 active business seconds across weekend + Monday holiday, got %d", got)
	}

	// 1b. Overnight shift (`22:00` -> `06:00`) + overlapping morning window (`05:00` -> `08:00`) MUST merge without double-counting `05:00-06:00`!
	overnightWin := `[{"days":[1],"start":"22:00","end":"06:00"},{"days":[2],"start":"05:00","end":"08:00"}]`
	mon2100 := time.Date(2026, 6, 1, 21, 0, 0, 0, loc) // Monday
	tue0900 := time.Date(2026, 6, 2, 9, 0, 0, 0, loc)  // Tuesday -> [22:00 Mon, 08:00 Tue) = 10h = 36000s
	cal, err = sla.ParseCalendar("Europe/Oslo", overnightWin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := cal.ActiveSeconds(mon2100, tue0900); got != 36000 {
		t.Fatalf("expected 36000 merged overnight business seconds (22:00->08:00), got %d", got)
	}

	// 2. End-to-end SLA timer: invalid IANA TZ rejection, SlaPolicy TargetRules seeding, sub-second whole-second cursor, 75% -> pause -> resume -> breach
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cpSrv := httptest.NewServer(NewControlPlaneServer(state).Handler())
	defer cpSrv.Close()

	leadOpt, _ := bearerOption(t, state, id.DemoActorErikID, "msp_lead", "")
	catLeadClient := openmspv1connect.NewCatalogServiceClient(cpSrv.Client(), cpSrv.URL, leadOpt)
	if _, badTZErr := catLeadClient.UpsertBusinessCalendar(ctx, connect.NewRequest(&v1.UpsertBusinessCalendarRequest{
		IdempotencyKey:    "bad-tz-cal",
		TenantId:          id.DemoTenantOsloLogisticsID,
		Name:              "Invalid Mars TZ",
		IanaTimezone:      "Mars/Olympus_Mons",
		WeeklyWindowsJson: winJSON,
	})); connect.CodeOf(badTZErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for invalid IANA timezone, got %v", badTZErr)
	}

	polResp, err := catLeadClient.UpsertSlaPolicy(ctx, connect.NewRequest(&v1.UpsertSlaPolicyRequest{
		IdempotencyKey: "oslo-gold-sla",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Name:           "Oslo Gold 15m/60m",
		TierCode:       "gold",
		PauseOnStates:  []string{"held", "pending"},
		TargetRules: []*v1.SlaTargetRule{
			{
				Kind:                 v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
				Priority:             2,
				ResponseTargetSecs:   900,
				ResolutionTargetSecs: 3600,
			},
		},
	}))
	if err != nil {
		t.Fatalf("UpsertSlaPolicy: %v", err)
	}

	astridOpt, _ := bearerOption(t, state, id.DemoActorAstridID, "msp_operator", "")
	opsClient := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)

	created, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		IdempotencyKey: "m3-sla-wi-1",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "Warehouse API degraded",
		Severity:       v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Priority:       2,
		SlaPolicyId:    polResp.Msg.SlaPolicy.Id,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem: %v", err)
	}
	wiID := created.Msg.WorkItem.Id
	if len(created.Msg.WorkItem.SlaTimers) != 2 ||
		created.Msg.WorkItem.SlaTimers[0].MetricKind != "first_response" ||
		created.Msg.WorkItem.SlaTimers[0].TargetDurationSecs != 900 ||
		created.Msg.WorkItem.SlaTimers[1].MetricKind != "resolution" ||
		created.Msg.WorkItem.SlaTimers[1].TargetDurationSecs != 3600 {
		t.Fatalf("expected SlaPolicy TargetRules to seed first_response(900s) + resolution(3600s), got %+v", created.Msg.WorkItem.SlaTimers)
	}

	// Pin LastResumedAt to a deterministic base time and focus on the 3600s resolution timer
	t0 := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	state.mu.Lock()
	state.calendars[id.DemoTenantOsloLogisticsID] = nil // 24x7 deterministic test clock
	state.workItems[wiID].SlaTimers[0].CompletedAt = timestamppb.New(t0)
	state.workItems[wiID].SlaTimers[0].ClockRunning = false
	state.workItems[wiID].SlaTimers[1].TargetDurationSecs = 3600
	state.workItems[wiID].SlaTimers[1].LastResumedAt = timestamppb.New(t0)
	state.mu.Unlock()

	// Verify 4 sub-second 500ms ticks accumulate exactly 2 active seconds (zero fractional truncation loss!)
	for step := 1; step <= 4; step++ {
		_, _ = state.TickSLATimersAt(ctx, t0.Add(time.Duration(step)*500*time.Millisecond))
	}
	state.mu.RLock()
	subSecAccum := state.workItems[wiID].SlaTimers[1].AccumulatedActiveSecs
	state.mu.RUnlock()
	if subSecAccum != 2 {
		t.Fatalf("expected 4x500ms ticks to accumulate exactly 2 whole seconds, got %d", subSecAccum)
	}

	filterWI := func(evs []sla.Escalation) []sla.Escalation {
		var out []sla.Escalation
		for _, e := range evs {
			if e.WorkItemID == wiID {
				out = append(out, e)
			}
		}
		return out
	}

	// Advance to t0+46 minutes (2760s = 76.6%) -> triggers warned_75
	raw75, err := state.TickSLATimersAt(ctx, t0.Add(46*time.Minute))
	ev75 := filterWI(raw75)
	if err != nil || len(ev75) != 1 || ev75[0].ThresholdKind != "warned_75" {
		t.Fatalf("expected warned_75 escalation, got err=%v ev=%+v", err, ev75)
	}

	// Transition under the same virtual clock as the SLA ticks.
	transitionAt := func(at time.Time, req *v1.TransitionWorkItemRequest) error {
		var result error
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(at))
			token, err := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_operator", "", time.Hour, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			state.mu.RLock()
			req.ExpectedVersion = state.workItems[wiID].Version
			state.mu.RUnlock()
			_, result = NewControlPlaneServer(state).TransitionWorkItem(t.Context(), v101AuthReq(req, token))
		})
		return result
	}
	// Transition to AWAITING_CLIENT_INFO (normalized to `held` in PauseOnStates!) for 2 hours -> clock MUST NOT advance!
	err = transitionAt(t0.Add(46*time.Minute), &v1.TransitionWorkItemRequest{
		IdempotencyKey:       "m3-sla-pause",
		TenantId:             id.DemoTenantOsloLogisticsID,
		WorkItemId:           wiID,
		TargetLifecycleState: "AWAITING_CLIENT_INFO",
		StatusChangeReason:   "Awaiting customer logs",
	})
	if err != nil {
		t.Fatalf("TransitionWorkItem(AWAITING_CLIENT_INFO): %v", err)
	}
	if pausedEv, _ := state.TickSLATimersAt(ctx, t0.Add(46*time.Minute)); len(filterWI(pausedEv)) != 0 {
		t.Fatalf("expected 0 escalations on pause tick, got %+v", filterWI(pausedEv))
	}
	if pausedEv2, _ := state.TickSLATimersAt(ctx, t0.Add(166*time.Minute)); len(filterWI(pausedEv2)) != 0 {
		t.Fatalf("expected paused SLA clock not to breach during 2h customer wait, got %+v", filterWI(pausedEv2))
	}

	// Resume to IN_PROGRESS at t0+166m, then advance +15m (2760 + 900 = 3660s >= 3600s) -> breached!
	err = transitionAt(t0.Add(166*time.Minute), &v1.TransitionWorkItemRequest{
		IdempotencyKey:       "m3-sla-resume",
		TenantId:             id.DemoTenantOsloLogisticsID,
		WorkItemId:           wiID,
		TargetLifecycleState: "IN_PROGRESS",
		StatusChangeReason:   "Customer logs received",
	})
	if err != nil {
		t.Fatalf("TransitionWorkItem(IN_PROGRESS): %v", err)
	}
	_, _ = state.TickSLATimersAt(ctx, t0.Add(166*time.Minute)) // Resume clock
	rawBreach, err := state.TickSLATimersAt(ctx, t0.Add(181*time.Minute))
	evBreach := filterWI(rawBreach)
	if err != nil || len(evBreach) != 1 || evBreach[0].ThresholdKind != "breached" {
		t.Fatalf("expected breached escalation after resume, got err=%v ev=%+v", err, evBreach)
	}
}

func TestTMFHubSignedCloudEventsDeadLetterReplayAndHybridRAGGDPRReembed(t *testing.T) {
	ctx := context.Background()

	// 0. Verify IPv6 transition & AWS EKS Pod Identity & RFC1918 SSRF guards in default/dev profile (`C-10`, `H-14`)
	for _, blockedIP := range []string{
		"169.254.169.254",
		"10.0.0.8",
		"127.0.0.1",
		"fd00:ec2::254",
		"64:ff9b::a9fe:a9fe", // NAT64 IMDS
		"64:ff9b::0a00:0001", // NAT64 10.0.0.1
		"2002:a9fe:a9fe::1",  // 6to4 IMDS
		"::ffff:192.168.1.5", // IPv4-mapped RFC1918
	} {
		addr := netip.MustParseAddr(blockedIP)
		if err := validateWebhookIP(addr, true); err == nil {
			t.Fatalf("expected validateWebhookIP(%q, blockPrivate=true) to fail closed", blockedIP)
		}
	}
	if err := ValidateHubCallbackURLAtRegistration("http://10.0.0.8/webhook", false, true); err == nil {
		t.Fatal("expected literal RFC1918 callback_url to be rejected at registration when AllowLoopbackWebhooksForTest=false")
	}
	if err := ValidateHubCallbackURLAtRegistration("https://metadata.google.internal/computeMetadata/v1/", true, false); err == nil {
		t.Fatal("expected metadata.google.internal callback_url to be rejected unconditionally at registration")
	}

	var embedHits atomic.Int32
	var failEmbedder atomic.Bool
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		embedHits.Add(1)
		if failEmbedder.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Input string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.Contains(req.Input, "@") {
			t.Errorf("unredacted email reached BAAI/bge-m3 server: %s", req.Input)
		}
		vec := rag.DeterministicSemanticEmbed1024(req.Input)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{{"embedding": vec}},
		})
	}))
	defer embedSrv.Close()

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Drivers.EmbeddingEndpoint = embedSrv.URL
	state, err := NewStateWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	state.AllowLoopbackWebhooksForTest = true
	cpSrv := httptest.NewServer(NewControlPlaneServer(state).Handler())
	defer cpSrv.Close()

	astridOpt, _ := bearerOption(t, state, id.DemoActorAstridID, "msp_operator", "")
	leadOpt, _ := bearerOption(t, state, id.DemoActorErikID, "msp_lead", "")
	catClient := openmspv1connect.NewCatalogServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	opsClient := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	partyClient := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, leadOpt)
	hubClient := openmspv1connect.NewEventHubServiceClient(cpSrv.Client(), cpSrv.URL, leadOpt)

	// 1. Seed OpenBao KV v2 secret and verify unbound worker secret exfiltration is blocked (`M3H-Q1`)
	secretURI := "openbao://tenants/" + id.DemoTenantOsloLogisticsID + "/hub-hmac"
	const webhookSecret = "oslo-cloudevents-hmac-secret-2026"
	if err := state.KMS.WriteTenantKVSecret(ctx, "secret", id.DemoTenantOsloLogisticsID, secretURI, map[string]string{
		"hmac_secret": webhookSecret,
	}); err != nil {
		t.Fatalf("WriteTenantKVSecret: %v", err)
	}

	_, osloWorkerJWT := bearerOption(t, state, id.CanonicalOrV5("actor", "worker-oslo"), "agent_worker", id.DemoTenantOsloLogisticsID)
	leaseBody, _ := json.Marshal(map[string]string{
		"tenant_id":      id.DemoTenantOsloLogisticsID,
		"secret_ref_uri": secretURI,
	})
	leaseReq, _ := http.NewRequest(http.MethodPost, cpSrv.URL+"/internal/v1/kms/openbao-secret/lease", bytes.NewReader(leaseBody))
	leaseReq.Header.Set("Authorization", "Bearer "+osloWorkerJWT)
	leaseReq.Header.Set("Content-Type", "application/json")
	leaseResp, err := cpSrv.Client().Do(leaseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer leaseResp.Body.Close()
	if leaseResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when attempting unbound OpenBao KV lease without connector_binding_id and agent_execution_id (M3H-Q1), got %d", leaseResp.StatusCode)
	}

	// 2. Hybrid RRF RAG + GDPR Art. 17 Subject Re-embedding AND Fail-Safe Vector Clearing (`H-12`)
	subjResp, err := partyClient.UpsertSubject(ctx, connect.NewRequest(&v1.UpsertSubjectRequest{
		IdempotencyKey: "m3-rag-subj",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Email:          "rag.author@oslologistics.no",
		DisplayName:    "RAG Author",
	}))
	if err != nil {
		t.Fatalf("UpsertSubject: %v", err)
	}
	subjID := subjResp.Msg.SubjectPseudonymId

	subj2Resp, err := partyClient.UpsertSubject(ctx, connect.NewRequest(&v1.UpsertSubjectRequest{
		IdempotencyKey: "m3-rag-subj-2",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Email:          "offline.author@oslologistics.no",
		DisplayName:    "Offline Embed Author",
	}))
	if err != nil {
		t.Fatalf("UpsertSubject(2): %v", err)
	}
	subj2ID := subj2Resp.Msg.SubjectPseudonymId

	kb1, err := catClient.UpsertKnowledgeEntry(ctx, connect.NewRequest(&v1.UpsertKnowledgeEntryRequest{
		IdempotencyKey: "m3-kb-1",
		TenantId:       id.DemoTenantOsloLogisticsID,
		EntryKind:      "runbook",
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Title:          "ArgoCD Checkout Gateway 5xx Rollback Procedure",
		BodyMarkdown:   "Authored by rag.author@oslologistics.no: inspect `DB_POOL_MAX` regression and execute `argocd.rollbackToRevision`.",
	}))
	if err != nil {
		t.Fatalf("UpsertKnowledgeEntry(1): %v", err)
	}
	kbMSP, err := catClient.UpsertKnowledgeEntry(ctx, connect.NewRequest(&v1.UpsertKnowledgeEntryRequest{
		IdempotencyKey: "m3-kb-msp",
		TenantId:       id.DemoTenantOsloLogisticsID,
		EntryKind:      "postmortem",
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		Title:          "MSP Escalation Note for offline.author@oslologistics.no",
		BodyMarkdown:   "Internal note mentioning offline.author@oslologistics.no on WireGuard gateway.",
	}))
	if err != nil {
		t.Fatalf("UpsertKnowledgeEntry(msp): %v", err)
	}
	_, err = catClient.UpsertKnowledgeEntry(ctx, connect.NewRequest(&v1.UpsertKnowledgeEntryRequest{
		IdempotencyKey: "m3-kb-2",
		TenantId:       id.DemoTenantOsloLogisticsID,
		EntryKind:      "faq",
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		Title:          "VPN Split-Tunnel Laptop Configuration",
		BodyMarkdown:   "Steps for configuring WireGuard split-tunnel profiles on macOS laptops.",
	}))
	if err != nil {
		t.Fatalf("UpsertKnowledgeEntry(2): %v", err)
	}

	if embedHits.Load() < 3 {
		t.Fatalf("expected live BAAI/bge-m3 server to be called for runbook embeddings, got %d hits", embedHits.Load())
	}

	searchRes, err := catClient.SearchKnowledgeEntries(ctx, connect.NewRequest(&v1.SearchKnowledgeEntriesRequest{
		TenantId:  id.DemoTenantOsloLogisticsID,
		QueryText: "ArgoCD DB_POOL_MAX 5xx rollback",
		TopK:      5,
	}))
	if err != nil || len(searchRes.Msg.Results) < 1 {
		t.Fatalf("SearchKnowledgeEntries failed: err=%v count=%d", err, len(searchRes.Msg.GetResults()))
	}
	if searchRes.Msg.Results[0].Id != kb1.Msg.KnowledgeEntryId {
		t.Fatalf("expected ArgoCD runbook ranked #1 by Hybrid RRF, got %s (%s)", searchRes.Msg.Results[0].Id, searchRes.Msg.Results[0].Title)
	}

	// GDPR Art. 17 erasure #1 (healthy embedder): scrubs subject token and re-embeds!
	_, err = partyClient.EraseSubjectPii(ctx, connect.NewRequest(&v1.EraseSubjectPiiRequest{
		ExpectedProfileVersion: subjResp.Msg.ProfileVersion,
		IdempotencyKey:         "m3-gdpr-erase-1",
		TenantId:               id.DemoTenantOsloLogisticsID,
		SubjectPseudonymId:     subjID,
		GdprRequestReference:   "GDPR-2026-991",
	}))
	if err != nil {
		t.Fatalf("EraseSubjectPii(1): %v", err)
	}
	afterKB, err := catClient.GetKnowledgeEntry(ctx, connect.NewRequest(&v1.GetKnowledgeEntryRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		KnowledgeEntryId: kb1.Msg.KnowledgeEntryId,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(afterKB.Msg.Entry.BodyTokenizedMarkdown, "[ERASED_GDPR_ART17]") || strings.Contains(afterKB.Msg.Entry.BodyTokenizedMarkdown, subjID) {
		t.Fatalf("expected GDPR Art. 17 erasure to scrub subject token, got: %s", afterKB.Msg.Entry.BodyTokenizedMarkdown)
	}

	// GDPR Art. 17 erasure #2 (offline embedder + triggered by `client_admin` against an `msp_internal` entry!):
	// MUST scrub title + body AND purge the stale vector (`NULL` vector fallback, `H-12`)!
	failEmbedder.Store(true)
	osloAdminOpt, _ := bearerOption(t, state, id.DemoActorHenrikID, "client_admin", id.DemoTenantOsloLogisticsID)
	osloAdminParty := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, osloAdminOpt)
	_, err = osloAdminParty.EraseSubjectPii(ctx, connect.NewRequest(&v1.EraseSubjectPiiRequest{
		ExpectedProfileVersion: subj2Resp.Msg.ProfileVersion,
		IdempotencyKey:         "m3-gdpr-erase-offline",
		TenantId:               id.DemoTenantOsloLogisticsID,
		SubjectPseudonymId:     subj2ID,
		GdprRequestReference:   "GDPR-2026-992",
	}))
	failEmbedder.Store(false)
	if err != nil {
		t.Fatalf("EraseSubjectPii(offline embedder): %v", err)
	}
	afterMSP, err := catClient.GetKnowledgeEntry(ctx, connect.NewRequest(&v1.GetKnowledgeEntryRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		KnowledgeEntryId: kbMSP.Msg.KnowledgeEntryId,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(afterMSP.Msg.Entry.Title, subj2ID) || strings.Contains(afterMSP.Msg.Entry.BodyTokenizedMarkdown, subj2ID) {
		t.Fatalf("expected client_admin GDPR Art. 17 erasure to scrub msp_internal entry title & body, got title=%q body=%q", afterMSP.Msg.Entry.Title, afterMSP.Msg.Entry.BodyTokenizedMarkdown)
	}
	state.mu.RLock()
	_, hasStaleVec := state.knowledgeEmbeddings[kbMSP.Msg.KnowledgeEntryId]
	state.mu.RUnlock()
	if hasStaleVec {
		t.Fatal("expected stale unredacted vector to be purged (NULL fallback) when BAAI/bge-m3 fails during GDPR Art. 17 erasure")
	}

	// 3. TMF `/hub` Signed CloudEvents Delivery -> `msp_internal` drop -> Exponential Backoff -> Dead Letter -> Replay!
	var shouldSucceed atomic.Bool
	var verifiedDeliveries atomic.Int32
	webhookReceiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !shouldSucceed.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		tsHeader := r.Header.Get("X-OpenMSP-Delivery-Timestamp")
		sigHeader := r.Header.Get("X-OpenMSP-Signature-256")
		tsUnix, _ := strconv.ParseInt(tsHeader, 10, 64)
		expectedSig := ComputeWebhookHMACSignature256(webhookSecret, tsUnix, raw)
		if sigHeader != expectedSig {
			t.Errorf("webhook HMAC mismatch: got %s want %s", sigHeader, expectedSig)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ce map[string]any
		_ = json.Unmarshal(raw, &ce)
		if ce["specversion"] != "1.0" || ce["subject"] != "TMF642" {
			t.Errorf("unexpected CloudEvents 1.0 envelope: %+v", ce)
		}
		verifiedDeliveries.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer webhookReceiver.Close()

	// Verify `msp_internal` WorkItems NEVER enqueue TMF621 webhooks (`C-10`)
	tmf621Sub, err := hubClient.RegisterHubSubscription(ctx, connect.NewRequest(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey: "m3-hub-tmf621",
		TenantId:       id.DemoTenantOsloLogisticsID,
		TmfApiCode:     "TMF621",
		CallbackUrl:    webhookReceiver.URL + "/tickets",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, mspWiErr := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		IdempotencyKey: "m3-msp-secret-wi",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		Title:          "CONFIDENTIAL MSP internal capacity investigation",
	})); mspWiErr != nil {
		t.Fatal(mspWiErr)
	}
	tmf621Delivs, _ := hubClient.ListWebhookDeliveries(ctx, connect.NewRequest(&v1.ListWebhookDeliveriesRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: tmf621Sub.Msg.Subscription.Id,
	}))
	if len(tmf621Delivs.Msg.GetDeliveries()) != 0 {
		t.Fatalf("expected 0 webhook deliveries for VISIBILITY_TIER_MSP_INTERNAL WorkItem (C-10), got %d", len(tmf621Delivs.Msg.GetDeliveries()))
	}

	subRes, err := hubClient.RegisterHubSubscription(ctx, connect.NewRequest(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey:   "m3-hub-sub-1",
		TenantId:         id.DemoTenantOsloLogisticsID,
		TmfApiCode:       "TMF642",
		CallbackUrl:      webhookReceiver.URL + "/events",
		HmacSecretRefUri: secretURI,
	}))
	if err != nil {
		t.Fatalf("RegisterHubSubscription: %v", err)
	}
	subID := subRes.Msg.Subscription.Id

	// Also verify IMDS SSRF callback is blocked before HTTP dial even when AllowLoopbackWebhooksForTest is true
	imdsSub, err := hubClient.RegisterHubSubscription(ctx, connect.NewRequest(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey: "m3-hub-imds",
		TenantId:       id.DemoTenantOsloLogisticsID,
		TmfApiCode:     "TMF642",
		CallbackUrl:    "http://169.254.169.254/latest/meta-data/",
	}))
	if err != nil {
		t.Fatal(err)
	}

	_, err = opsClient.IngestAlarm(ctx, connect.NewRequest(&v1.IngestAlarmRequest{
		IdempotencyKey:      "m3-hub-alm-1",
		TenantId:            id.DemoTenantOsloLogisticsID,
		ExternalAlarmId:     "alm-wh-1",
		DedupFingerprint:    "fp-wh-1",
		PerceivedSeverity:   v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		ProbableCause:       "ThresholdCrossed",
		SpecificProblem:     "5xx spike",
		AffectedResourceUri: "sid:resource:k8s:oslo:deploy/api",
	}))
	if err != nil {
		t.Fatalf("IngestAlarm: %v", err)
	}

	// Drive 3 failing attempts into `dead_letter`
	baseNow := time.Now().UTC()
	_, _, _ = state.ProcessPendingWebhooksAt(ctx, baseNow)
	_, _, _ = state.ProcessPendingWebhooksAt(ctx, baseNow.Add(5*time.Second))
	_, _, _ = state.ProcessPendingWebhooksAt(ctx, baseNow.Add(20*time.Second))

	delivs, err := hubClient.ListWebhookDeliveries(ctx, connect.NewRequest(&v1.ListWebhookDeliveriesRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: subID,
		Status:         "dead_letter",
	}))
	if err != nil || len(delivs.Msg.Deliveries) != 1 || delivs.Msg.Deliveries[0].Status != "dead_letter" {
		t.Fatalf("expected delivery in dead_letter after 3 failed attempts, got err=%v delivs=%+v", err, delivs.Msg.GetDeliveries())
	}

	imdsDelivs, _ := hubClient.ListWebhookDeliveries(ctx, connect.NewRequest(&v1.ListWebhookDeliveriesRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: imdsSub.Msg.Subscription.Id,
	}))
	if len(imdsDelivs.Msg.GetDeliveries()) != 1 || imdsDelivs.Msg.Deliveries[0].Status != "dead_letter" || imdsDelivs.Msg.Deliveries[0].LastHttpStatus != 0 {
		t.Fatalf("expected IMDS 169.254.169.254 callback to be SSRF-blocked before HTTP dial, got %+v", imdsDelivs.Msg.GetDeliveries())
	}

	// Heal receiver and call ReplayDeadLetterDeliveries -> immediately delivers signed CloudEvent!
	shouldSucceed.Store(true)
	replayed, err := hubClient.ReplayDeadLetterDeliveries(ctx, connect.NewRequest(&v1.ReplayDeadLetterDeliveriesRequest{
		IdempotencyKey: "m3-replay-1",
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: subID,
	}))
	if err != nil || replayed.Msg.RequeuedCount != 1 {
		t.Fatalf("ReplayDeadLetterDeliveries failed: err=%v count=%d", err, replayed.Msg.GetRequeuedCount())
	}
	if verifiedDeliveries.Load() != 1 {
		t.Fatalf("expected 1 HMAC-verified CloudEvents 1.0 webhook delivery after replay, got %d", verifiedDeliveries.Load())
	}
	delivsAfter, _ := hubClient.ListWebhookDeliveries(ctx, connect.NewRequest(&v1.ListWebhookDeliveriesRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: subID,
		Status:         "delivered",
	}))
	if len(delivsAfter.Msg.GetDeliveries()) != 1 || delivsAfter.Msg.Deliveries[0].Status != "delivered" {
		t.Fatalf("expected status delivered after replay, got %+v", delivsAfter.Msg.GetDeliveries())
	}
}

func TestSLABusinessCalendarDeadlineProjectionPausedPrefixAndTypedDelta(t *testing.T) {
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)

	winJSON := `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`
	cal := &v1.BusinessCalendar{
		Id:                id.NewV7(),
		TenantId:          id.DemoTenantOsloLogisticsID,
		Name:              "UTC Mon-Fri 08-17",
		IanaTimezone:      "UTC",
		WeeklyWindowsJson: winJSON,
	}
	pol := &v1.SlaPolicy{
		Id:            id.NewV7(),
		TenantId:      id.DemoTenantOsloLogisticsID,
		Name:          "B18 60m Resolution",
		TierCode:      "gold",
		CalendarId:    cal.Id,
		PauseOnStates: []string{"held", "pending"},
		TargetRules: []*v1.SlaTargetRule{
			{
				Kind:                 v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
				Priority:             1,
				ResolutionTargetSecs: 3600,
			},
		},
	}

	// B18: Friday 2026-05-15 16:30 UTC + 60 business minutes -> Monday 2026-05-18 08:30 UTC (NOT Friday 17:30!)
	fri1630 := time.Date(2026, 5, 15, 16, 30, 0, 0, time.UTC)
	fri1631 := time.Date(2026, 5, 15, 16, 31, 0, 0, time.UTC)
	wantMon0830 := time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)

	schedule, scheduleErr := newSLASchedule(pol, cal)
	if scheduleErr != nil {
		t.Fatal(scheduleErr)
	}
	timers := schedule.initialTimers(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, 1, "OPEN", timestamppb.New(fri1630))
	if len(timers) != 1 || !timers[0].ProjectedBreachAt.AsTime().Equal(wantMon0830) {
		t.Fatalf("B18: expected initial projected breach %v, got %+v", wantMon0830, timers)
	}

	// Populate 1,024 paused work items plus 1 active work item to verify paused prefix never starves active SLA scanning.
	wiActiveID := id.NewV7()
	state.mu.Lock()
	state.calendars[id.DemoTenantOsloLogisticsID] = []*v1.BusinessCalendar{cal}
	state.slaPolicies[id.DemoTenantOsloLogisticsID] = []*v1.SlaPolicy{pol}
	for i := 0; i < 1024; i++ {
		pid := id.NewV7()
		state.workItems[pid] = &v1.WorkItem{
			Id:             pid,
			TenantId:       id.DemoTenantOsloLogisticsID,
			Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			DisplayKey:     fmt.Sprintf("INC-PAUSED-%d", i),
			LifecycleState: "AWAITING_CLIENT_INFO",
			Priority:       2,
			SlaPolicyId:    pol.Id,
			Version:        1,
			SlaTimers: []*v1.SlaTimerSnapshot{
				{
					MetricKind:         "resolution",
					TargetDurationSecs: 3600,
					ClockRunning:       false,
					LastResumedAt:      timestamppb.New(fri1630),
					PausedAt:           timestamppb.New(fri1630),
				},
			},
		}
	}
	state.workItems[wiActiveID] = &v1.WorkItem{
		Id:             wiActiveID,
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:     "INC-ACTIVE-B18",
		LifecycleState: "OPEN",
		Priority:       1,
		SlaPolicyId:    pol.Id,
		Version:        1,
		SlaTimers:      timers,
	}
	state.mu.Unlock()

	if _, err := state.TickSLATimersAt(ctx, fri1631); err != nil {
		t.Fatalf("TickSLATimersAt(16:31): %v", err)
	}
	state.mu.RLock()
	activeTimer := state.workItems[wiActiveID].SlaTimers[0]
	gotProj := activeTimer.ProjectedBreachAt.AsTime().UTC()
	gotActive := activeTimer.AccumulatedActiveSecs
	state.mu.RUnlock()
	if gotActive != 60 || !gotProj.Equal(wantMon0830) {
		t.Fatalf("B18: at Friday 16:31 expected active=60s and projected=%v, got active=%ds projected=%v", wantMon0830, gotActive, gotProj)
	}

	// Week-long outage gap (Friday 16:31 -> next Monday 2026-05-25 08:30): MUST accrue full business time & breach + emit typed SLA_TIMER_UPDATE delta (B12)!
	nextMon := time.Date(2026, 5, 25, 8, 30, 0, 0, time.UTC)
	evs, err := state.TickSLATimersAt(ctx, nextMon)
	if err != nil {
		t.Fatalf("TickSLATimersAt(week gap): %v", err)
	}
	foundBreach := false
	for _, ev := range evs {
		if ev.WorkItemID == wiActiveID && ev.ThresholdKind == "breached" {
			foundBreach = true
			break
		}
	}
	if !foundBreach {
		t.Fatalf("B18: expected active work item after 1,024 paused timers to breach across week gap, got %+v", evs)
	}

	state.mu.RLock()
	foundTypedDelta := false
	for i := 0; i < state.deltaCount; i++ {
		d := state.deltaLog[(state.deltaHead+i)%len(state.deltaLog)]
		if d != nil && d.EntityId == wiActiveID && d.EnvelopeKind == v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_SLA_TIMER_UPDATE && len(d.SlaTimers) == 1 && d.SlaTimers[0].Breached {
			foundTypedDelta = true
			break
		}
	}
	state.mu.RUnlock()
	if !foundTypedDelta {
		t.Fatal("B12: expected SLA escalation in memory mode to emit DELTA_ENVELOPE_KIND_SLA_TIMER_UPDATE delta with SlaTimers")
	}
}

func TestWebhookLosslessQueueCursorBoundaryAndTMFMapping(t *testing.T) {
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)
	state.AllowLoopbackWebhooksForTest = true

	// B21: Verify TMF API routing for TMF638, TMF639, TMF655, TMF656, TMF635 and removal of TMF651
	cases := []struct {
		subject string
		ceType  string
		payload string
		want    string
	}{
		{"openmsp.t1.work_items", "io.openmsp.v1.work_item.upserted", `{"kind":"change"}`, "TMF655"},
		{"openmsp.t1.work_items", "io.openmsp.v1.work_item.upserted", `{"kind":"problem"}`, "TMF656"},
		{"openmsp.t1.work_items", "io.openmsp.v1.work_item.upserted", `{"kind":"service_order"}`, "TMF641"},
		{"openmsp.t1.work_items", "io.openmsp.v1.work_item.upserted", `{"kind":"trouble_ticket"}`, "TMF621"},
		{"openmsp.t1.graph_assertions", "io.openmsp.v1.topology.assertion", `{"SubjectLayer":"customer_facing_service","SubjectURI":"sid:cfs:t1:payments"}`, "TMF638"},
		{"openmsp.t1.graph_assertions", "io.openmsp.v1.topology.assertion", `{"SubjectLayer":"resource_facing_service","SubjectURI":"sid:rfs:t1:gateway"}`, "TMF639"},
		{"openmsp.t1.graph_assertions", "io.openmsp.v1.topology.assertion", `{"SubjectLayer":"resource","SubjectURI":"sid:resource:k8s:deploy/api"}`, "TMF639"},
		{"openmsp.t1.usage", "io.openmsp.v1.metering.usage_statement.generated", `{"billing_period":"2026-03"}`, "TMF635"},
		{"openmsp.t1.approvals", "io.openmsp.v1.approval.created", `{"id":"apr-1"}`, ""},
	}
	for _, tc := range cases {
		if got := mapCollectionOrSubjectToTMFAPI(tc.subject, tc.ceType, []byte(tc.payload)); got != tc.want {
			t.Fatalf("B21: mapCollectionOrSubjectToTMFAPI(%q, %q, %s) = %q, want %q", tc.subject, tc.ceType, tc.payload, got, tc.want)
		}
	}

	// B13: With background reader paused, 513 eligible WAL webhook triggers MUST ALL be buffered (0 dropped!).
	var deliveredCount atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deliveredCount.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer receiver.Close()

	subID := id.NewV7()
	state.mu.Lock()
	state.hubSubscriptions[subID] = &v1.HubSubscription{
		Id:          subID,
		TenantId:    id.DemoTenantOsloLogisticsID,
		TmfApiCode:  "TMF638",
		CallbackUrl: receiver.URL + "/events",
		Active:      true,
	}
	// The event at the registration watermark is already history.
	state.hubSubCreatedSeq[subID] = 500
	state.mu.Unlock()

	for seq := uint64(1); seq <= 513; seq++ {
		state.TriggerWebhookForWALEvent(seq, streaming.RelayedWALEvent{
			TenantID:         id.DemoTenantOsloLogisticsID,
			NATSSubject:      "openmsp." + id.DemoTenantOsloLogisticsID + ".graph_assertions",
			Visibility:       "tenant_internal",
			CEType:           "io.openmsp.v1.topology.assertion",
			TokenizedPayload: []byte(`{"SubjectLayer":"customer_facing_service","SubjectURI":"sid:cfs:oslo:fleet"}`),
		})
	}
	if pending := state.PendingWebhookTriggerCount(); pending != 513 {
		t.Fatalf("B13: expected all 513 triggers buffered while reader paused (zero drops), got %d", pending)
	}

	attempted, delivered, err := state.ProcessPendingWebhooksAt(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("ProcessPendingWebhooksAt: %v", err)
	}
	if attempted != 13 || delivered != 13 || deliveredCount.Load() != 13 {
		t.Fatalf("B13: expected exactly 13 post-registration events (seqs 501..513) delivered, got attempted=%d delivered=%d hits=%d",
			attempted, delivered, deliveredCount.Load())
	}
	state.mu.RLock()
	lastDisp := state.hubSubLastDispatchedSeq[subID]
	state.mu.RUnlock()
	if lastDisp != 513 {
		t.Fatalf("B13: expected hubSubLastDispatchedSeq=513, got %d", lastDisp)
	}
}
