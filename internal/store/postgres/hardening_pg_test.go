package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/metering"
	"github.com/martinthommesen/openmsp/internal/sla"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func openHardeningTestStore(t *testing.T) (*Store, string, string, string, SessionContext) {
	t.Helper()
	adminDSN := os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN")
	appDSN := os.Getenv("OPENMSP_TEST_PG_APP_DSN")
	if adminDSN == "" || appDSN == "" {
		t.Skip("OPENMSP_TEST_PG_ADMIN_DSN / OPENMSP_TEST_PG_APP_DSN not set")
	}
	ctx := context.Background()
	appPass := os.Getenv("OPENMSP_TEST_PG_APP_PASSWORD")
	if appPass == "" {
		appPass = "openmsp_app_pass"
	}
	walPass := os.Getenv("OPENMSP_TEST_PG_WAL_PASSWORD")
	if walPass == "" {
		walPass = "openmsp_wal_pass"
	}
	if err := ApplyMigrations(ctx, adminDSN, appPass, walPass, true, ""); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	localKMS := kms.NewLocalProvider([]byte("0123456789abcdef0123456789abcdef"))
	st, err := NewStore(ctx, appDSN, localKMS)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	provID := id.DeterministicV5("hardening-test-provider")
	rootTID := id.DeterministicV5("hardening-test-root-tenant")
	tid := id.NewV7()
	actorID := id.NewV7()
	adminSess := SessionContext{
		ProviderID:          provID,
		ScopeMode:           "platform_admin",
		ActorRole:           "msp_lead",
		ActorPseudonymID:    actorID,
		AuthorizedTenantIDs: []string{rootTID, tid},
		WriteTenantID:       rootTID,
	}
	prov := &v1.Provider{
		Id:                provID,
		Slug:              "hardening-test-prov",
		DisplayName:       "Test Provider",
		RootInfraTenantId: rootTID,
	}
	rootTenant := &v1.Tenant{
		Id:                  rootTID,
		ProviderId:          provID,
		Slug:                "hardening-test-root",
		DisplayName:         "Root Infra",
		IsProviderRootInfra: true,
		Status:              v1.TenantStatus_TENANT_STATUS_ACTIVE,
		Version:             1,
	}
	if err := st.BootstrapProvider(ctx, adminSess, prov, rootTenant, nil); err != nil {
		t.Fatalf("BootstrapProvider: %v", err)
	}
	tenantSess := adminSess
	tenantSess.WriteTenantID = tid
	custTenant := &v1.Tenant{
		Id:          tid,
		ProviderId:  provID,
		Slug:        "cust-" + tid[len(tid)-12:],
		DisplayName: "Customer Tenant",
		Status:      v1.TenantStatus_TENANT_STATUS_ACTIVE,
		Version:     1,
	}
	if err := st.EnsureTenantIfMissing(ctx, tenantSess, custTenant); err != nil {
		t.Fatalf("EnsureTenantIfMissing: %v", err)
	}
	return st, provID, tid, actorID, tenantSess
}

func TestPG17HardeningWorkItemCASIdempotencyFilteringAndBlueprints(t *testing.T) {
	st, provID, tid, actorID, sess := openHardeningTestStore(t)
	ctx := context.Background()

	// 1. D23: EnsureDatabaseExists is idempotent.
	adminDSN := os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN")
	if err := EnsureDatabaseExists(ctx, adminDSN, "temporal", ""); err != nil {
		t.Fatalf("EnsureDatabaseExists(temporal) 1st: %v", err)
	}
	if err := EnsureDatabaseExists(ctx, adminDSN, "temporal", ""); err != nil {
		t.Fatalf("EnsureDatabaseExists(temporal) 2nd: %v", err)
	}

	// 2. B07/B23/W30/D05: Immutable blueprint minor revisions & non-destructive starter seeding.
	bpRand := id.NewV7()
	bpKey := "vpn-" + bpRand[len(bpRand)-12:]
	bp10 := &v1.Blueprint{
		ProviderId:    provID,
		Key:           bpKey,
		MajorVersion:  1,
		MinorVersion:  0,
		Kind:          v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
		Title:         "VPN v1.0",
		JsonSchema:    `{"type":"object","properties":{"region":{"type":"string"}}}`,
		GitopsManaged: true,
		Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
	}
	if err := st.UpsertBlueprint(ctx, sess, bp10); err != nil {
		t.Fatalf("UpsertBlueprint v1.0: %v", err)
	}
	bp10ID := bp10.Id

	// Publishing v1.1 on same ID struct must preserve v1.0 row and create distinct v1.1 head (`B07`).
	bp11 := &v1.Blueprint{
		Id:            bp10ID,
		ProviderId:    provID,
		Key:           bpKey,
		MajorVersion:  1,
		MinorVersion:  1,
		Kind:          v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
		Title:         "VPN v1.1",
		JsonSchema:    `{"type":"object","properties":{"region":{"type":"string"},"mtu":{"type":"integer"}}}`,
		GitopsManaged: true,
		Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
	}
	if err := st.UpsertBlueprint(ctx, sess, bp11); err != nil {
		t.Fatalf("UpsertBlueprint v1.1: %v", err)
	}
	if bp11.Id == bp10ID {
		t.Fatalf("expected v1.1 to get a distinct UUID from v1.0 (%s)", bp10ID)
	}
	got10, err := st.GetBlueprint(ctx, sess, bp10ID)
	if err != nil || got10.MinorVersion != 0 || got10.Title != "VPN v1.0" {
		t.Fatalf("v1.0 was mutated or lost: got=%+v err=%v", got10, err)
	}
	latestV1, err := st.GetLatestBlueprintByKeyMajor(ctx, sess, provID, "", bpKey, 1)
	if err != nil || latestV1.MinorVersion != 1 || latestV1.Id != bp11.Id {
		t.Fatalf("expected v1.1 to be latest in major 1, got=%+v err=%v", latestV1, err)
	}

	// Non-destructive starter seeding must NOT overwrite existing blueprint (`D05`).
	if err := st.EnsureStarterBlueprintIfMissing(ctx, sess, &v1.Blueprint{
		Id:            bp10ID,
		ProviderId:    provID,
		Key:           bpKey,
		MajorVersion:  1,
		MinorVersion:  0,
		Title:         "CLOBBERED",
		GitopsManaged: false,
	}); err != nil {
		t.Fatalf("EnsureStarterBlueprintIfMissing: %v", err)
	}
	got10After, _ := st.GetBlueprint(ctx, sess, bp10ID)
	if got10After.Title != "VPN v1.0" || !got10After.GitopsManaged {
		t.Fatalf("EnsureStarterBlueprintIfMissing clobbered existing blueprint: %+v", got10After)
	}

	// W30: release_gitops_locks on major v1 must NOT unlock major v2!
	bp20 := &v1.Blueprint{
		ProviderId:    provID,
		Key:           bpKey,
		MajorVersion:  2,
		MinorVersion:  0,
		Title:         "VPN v2.0",
		GitopsManaged: true,
		Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
	}
	if err := st.UpsertBlueprint(ctx, sess, bp20); err != nil {
		t.Fatalf("UpsertBlueprint v2.0: %v", err)
	}
	bp12 := &v1.Blueprint{
		ProviderId:    provID,
		Key:           bpKey,
		MajorVersion:  1,
		MinorVersion:  2,
		Title:         "VPN v1.2 manual override",
		GitopsManaged: false,
		Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
	}
	if broke, err := st.ApplyBlueprintAtomic(ctx, sess, bp12, func(_ []*v1.Blueprint) (bool, error) {
		return true, nil
	}); err != nil || !broke {
		t.Fatalf("ApplyBlueprintAtomic break lock v1: broke=%v err=%v", broke, err)
	}
	got20, _ := st.GetBlueprint(ctx, sess, bp20.Id)
	if !got20.GitopsManaged {
		t.Fatal("W30 violated: breaking GitOps lock on v1 unlocked v2!")
	}

	// 3. B01/B07: CreateWorkItemAtomic with idempotency replay, conflict rejection, and pinned schema.
	ov, err := st.UpsertTenantBlueprintOverride(ctx, sess, &v1.TenantBlueprintOverride{TenantId: tid, ProviderId: provID, BlueprintKey: bpKey, CompatibleMajorVersion: 1, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for version := int32(2); version <= 3; version++ {
		ov, err = st.UpsertTenantBlueprintOverride(ctx, sess, ov)
		if err != nil || ov.OverrideVersion != version {
			t.Fatalf("write override version %d: %v, %v", version, ov, err)
		}
	}
	wiIn := &v1.WorkItem{
		TenantId:             tid,
		Kind:                 v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:                "Original",
		LifecycleState:       "WAITING_CUSTOMER",
		Priority:             2,
		Severity:             v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Visibility:           v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId: actorID,
		BlueprintId:          bp10ID,
		Version:              1,
	}
	cmd := Command{TenantID: tid, ActorID: actorID, Method: "/openmsp.v1.OperationsService/CreateWorkItem", Key: "create-wi-key-1", RequestSHA256: "sha-aaa"}
	create := func(ctx context.Context) (proto.Message, error) {
		wi, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{
			WorkItem: wiIn, Pins: blueprint.Pins{bp10ID: blueprint.Capture(bp10, ov)}, EmitWAL: true,
		})
		return &v1.CreateWorkItemResponse{WorkItem: wi}, err
	}
	var out v1.CreateWorkItemResponse
	first, err := st.ExecuteCommand(ctx, sess, cmd, create, &out)
	if err != nil || first.Replayed {
		t.Fatalf("create: %+v %v", first, err)
	}
	created := out.WorkItem
	if created.LifecycleState != "WAITING_CUSTOMER" {
		t.Fatalf("expected WAITING_CUSTOMER round-trip, got %q", created.LifecycleState)
	}
	fail := func(context.Context) (proto.Message, error) {
		t.Fatal("repeated a committed ticket write")
		return nil, nil
	}
	second, err := st.ExecuteCommand(ctx, sess, cmd, fail, &out)
	replayOut := out.WorkItem
	if err != nil || !second.Replayed || !proto.Equal(created, replayOut) {
		t.Fatalf("replay: %+v %v %v", second, replayOut, err)
	}
	cmd.RequestSHA256 = "sha-bbb"
	if _, err := st.ExecuteCommand(ctx, sess, cmd, fail, &out); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}
	pinned, err := st.GetWorkItemPin(ctx, sess, tid, created.Id)
	if err != nil || pinned.OverrideID != ov.Id || created.PinnedOverrideId != ov.Id || created.PinnedOverrideVersion != 3 || pinned.Major != 1 || pinned.Minor != 0 || pinned.OverrideVersion != 3 {
		t.Fatalf("GetWorkItemPin mismatch: %+v err=%v", pinned, err)
	}

	if err := st.DeleteTenantBlueprintOverride(ctx, sess, ov); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertTenantBlueprintOverride(ctx, sess, ov); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("edit revived removed override: %v", err)
	}
	savedPin, err := st.GetWorkItemPin(ctx, sess, tid, created.Id)
	if err != nil || savedPin != pinned {
		t.Fatalf("deleting override changed historical rules: %+v, %v", savedPin, err)
	}

	// 4. B02: Two stale writers from v1 -> second fails with ErrVersionConflict!
	wA, _ := st.GetWorkItem(ctx, sess, tid, created.Id)
	wB, _ := st.GetWorkItem(ctx, sess, tid, created.Id)
	wA.Title = "Updated"
	wA.Version++
	if _, _, _, err := st.UpdateWorkItemCAS(ctx, sess, UpdateWorkItemCASInput{WorkItem: wA, ExpectedVersion: wA.Version - 1, EmitWAL: true}); err != nil {
		t.Fatalf("writer A v1->v2 failed: %v", err)
	}
	wB.Priority = 1
	wB.Version++
	if _, _, _, err := st.UpdateWorkItemCAS(ctx, sess, UpdateWorkItemCASInput{WorkItem: wB, ExpectedVersion: wB.Version - 1, EmitWAL: true}); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("B02 violated: stale writer B should fail with ErrVersionConflict, got %v", err)
	}
	gotFinal, _ := st.GetWorkItem(ctx, sess, tid, created.Id)
	if gotFinal.Title != "Updated" || gotFinal.Version != 2 {
		t.Fatalf("expected title=Updated v2, got title=%q v%d", gotFinal.Title, gotFinal.Version)
	}

	// 5. B15: SQL-pushed-down filtered & paginated ListWorkItemsFiltered.
	filter, err := NewWorkItemListFilter(&v1.ListWorkItemsRequest{
		Kinds:           []v1.WorkItemKind{v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET},
		LifecycleStates: []string{"WAITING_CUSTOMER"},
		SearchQuery:     "Updated",
	}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	filtered, total, hasMore, err := st.ListWorkItemsFiltered(ctx, sess, filter)
	if err != nil || total != 1 || hasMore || len(filtered) != 1 || filtered[0].Id != created.Id {
		t.Fatalf("ListWorkItemsFiltered mismatch: len=%d total=%d hasMore=%v err=%v", len(filtered), total, hasMore, err)
	}
}

func TestPG17HardeningGraphConcurrencyPresenceMeteringAndFleetMetrics(t *testing.T) {
	st, provID, tid, actorID, sess := openHardeningTestStore(t)
	ctx := context.Background()

	// 1. B10: Concurrent first-discovery on identical node must retain BOTH sources & higher-priority attributes!
	uri := "sid:resource:rtr:" + id.NewV7()[:8]
	marchTime := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	a1 := graph.Assertion{
		TenantID: tid, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: uri,
		SubjectSubtype: "Router", SourceConnector: "discovery-a", SourcePriority: 80,
		Attributes: map[string]any{"display_name": "Router A"}, Now: marchTime,
	}
	a2 := graph.Assertion{
		TenantID: tid, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: uri,
		SubjectSubtype: "Router", SourceConnector: "discovery-b", SourcePriority: 50,
		Attributes: map[string]any{"display_name": "Router B"}, Now: marchTime,
	}
	done := make(chan error, 1)
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := applyGraphAssertionsTx(ctx, tx, sess, []graph.Assertion{a1}); err != nil {
			return err
		}
		go func() { done <- st.UpsertGraphAssertion(ctx, sess, a2) }()
		return waitForBlockedCommand(ctx, tx, done)
	}); err != nil {
		t.Fatalf("tx1 failed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("tx2 failed: %v", err)
	}
	node, found, err := st.GetGraphNode(ctx, sess, tid, uri)
	if err != nil || !found || len(node.ActiveSources) != 2 || node.DisplayName != "Router A" {
		t.Fatalf("B10 violated: found=%v sources=%d display=%q err=%v", found, len(node.ActiveSources), node.DisplayName, err)
	}

	// 2. B16: Transactional AssertTopologyBatch rolls back entire batch when last item fails!
	goodURI := "sid:resource:batch:" + id.NewV7()[:8]
	if _, err := st.AssertTopologyBatch(ctx, sess, []graph.Assertion{
		{TenantID: tid, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: goodURI, SubjectSubtype: "Host", Now: marchTime},
		{TenantID: tid, Kind: "invalid_kind", SubjectLayer: "resource", SubjectURI: goodURI},
	}); err == nil {
		t.Fatal("expected invalid batch to fail")
	}
	if _, exists, _ := st.GetGraphNode(ctx, sess, tid, goodURI); exists {
		t.Fatal("B16 violated: partial batch committed despite later invalid assertion")
	}

	// 3. B24: Post-period rename & retirement must NOT alter March 2026 billed resource count,
	//    and Usage Statements are append-only revisions!
	aprilTime := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC)
	aRename := a1
	aRename.Attributes = map[string]any{"display_name": "Router A Renamed"}
	aRename.Now = aprilTime
	if err := st.UpsertGraphAssertion(ctx, sess, aRename); err != nil {
		t.Fatalf("rename in April failed: %v", err)
	}
	marchStart := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	aprilStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	mayStart := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	juneStart := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	marchMetrics, err := st.AggregateTenantUsageMetrics(ctx, sess, tid, provID, "2026-03", marchStart, aprilStart)
	if err != nil || marchMetrics.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24 violated after April rename: march count=%d err=%v", marchMetrics.DiscoveredSidResourcesCount, err)
	}
	// Now retire BOTH sources in April -> March still 1, May is 0!
	for _, src := range []string{"discovery-a", "discovery-b"} {
		if err := st.UpsertGraphAssertion(ctx, sess, graph.Assertion{
			TenantID: tid, Kind: "node_retire", SubjectLayer: "resource", SubjectURI: uri,
			SourceConnector: src, Now: aprilTime.Add(time.Hour),
		}); err != nil {
			t.Fatalf("retire %s failed: %v", src, err)
		}
	}
	marchAfterRetire, err := st.AggregateTenantUsageMetrics(ctx, sess, tid, provID, "2026-03", marchStart, aprilStart)
	if err != nil || marchAfterRetire.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24 violated after April retire: march count=%d err=%v", marchAfterRetire.DiscoveredSidResourcesCount, err)
	}
	mayAfterRetire, err := st.AggregateTenantUsageMetrics(ctx, sess, tid, provID, "2026-05", mayStart, juneStart)
	if err != nil || mayAfterRetire.DiscoveredSidResourcesCount != 0 {
		t.Fatalf("expected May count=0 after April retire, got %d err=%v", mayAfterRetire.DiscoveredSidResourcesCount, err)
	}

	marchMetrics.Id = id.NewV7()
	marchMetrics.StatementRevision = 1
	marchMetrics.OpenbaoTransitHmac = "vault:v1:rev1"
	marchMetrics.GeneratedAt = timestamppb.New(time.Now().Truncate(time.Second))
	setDigest := func(doc *v1.TenantUsageStatement) {
		t.Helper()
		digest, err := metering.Digest(doc)
		if err != nil {
			t.Fatal(err)
		}
		doc.JcsStatementSha256 = digest
	}
	setDigest(marchMetrics)
	if err := st.InsertTenantUsageStatementRevision(ctx, sess, marchMetrics); err != nil {
		t.Fatal(err)
	}
	second := proto.Clone(marchMetrics).(*v1.TenantUsageStatement)
	second.StatementRevision = 2
	setDigest(second)
	if err := st.InsertTenantUsageStatementRevision(ctx, sess, second); !errors.Is(err, ErrVersionConflict) || second.Id != marchMetrics.Id {
		t.Fatalf("reused statement identity: %v, %v", second, err)
	}
	second.Id = id.NewV7()
	second.StatementRevision = 1
	setDigest(second)
	if err := st.InsertTenantUsageStatementRevision(ctx, sess, second); !errors.Is(err, ErrVersionConflict) || second.StatementRevision != 1 {
		t.Fatalf("stale revision was reassigned: %v, %v", second, err)
	}
	second.StatementRevision = 2
	if err := st.InsertTenantUsageStatementRevision(ctx, sess, second); err == nil {
		t.Fatal("accepted a digest from another revision")
	}
	setDigest(second)
	if err := st.InsertTenantUsageStatementRevision(ctx, sess, second); err != nil {
		t.Fatal(err)
	}
	stored, err := st.GetTenantUsageStatementByID(ctx, sess, tid, second.Id)
	if err != nil || !proto.Equal(second, stored) {
		t.Fatalf("changed statement after insertion: %v, %v", stored, err)
	}

	// 4. D15 & D25: ReadPrometheusFleetMetrics succeeds as non-superuser openmsp_app against real tables & slot!
	if _, err := st.AppendAuditEntry(ctx, sess, AuditAppendInput{
		TenantID: tid, ActorPseudonymID: actorID, ActorKind: "human",
		Action: "test.metric", TargetURI: "openmsp://test", ForensicPayload: map[string]any{"ok": true},
	}); err != nil {
		t.Fatalf("AppendAuditEntry: %v", err)
	}
	fleet, err := st.ReadPrometheusFleetMetrics(ctx, provID)
	if err != nil {
		t.Fatalf("D15 violated: ReadPrometheusFleetMetrics failed: %v", err)
	}
	if !fleet.SlotPresent || fleet.WORMUnanchored < 1 {
		t.Fatalf("D15/D25 mismatch: slotPresent=%v wormUnanchored=%d fleet=%+v", fleet.SlotPresent, fleet.WORMUnanchored, fleet)
	}
	missingSlot, err := st.ReadPrometheusFleetMetricsForSlot(ctx, provID, "nonexistent_slot_xyz")
	if err != nil || missingSlot.SlotPresent {
		t.Fatalf("D25 expected SlotPresent=false for missing slot, got present=%v err=%v", missingSlot.SlotPresent, err)
	}
}

func TestPG17HardeningTraceFramesTwoPhaseMerkleAndOnCallCAS(t *testing.T) {
	st, _, tid, actorID, sess := openHardeningTestStore(t)
	ctx := context.Background()

	// 1. B17: Concurrent trace appends + duplicate frame_id deduplication.
	ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{
		TenantId: tid, EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED, Status: "RUNNING",
	})
	if err != nil {
		t.Fatalf("CreateOrGetAgentExecution: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, aErr := st.AppendAgentTraceFramesAtomic(ctx, sess, tid, ex.Id, []*v1.AgentTraceFrame{
				{FrameId: fmt.Sprintf("frame-%d", idx), Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: fmt.Sprintf("step %d", idx)},
			})
			if aErr != nil {
				errs <- aErr
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent trace append error: %v", e)
	}
	// Duplicate frame_id retry must NOT add a 9th frame!
	if _, err := st.AppendAgentTraceFramesAtomic(ctx, sess, tid, ex.Id, []*v1.AgentTraceFrame{
		{FrameId: "frame-0", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "retry duplicate"},
	}); err != nil {
		t.Fatalf("duplicate frame_id retry failed: %v", err)
	}
	frames, err := st.ListAgentTraceFrames(ctx, sess, tid, ex.Id, 0)
	if err != nil || len(frames) != 8 {
		t.Fatalf("B17 violated: expected 8 unique trace frames, got %d err=%v", len(frames), err)
	}

	// 2. B19 & B20: Two-phase PENDING_SEAL -> SEALED Merkle anchor resumes exact range on retry!
	for i := 0; i < 3; i++ {
		if _, err := st.AppendAuditEntry(ctx, sess, AuditAppendInput{
			TenantID: tid, ActorPseudonymID: actorID, ActorKind: "human",
			Action: fmt.Sprintf("test.audit.%d", i), TargetURI: "openmsp://audit", ForensicPayload: map[string]any{"i": i},
		}); err != nil {
			t.Fatalf("AppendAuditEntry %d: %v", i, err)
		}
	}
	var firstFrom, firstTo int64
	simErr := errors.New("simulated S3 outage")
	_, _, sealErr := st.SealMerkleAnchorWithUpload(ctx, sess, tid, 10, func(fromSeq, toSeq int64, hashes []string, _ int64) (*v1.MerkleAnchorView, error) {
		firstFrom, firstTo = fromSeq, toSeq
		return nil, simErr
	})
	if !errors.Is(sealErr, simErr) || firstFrom != 1 || firstTo != 3 {
		t.Fatalf("expected simulated S3 error after reserving [1..3], got from=%d to=%d err=%v", firstFrom, firstTo, sealErr)
	}
	pending, err := st.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tid)
	if err != nil || len(pending.PendingSeals) != 1 || pending.PendingSeals[0].FromSeq != firstFrom || pending.PendingSeals[0].ToSeq != firstTo || len(pending.SealedAnchors) != 0 {
		t.Fatalf("verification during upload: %v %v", pending, err)
	}
	// Append a 4th entry BEFORE retry -> retry MUST still seal exact [1..3] pending range (`B19`)!
	if _, err := st.AppendAuditEntry(ctx, sess, AuditAppendInput{
		TenantID: tid, ActorPseudonymID: actorID, ActorKind: "human",
		Action: "test.audit.3", TargetURI: "openmsp://audit", ForensicPayload: map[string]any{"i": 3},
	}); err != nil {
		t.Fatalf("AppendAuditEntry 3: %v", err)
	}
	sealedAnchor, nonePending, err := st.SealMerkleAnchorWithUpload(ctx, sess, tid, 10, func(fromSeq, toSeq int64, hashes []string, _ int64) (*v1.MerkleAnchorView, error) {
		if fromSeq != firstFrom || toSeq != firstTo {
			return nil, fmt.Errorf("B19 violated: retry shifted range from [%d..%d] to [%d..%d]", firstFrom, firstTo, fromSeq, toSeq)
		}
		root, rErr := audit.ComputeMerkleRoot(hashes)
		if rErr != nil {
			return nil, rErr
		}
		return &v1.MerkleAnchorView{
			TenantId: tid, FromSeq: fromSeq, ToSeq: toSeq, MerkleRootSha256: root,
			OpenbaoTransitSig: "vault:v1:sig", WormObjectUri: "s3://worm/1-3.json",
			WormBundleSha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		}, nil
	})
	if err != nil || nonePending || sealedAnchor.ToSeq != 3 {
		t.Fatalf("B19 finalize failed: anchor=%+v none=%v err=%v", sealedAnchor, nonePending, err)
	}
	snap, err := st.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tid)
	if err != nil || !snap.ChainIntact || !snap.HMACsVerified || snap.Count != 4 || len(snap.PendingSeals) != 0 || len(snap.SealedAnchors) != 1 {
		t.Fatalf("B20 snapshot failed: snap=%+v err=%v", snap, err)
	}

	// 3. B27 / K25 / K26 / K27: Policy archive/restrict, pinned steps, CAS advancement & notification outbox!
	team := &v1.Team{TenantId: tid, Slug: "sre-oncall-" + id.NewV7()[:6], DisplayName: "SRE On-Call"}
	if err := st.UpsertTeam(ctx, sess, team); err != nil {
		t.Fatalf("UpsertTeam: %v", err)
	}
	pol, err := st.UpsertEscalationPolicy(ctx, sess, &v1.EscalationPolicy{
		TenantId:                tid,
		TeamId:                  team.Id,
		Name:                    "P1 Primary",
		FinalStepTimeoutSeconds: 120,
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: actorID},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "subject", TargetId: actorID},
		},
	})
	if err != nil || pol.FinalStepTimeoutSeconds != 120 {
		t.Fatalf("UpsertEscalationPolicy: %+v err=%v", pol, err)
	}
	reviewed := team.Version
	team.PagingWebhook = "https://pager.invalid/hook"
	if err := st.UpsertTeam(ctx, sess, team); err != nil {
		t.Fatal(err)
	}
	pendingPage := &v1.IncidentPage{
		TenantId:                    tid,
		EscalationPolicyId:          pol.Id,
		PinnedPolicyVersion:         pol.Version,
		TeamId:                      team.Id,
		CurrentStep:                 1,
		CurrentResponderPseudonymId: actorID,
		TemporalWorkflowId:          "wf-page-" + id.NewV7()[:8],
		Summary:                     "Router down",
	}
	if _, _, _, err := st.TriggerIncidentPageAtomicWithNotification(ctx, sess, pendingPage, reviewed, nil, nil, nil); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("committed a page after the team added a webhook: %v", err)
	}
	page, dedup, _, err := st.TriggerIncidentPageAtomicWithNotification(ctx, sess, pendingPage, team.Version, nil, &OnCallNotificationRecord{
		CycleIndex: 0, StepNumber: 1, OperationID: "op-init", WebhookURL: "https://pager.invalid/hook",
	}, nil)
	if err != nil || dedup || page.PinnedPolicyVersion != 1 || page.DeliveryStatus != "SAVED_QUEUED" {
		t.Fatalf("TriggerIncidentPageAtomicWithNotification: page=%+v dedup=%v err=%v", page, dedup, err)
	}
	// Hard delete must fail with ErrPolicyReferencedByPages (`B27`)!
	if _, err := st.DeleteEscalationPolicy(ctx, sess, tid, pol.Id, pol.Version); !errors.Is(err, ErrPolicyReferencedByPages) {
		t.Fatalf("B27 violated: expected ErrPolicyReferencedByPages, got %v", err)
	}
	// Forward step (0, 2) succeeds; duplicate (0, 2) returns Duplicate=true; stale (0, 1) returns ErrStaleEscalationStep (`K26`)!
	advRes, err := st.AdvanceIncidentPageStepCAS(ctx, sess, AdvanceIncidentPageStepInput{
		TenantID: tid, PageID: page.Id, CycleIndex: 0, NextStep: 2, NextResponderID: actorID, OperationID: "op-c0-s2",
		Notification: &OnCallNotificationRecord{WebhookURL: "https://pager.invalid/hook"},
	})
	if err != nil || advRes.Duplicate || advRes.Page.CurrentStep != 2 {
		t.Fatalf("AdvanceIncidentPageStepCAS step 2 failed: res=%+v err=%v", advRes, err)
	}
	dupRes, err := st.AdvanceIncidentPageStepCAS(ctx, sess, AdvanceIncidentPageStepInput{
		TenantID: tid, PageID: page.Id, CycleIndex: 0, NextStep: 2, NextResponderID: actorID, OperationID: "op-c0-s2",
	})
	if err != nil || !dupRes.Duplicate {
		t.Fatalf("expected Duplicate=true on retry, got res=%+v err=%v", dupRes, err)
	}
	if _, err := st.AdvanceIncidentPageStepCAS(ctx, sess, AdvanceIncidentPageStepInput{
		TenantID: tid, PageID: page.Id, CycleIndex: 0, NextStep: 1, NextResponderID: actorID, OperationID: "op-stale",
	}); !errors.Is(err, ErrStaleEscalationStep) {
		t.Fatalf("K26 violated: expected ErrStaleEscalationStep, got %v", err)
	}

	now := time.Now().UTC().Add(time.Minute)
	claim, err := st.ClaimOnCallNotification(ctx, sess, tid, "", now)
	if err != nil || claim == nil || claim.OperationID != "op-c0-s2" {
		t.Fatalf("claim should omit step 1: %+v %v", claim, err)
	}
	if second, err := st.ClaimOnCallNotification(ctx, sess, tid, claim.OperationID, now); err != nil || second != nil {
		t.Fatalf("concurrent claim: %+v %v", second, err)
	}
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE public.oncall_notification_outbox SET claimed_until=now()-interval '1 second' WHERE id=$1", claim.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	retry, err := st.ClaimOnCallNotification(ctx, sess, tid, "", now)
	if err != nil || retry == nil || retry.ClaimID == claim.ClaimID {
		t.Fatalf("lease did not expire: %+v %v", retry, err)
	}
	if saved, err := st.FinishOnCallNotification(ctx, sess, *retry, 200, "", now); err != nil || !saved {
		t.Fatalf("finish: %t, %v", saved, err)
	}
	if saved, err := st.FinishOnCallNotification(ctx, sess, *claim, 503, "late failure", now); err != nil || saved {
		t.Fatalf("late claim was saved: %t, %v", saved, err)
	}
	refreshedPage, err := st.GetIncidentPage(ctx, sess, tid, page.Id)
	if err != nil || refreshedPage.DeliveryStatus != "DELIVERED" {
		t.Fatalf("delivery regressed: %+v %v", refreshedPage, err)
	}
	if after, err := st.ClaimOnCallNotification(ctx, sess, tid, "", now.Add(time.Hour)); err != nil || after != nil {
		t.Fatalf("redelivered: %+v %v", after, err)
	}

	exhaust := AdvanceIncidentPageStepInput{
		TenantID: tid, PageID: page.Id, NextStep: 2, OperationID: "exhausted", Exhausted: true,
		Notification: &OnCallNotificationRecord{WebhookURL: "https://pager.invalid/hook"},
	}
	exhausted, err := st.AdvanceIncidentPageStepCAS(ctx, sess, exhaust)
	if err != nil || exhausted.Page.DeliveryStatus != "SAVED_QUEUED" {
		t.Fatalf("exhaustion lost: %+v %v", exhausted, err)
	}
	terminal, err := st.ClaimOnCallNotification(ctx, sess, tid, "", now)
	if err != nil || terminal == nil || terminal.OperationID != "exhausted" {
		t.Fatalf("missing independent exhaustion receipt: %+v %v", terminal, err)
	}
	if saved, err := st.FinishOnCallNotification(ctx, sess, *terminal, 503, "busy", now); err != nil || !saved {
		t.Fatalf("failed attempt: %t %v", saved, err)
	}
	if _, _, err := st.AcknowledgeIncidentPageAtomic(ctx, sess, tid, page.Id, actorID, true, true, nil, nil); err != nil {
		t.Fatal(err)
	}
	if after, err := st.ClaimOnCallNotification(ctx, sess, tid, "", now.Add(time.Hour)); err != nil || after != nil {
		t.Fatalf("claimed after resolution: %+v %v", after, err)
	}
	var cancelled int
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM public.oncall_notification_outbox WHERE page_id=$1 AND status='CANCELLED'", page.Id).Scan(&cancelled)
	}); err != nil || cancelled != 2 {
		t.Fatalf("expected both stale steps to be cancelled: %d %v", cancelled, err)
	}
}

func TestPG17HardeningSLAProjectionPausedStarvationAlarmDedupAttachmentDeleteAndFailoverSlot(t *testing.T) {
	st, _, tid, actorID, sess := openHardeningTestStore(t)
	ctx := context.Background()

	// 1. D09: Verify PG17 logical replication slot has failover = true and ListPendingDeliveries reads outbox rows.
	adminConn, err := pgx.Connect(ctx, os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer func() { _ = adminConn.Close(ctx) }()
	var slotFailover bool
	if err := adminConn.QueryRow(ctx, `
		SELECT failover
		  FROM pg_replication_slots
		 WHERE slot_name = 'openmsp_jetstream_slot'
		   AND database = current_database()
	`).Scan(&slotFailover); err != nil {
		t.Fatalf("inspect replication slot failover: %v", err)
	}
	if !slotFailover {
		t.Fatal("D09 violated: expected openmsp_jetstream_slot to have failover = true on PostgreSQL 17")
	}

	// 2. B18: Friday 16:31 with 59 business minutes left -> Monday 08:30 UTC, even behind 80 paused timers.
	fri := time.Date(2026, 5, 15, 16, 30, 0, 0, time.UTC)
	oldTime := fri.Add(-48 * time.Hour)
	for i := 0; i < 80; i++ {
		pwi := &v1.WorkItem{
			TenantId: tid, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			Title: fmt.Sprintf("Paused %d", i), LifecycleState: "WAITING_CUSTOMER", Priority: 3,
			Severity: v1.SeverityLevel_SEVERITY_LEVEL_MINOR, Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			RequesterPseudonymId: actorID, Version: 1,
			SlaTimers: []*v1.SlaTimerSnapshot{{
				MetricKind: "resolution", TargetDurationSecs: 3600,
				ClockRunning: false, LastResumedAt: timestamppb.New(oldTime),
				PausedAt: timestamppb.New(oldTime),
			}},
		}
		if _, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{WorkItem: pwi, EmitWAL: false}); err != nil {
			t.Fatalf("seed paused timer %d: %v", i, err)
		}
	}
	calendar, err := st.UpsertBusinessCalendar(ctx, sess, &v1.BusinessCalendar{TenantId: tid, Name: "Mon-Fri", IanaTimezone: "UTC", WeeklyWindowsJson: `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`})
	if err != nil {
		t.Fatal(err)
	}
	pol := &v1.SlaPolicy{TenantId: tid, Name: "Business hours", CalendarId: calendar.Id}
	if err := st.UpsertSlaPolicy(ctx, sess, pol); err != nil {
		t.Fatal(err)
	}
	activeWI := &v1.WorkItem{
		SlaPolicyId: pol.Id,
		TenantId:    tid, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title: "Active Friday Ticket", LifecycleState: "OPEN", Priority: 1,
		Severity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL, Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId: actorID, Version: 1,
		SlaTimers: []*v1.SlaTimerSnapshot{{
			MetricKind: "first_response", TargetDurationSecs: 3600,
			ClockRunning: true, LastResumedAt: timestamppb.New(fri),
		}},
	}
	if _, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{WorkItem: activeWI, EmitWAL: true}); err != nil {
		t.Fatalf("seed active timer: %v", err)
	}
	sysSess := sess
	sysSess.ScopeMode = "system_projector"
	if _, _, err := st.AdvanceTenantSLATimersFromCursor(ctx, sysSess, tid, actorID, fri.Add(time.Minute), SLAScanCursor{}, 0, func(sla.Escalation) ([]byte, error) { return nil, errors.New("unexpected threshold") }); err != nil {
		t.Fatalf("AdvanceTenantSLATimers: %v", err)
	}
	gotActive, err := st.GetWorkItem(ctx, sess, tid, activeWI.Id)
	if err != nil || len(gotActive.SlaTimers) == 0 {
		t.Fatalf("GetWorkItem active SLA: %+v err=%v", gotActive, err)
	}
	wantMon := time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)
	if !gotActive.SlaTimers[0].ProjectedBreachAt.AsTime().Equal(wantMon) {
		t.Fatalf("B18 violated: got projected_breach_at=%s, want %s", gotActive.SlaTimers[0].ProjectedBreachAt.AsTime(), wantMon)
	}

	// 3. B03: Simultaneous duplicate alarms collapse to ONE alarm row, and eligible active incident
	//    lookup ignores completed service orders!
	resURI := "sid:resource:db:" + id.NewV7()[:8]
	completedOrder := &v1.WorkItem{
		TenantId: tid, Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title: "Old Completed Order", LifecycleState: "COMPLETED", Priority: 1,
		PrimaryResourceUri: resURI, Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		RequesterPseudonymId: actorID, Version: 1,
	}
	if _, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{WorkItem: completedOrder, EmitWAL: false}); err != nil {
		t.Fatalf("seed completed order: %v", err)
	}
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := incidentForAlarmTx(ctx, tx, tid, resURI)
		return err
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("completed order eligible for incident: %v", err)
	}
	liveTicket, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{WorkItem: &v1.WorkItem{
		TenantId: tid, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Title: "Live", LifecycleState: "OPEN", Priority: 2, Severity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR, Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, PrimaryResourceUri: resURI, RequesterPseudonymId: actorID, Version: 1,
	}})
	if err != nil {
		t.Fatal(err)
	}
	fp := "fp-" + id.NewV7()[:8]
	var wg sync.WaitGroup
	alarmIDs := make([]string, 4)
	alarmErrs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			al, _, uErr := st.IngestAlarm(ctx, sess, &v1.Alarm{
				TenantId: tid, ExternalAlarmId: "ext-1", DedupFingerprint: fp,
				PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
				AlarmState:        v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
				SpecificProblem:   "CPU spike", AffectedResourceUri: resURI,
			}, []byte(`{"cpu":99}`), nil)
			if uErr != nil {
				alarmErrs[idx] = uErr
				return
			}
			if al.WorkItemId != liveTicket.Id {
				t.Errorf("linked %q instead of %q", al.WorkItemId, liveTicket.Id)
			}
			alarmIDs[idx] = al.Id
		}(i)
	}
	wg.Wait()
	for i, e := range alarmErrs {
		if e != nil {
			t.Fatalf("concurrent IngestAlarm[%d]: %v", i, e)
		}
		if alarmIDs[i] != alarmIDs[0] {
			t.Fatalf("B03 violated: concurrent duplicate alarms minted distinct IDs %q vs %q", alarmIDs[0], alarmIDs[i])
		}
	}

	// 4. B19: Two-phase attachment pending_delete hides attachment BEFORE S3 delete and reaper finishes interrupted deletes!
	attID := id.NewV7()
	pending := &v1.Attachment{
		Id: attID, TenantId: tid, WorkItemId: activeWI.Id,
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		Filename:   "diag.log", ContentType: "text/plain", ByteSize: 128,
		UploadStatus: attachment.Pending, UploadedByPseudonymId: actorID,
	}
	if err := st.ReserveAttachment(ctx, sess, pending); err != nil {
		t.Fatal(err)
	}
	verified, _, err := st.TransitionAttachment(ctx, sess, pending, attachment.Verified, "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Interrupt deletion after the transition and before object storage responds.
	removing, _, err := st.TransitionAttachment(ctx, sess, verified.Attachment, attachment.Deleting, "", nil)
	if err != nil || removing.ObjectKey != attachment.Key(tid, attID) {
		t.Fatalf("delete intent: %v %v", removing, err)
	}
	visible, err := st.ListAttachments(ctx, sess, tid, activeWI.Id)
	if err != nil || len(visible) != 0 {
		t.Fatalf("B19 violated: pending_delete attachment still visible in ListAttachments: len=%d err=%v", len(visible), err)
	}
	claimed, err := st.ClaimExpiredPendingAttachments(ctx, sysSess, time.Now().UTC().Add(-time.Hour), 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != attID {
		t.Fatalf("B19 violated: reaper did not claim pending_delete attachment: %+v err=%v", claimed, err)
	}
	if err := st.FinalizePendingDeleteAttachment(ctx, sysSess, tid, attID); err != nil {
		t.Fatalf("FinalizePendingDeleteAttachment: %v", err)
	}

	// 5. D09: ListPendingDeliveries returns emitted outbox events in order.
	outbox, err := st.ListPendingDeliveries(ctx, 0, 1<<63-1, 50)
	if err != nil || len(outbox) == 0 {
		t.Fatalf("ListPendingDeliveries failed: len=%d err=%v", len(outbox), err)
	}
}

func TestWebhookExcludesRegistrationWatermark(t *testing.T) {
	st, _, tid, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	_, err := st.UpsertHubSubscription(ctx, sess, &v1.HubSubscription{TenantId: tid, TmfApiCode: "TMF638", CallbackUrl: "https://example.test/events", Active: true}, "", 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		seq  uint64
		want int
	}{{499, 0}, {500, 0}, {501, 1}, {501, 0}} {
		got, err := st.EnqueueMatchingHubWebhooks(ctx, sess, tid, "TMF638", "test", tc.seq, []byte("{}"))
		if err != nil || got != tc.want {
			t.Fatalf("sequence %d: enqueued %d, want %d, error %v", tc.seq, got, tc.want, err)
		}
	}
}

func TestPGPortalProjectsSubscriptionsWithinScope(t *testing.T) {
	st, _, tid, _, admin := openHardeningTestStore(t)
	ctx := t.Context()
	requester := SessionContext{ScopeMode: "client_requester", AuthorizedTenantIDs: []string{tid}, ActorPseudonymID: id.NewV7()}
	for _, a := range []graph.Assertion{
		{Kind: "node_upsert", SubjectURI: "sid:party:portal", SubjectLayer: "party"},
		{Kind: "node_upsert", SubjectURI: "sid:cfs:email", SubjectLayer: "customer_facing_service", Attributes: map[string]any{"display_name": "E-mail"}},
		{Kind: "node_upsert", SubjectURI: "sid:cfs:private", SubjectLayer: "customer_facing_service"},
		{Kind: "edge_upsert", SubjectURI: "sid:party:portal", SubjectLayer: "party", Predicate: "SUBSCRIBES_TO", ObjectURI: "sid:cfs:email", ObjectLayer: "customer_facing_service"},
	} {
		a.SourceConnector = "portal-test"
		a.TenantID = tid
		if err := st.UpsertGraphAssertion(ctx, admin, a); err != nil {
			t.Fatal(err)
		}
	}
	if nodes, err := st.ListGraphNodes(ctx, requester, graph.NodeFilter{}); err != nil || len(nodes) != 0 {
		t.Fatalf("operational nodes: %v, %v", nodes, err)
	}
	if services, err := st.PortalServices(ctx, requester, tid); err != nil || len(services) != 1 || services[0].DisplayName != "E-mail" {
		t.Fatalf("subscriptions: %v, %v", services, err)
	}
	requester.AuthorizedTenantIDs = []string{id.NewV7()}
	if services, err := st.PortalServices(ctx, requester, tid); err != nil || len(services) != 0 {
		t.Fatalf("other tenant subscriptions: %v, %v", services, err)
	}
}

func TestPGAuditPageReadsOnlyRequestedWindow(t *testing.T) {
	st, _, tid, actor, sess := openHardeningTestStore(t)
	ctx := context.Background()
	const count = 287
	for i := 0; i < count; i++ {
		if _, err := st.AppendAuditEntry(ctx, sess, AuditAppendInput{
			TenantID: tid, ActorPseudonymID: actor, ActorKind: "human", Action: "audit.page.test", TargetURI: "openmsp://audit", ForensicPayload: map[string]any{"i": i},
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, offset := range []int{0, 100, 200, 300} {
		rows, head, err := st.ListAuditEntriesPaged(ctx, sess, tid, audit.Page{Limit: 100, Descending: true, Offset: int64(offset)}, false)
		if err != nil || head != count || len(rows) != max(0, min(count-offset, 100)) {
			t.Fatalf("offset %d head %d rows %d err %v", offset, head, len(rows), err)
		}
		for i, r := range rows {
			if r.Seal.TenantSeq != int64(count-offset-i) || r.DecryptedForensicPayloadJson != "" {
				t.Fatal("unexpected sequence or payload")
			}
		}
	}
}
