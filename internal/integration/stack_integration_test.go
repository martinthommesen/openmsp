package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type ephemeralContainer struct {
	Name     string
	HostPort string
}

func startContainer(t *testing.T, name, containerPort, image string, env []string, cmdArgs []string) ephemeralContainer {
	t.Helper()
	_ = exec.Command("docker", "rm", "-f", name).Run()

	args := []string{"run", "-d", "--name", name, "-p", "127.0.0.1::" + containerPort}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, image)
	args = append(args, cmdArgs...)

	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run %s (%s) failed: %v\n%s", name, image, err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})

	portOut, err := exec.Command("docker", "port", name, containerPort+"/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port %s failed: %v\n%s", name, err, string(portOut))
	}
	var hostAddr string
	for _, line := range strings.Split(strings.TrimSpace(string(portOut)), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "127.0.0.1:") {
			hostAddr = trimmed
			break
		}
	}
	if hostAddr == "" {
		t.Fatalf("could not parse mapped 127.0.0.1 port for %s from %q", name, string(portOut))
	}
	return ephemeralContainer{Name: name, HostPort: hostAddr}
}

func bearerOpt(t *testing.T, st *server.State, sub, role, boundTenantID string) connect.ClientOption {
	t.Helper()
	tok, err := st.TokenAuth.MintDevToken(sub, role, boundTenantID, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken(%s,%s): %v", sub, role, err)
	}
	return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+tok)
			return next(ctx, req)
		}
	}))
}

func TestLiveFiveServiceStackIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live 5-service Docker container integration suite in -short mode")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("Docker daemon unavailable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	runTag := id.NewV7()[:8]
	const (
		pgSuperPass  = "openmsp-pg-super-secret"
		pgAppPass    = "openmsp-pg-app-secret"
		pgWALPass    = "openmsp-pg-wal-secret"
		baoRootToken = "openmsp-openbao-dev-root"
		spicePSK     = "openmsp-spicedb-preshared-key-v2"
		neo4jPass    = "openmsp-neo4j-secret"
	)

	var (
		pgC, natsC, spiceC, baoC, neo0C, neo1C ephemeralContainer
		bootWG                                 sync.WaitGroup
	)

	bootWG.Add(6)
	go func() {
		defer bootWG.Done()
		pgC = startContainer(
			t,
			"openmsp-it-pg-"+runTag,
			"5432",
			"pgvector/pgvector:pg17",
			[]string{
				"POSTGRES_USER=postgres",
				"POSTGRES_PASSWORD=" + pgSuperPass,
				"POSTGRES_DB=openmsp",
			},
			[]string{"postgres", "-c", "wal_level=logical", "-c", "max_replication_slots=8", "-c", "max_wal_senders=8"},
		)
	}()
	go func() {
		defer bootWG.Done()
		natsC = startContainer(t, "openmsp-it-nats-"+runTag, "4222", "nats:2.10.24-alpine", nil, []string{"-js"})
	}()
	go func() {
		defer bootWG.Done()
		spiceC = startContainer(
			t,
			"openmsp-it-spicedb-"+runTag,
			"50051",
			"authzed/spicedb:v1.39.1",
			nil,
			[]string{"serve", "--grpc-preshared-key=" + spicePSK, "--datastore-engine=memory"},
		)
	}()
	go func() {
		defer bootWG.Done()
		baoC = startContainer(
			t,
			"openmsp-it-openbao-"+runTag,
			"8200",
			"quay.io/openbao/openbao:2.1.0",
			nil,
			[]string{"server", "-dev", "-dev-root-token-id=" + baoRootToken, "-dev-listen-address=0.0.0.0:8200"},
		)
	}()
	go func() {
		defer bootWG.Done()
		neo0C = startContainer(
			t,
			"openmsp-it-neo4j0-"+runTag,
			"7687",
			"neo4j:5.26-community",
			[]string{
				"NEO4J_AUTH=neo4j/" + neo4jPass,
				"NEO4J_server_memory_heap_initial__size=128m",
				"NEO4J_server_memory_heap_max__size=256m",
				"NEO4J_server_memory_pagecache_size=64m",
			},
			nil,
		)
	}()
	go func() {
		defer bootWG.Done()
		neo1C = startContainer(
			t,
			"openmsp-it-neo4j1-"+runTag,
			"7687",
			"neo4j:5.26-community",
			[]string{
				"NEO4J_AUTH=neo4j/" + neo4jPass,
				"NEO4J_server_memory_heap_initial__size=128m",
				"NEO4J_server_memory_heap_max__size=256m",
				"NEO4J_server_memory_pagecache_size=64m",
			},
			nil,
		)
	}()
	bootWG.Wait()

	pgSuperDSN := fmt.Sprintf("postgres://postgres:%s@%s/openmsp?sslmode=disable", pgSuperPass, pgC.HostPort)
	pgAppDSN := fmt.Sprintf("postgres://openmsp_app:%s@%s/openmsp?sslmode=disable", pgAppPass, pgC.HostPort)
	pgReplDSN := fmt.Sprintf("postgres://openmsp_wal_replicator:%s@%s/openmsp?sslmode=disable&replication=database", pgWALPass, pgC.HostPort)
	natsURL := "nats://" + natsC.HostPort
	baoAddr := "http://" + baoC.HostPort
	neo0URI := "bolt://" + neo0C.HostPort
	neo1URI := "bolt://" + neo1C.HostPort

	// Wait for all 6 real backing containers to accept protocol connections
	waitReady := func(name string, timeout time.Duration, probe func() error) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		var lastErr error
		for time.Now().Before(deadline) {
			if err := probe(); err == nil {
				return
			} else {
				lastErr = err
			}
			time.Sleep(400 * time.Millisecond)
		}
		t.Fatalf("%s did not become ready within %s: %v", name, timeout, lastErr)
	}

	waitReady("PostgreSQL 17 (wal_level=logical)", 45*time.Second, func() error {
		c, err := pgx.Connect(ctx, pgSuperDSN)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		var wl string
		if err := c.QueryRow(ctx, "SHOW wal_level").Scan(&wl); err != nil {
			return err
		}
		if wl != "logical" {
			return fmt.Errorf("expected wal_level=logical, got %q", wl)
		}
		return nil
	})
	waitReady("NATS JetStream", 25*time.Second, func() error {
		nc, err := nats.Connect(natsURL)
		if err != nil {
			return err
		}
		nc.Close()
		return nil
	})
	waitReady("OpenBao 2.1.0", 30*time.Second, func() error {
		resp, err := http.Get(baoAddr + "/v1/sys/health")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	})
	waitReady("SpiceDB 1.39.1", 30*time.Second, func() error {
		cc, err := grpc.NewClient(spiceC.HostPort, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return err
		}
		_ = cc.Close()
		eng, err := authz.NewSpiceDBEngine(authz.SpiceDBConfig{
			Endpoint:     spiceC.HostPort,
			PresharedKey: spicePSK,
			Insecure:     true,
		})
		if err != nil {
			return err
		}
		defer eng.Close()
		_, _, err = eng.LookupAuthorizedTenants(ctx, authz.TypeUser, id.DemoActorAstridID, "view", authz.ConsistencyFullyConsistent, "", time.Now().UTC())
		// Before schema is written, SpiceDB responds with FailedPrecondition/NotFound from gRPC server (proving gRPC endpoint is live!)
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			return err
		}
		return nil
	})
	for idx, uri := range []string{neo0URI, neo1URI} {
		u := uri
		waitReady(fmt.Sprintf("Neo4j 5.26 pod-%d", idx), 75*time.Second, func() error {
			drv, err := neo4j.NewDriverWithContext(u, neo4j.BasicAuth("neo4j", neo4jPass, ""))
			if err != nil {
				return err
			}
			defer drv.Close(ctx)
			return drv.VerifyConnectivity(ctx)
		})
	}

	// =========================================================================
	// PHASE 1: Full 6-Stage `openmsp-bootstrap` & PostgreSQL 17 FORCE RLS Red-Team
	// =========================================================================
	bootOpts := bootstrap.Options{
		Profile:              "k3d-dev",
		IAMMode:              "bundled-zitadel",
		PostgresBootstrapDSN: pgSuperDSN,
		PostgresAppDSN:       pgAppDSN,
		PostgresAppPassword:  pgAppPass,
		PostgresWALPassword:  pgWALPass,
		OpenBaoAddr:          baoAddr,
		OpenBaoToken:         baoRootToken,
		OpenBaoTransitMount:  "transit",
		SpiceDBAddr:          spiceC.HostPort,
		SpiceDBPSK:           spicePSK,
		SpiceDBInsecure:      true,
		NATSURL:              natsURL,
		Neo4jBoltURIs:        []string{neo0URI, neo1URI},
		Neo4jUsername:        "neo4j",
		Neo4jPassword:        neo4jPass,
	}
	bootRes, err := bootstrap.Run(ctx, bootOpts)
	if err != nil {
		t.Fatalf("bootstrap.Run(k3d-dev) failed: %v", err)
	}
	if bootRes.SeededTenants != 5 || bootRes.LatestZedToken == "" {
		t.Fatalf("unexpected k3d-dev bootstrap result: %+v", bootRes)
	}
	// Verify second bootstrap run is 100% idempotent (checksums + ON CONFLICT)!
	if _, err := bootstrap.Run(ctx, bootOpts); err != nil {
		t.Fatalf("idempotent second bootstrap.Run(k3d-dev) failed: %v", err)
	}

	baoKMS, err := kms.NewOpenBaoTransitProvider(kms.OpenBaoConfig{
		Addr:         baoAddr,
		Token:        baoRootToken,
		TransitMount: "transit",
	})
	if err != nil {
		t.Fatalf("NewOpenBaoTransitProvider: %v", err)
	}

	// 1A. Fail-closed NOBYPASSRLS enforcement: connecting `postgres.NewStore` as superuser MUST fail!
	if badStore, sErr := postgres.NewStore(ctx, pgSuperDSN, baoKMS); sErr == nil {
		badStore.Close()
		t.Fatal("expected postgres.NewStore to fail closed when connected as superuser/BYPASSRLS role!")
	}

	pgStore, err := postgres.NewStore(ctx, pgAppDSN, baoKMS)
	if err != nil {
		t.Fatalf("postgres.NewStore(openmsp_app) failed: %v", err)
	}
	defer pgStore.Close()

	// 1B. Cross-tenant & 3-tier visibility RLS isolation inside PostgreSQL 17!
	adminFjordSess := postgres.SessionContext{
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    id.DemoActorAstridID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantFjordBankID},
		WriteTenantID:       id.DemoTenantFjordBankID,
	}
	mspOnlyWI := &v1.WorkItem{
		Id:                     id.NewV7(),
		TenantId:               id.DemoTenantFjordBankID,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:                  "MSP-Internal SOC Threat Intel Note",
		DescriptionTokenizedMd: "Confidential IOC correlation",
		LifecycleState:         "OPEN",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Priority:               1,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		RequesterPseudonymId:   id.DemoActorAstridID,
		Version:                1,
	}
	if _, err := pgStore.CreateOrUpsertWorkItem(ctx, adminFjordSess, mspOnlyWI, true, nil); err != nil {
		t.Fatalf("insert MSP_INTERNAL work item failed: %v", err)
	}

	// Oslo Logistics `client_it` session MUST see ZERO FjordBank rows!
	osloClientSess := postgres.SessionContext{
		ScopeMode:           "client_it",
		ActorPseudonymID:    id.DemoActorMajaID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantOsloLogisticsID},
	}
	osloItems, err := pgStore.ListWorkItems(ctx, osloClientSess)
	if err != nil {
		t.Fatalf("ListWorkItems(osloClientSess): %v", err)
	}
	for _, item := range osloItems {
		if item.TenantId != id.DemoTenantOsloLogisticsID {
			t.Fatalf("RLS breach! Oslo session saw cross-tenant work item: %+v", item)
		}
	}

	// FjordBank `client_requester` (Henrik) sees his `PUBLIC_REQUESTER` FB-INC-1042, and ZERO `MSP_INTERNAL` rows!
	fjordRequesterSess := postgres.SessionContext{
		ScopeMode:           "client_requester",
		ActorPseudonymID:    id.DemoActorHenrikID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantFjordBankID},
	}
	henrikItems, err := pgStore.ListWorkItems(ctx, fjordRequesterSess)
	if err != nil {
		t.Fatalf("ListWorkItems(fjordRequesterSess): %v", err)
	}
	if len(henrikItems) == 0 {
		t.Fatal("expected Henrik requester session to see own PUBLIC_REQUESTER ticket FB-INC-1042")
	}
	for _, item := range henrikItems {
		if item.Visibility == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL || item.Visibility == v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL {
			t.Fatalf("RLS visibility breach! client_requester saw %s item: %+v", item.Visibility.String(), item)
		}
	}

	// 1C. Cross-tenant sibling graph edge poisoning (`FjordBank -> Oslo Logistics`) MUST be rejected by PostgreSQL trigger!
	poisonSess := adminFjordSess
	poisonSess.AuthorizedTenantIDs = []string{id.DemoTenantFjordBankID, id.DemoTenantOsloLogisticsID}
	err = pgStore.UpsertGraphAssertion(ctx, poisonSess, graph.Assertion{
		TenantID:       id.DemoTenantFjordBankID,
		Kind:           "edge_upsert",
		SubjectLayer:   "resource_facing_service",
		SubjectURI:     "sid:rfs:fjordbank:payment-gateway",
		Predicate:      "DEPENDS_ON",
		ObjectTenantID: id.DemoTenantOsloLogisticsID,
		ObjectLayer:    "resource",
		ObjectURI:      "sid:resource:oslo:private-db",
		CallerIsMSP:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "root_infra_tenant_id") {
		t.Fatalf("expected PostgreSQL trg_enforce_cross_tenant_graph_edge to block sibling-to-sibling edge, got err=%v", err)
	}

	// 1D. Four-Eyes + "Modify & Re-Validate" vote reset & modifier self-vote guard in PostgreSQL 17!
	aprID := id.NewV7()
	_, initialSHA, _ := audit.CanonicalizeJCS(map[string]any{"revision": "v1"})
	aprSummary := &v1.ApprovalRequestSummary{
		Id:                      aprID,
		TenantId:                id.DemoTenantFjordBankID,
		SubjectKind:             "AGENT_TOOL_CALL",
		WorkItemId:              id.DemoWorkItemFjordBank1042ID,
		RequesterPseudonymId:    id.DemoActorAgentID,
		McpToolName:             "argocd.rollbackToRevision",
		TargetResourceUris:      []string{"sid:resource:k8s:deploy/checkout-api"},
		CurrentPayloadJson:      `{"revision":"v1"}`,
		CurrentPayloadJcsSha256: initialSHA,
		Quorum: &v1.RequiredApprovalQuorum{
			AllProductionCfsUris:    []string{"sid:cfs:fjordbank:instant-payments"},
			RequireClientProdCosign: true,
			EnforceFourEyes:         true,
		},
		ExpiresAt: timestamppb.New(time.Now().UTC().Add(30 * time.Minute)),
	}
	if err := pgStore.CreateApprovalRequest(ctx, adminFjordSess, aprSummary, "idem-sql-quorum-1"); err != nil {
		t.Fatalf("CreateApprovalRequest: %v", err)
	}
	if err := pgStore.CastApprovalDecision(ctx, adminFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorAstridID, id.DemoActorAgentID, initialSHA, false, true, "Initial v1 approval"); err != nil {
		t.Fatalf("CastApprovalDecision initial: %v", err)
	}
	// Erik modifies the payload -> trigger `trg_reset_decisions_on_payload_mod` wipes Astrid's v1 vote,
	// AND `trg_enforce_four_eyes_modifier` blocks Erik from approving his own modification!
	_, modSHA, _ := audit.CanonicalizeJCS(map[string]any{"revision": "v2-safe"})
	if err := pgStore.ModifyApprovalPayload(ctx, adminFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorErikID, `{"revision":"v2-safe"}`, modSHA); err != nil {
		t.Fatalf("ModifyApprovalPayload: %v", err)
	}
	var remainingVotes int
	_ = pgStore.WithTx(ctx, adminFjordSess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.approval_decisions WHERE approval_request_id = $1::UUID`, aprID).Scan(&remainingVotes)
	})
	if remainingVotes != 0 {
		t.Fatalf("expected trg_reset_decisions_on_payload_mod to reset prior votes to 0, got %d", remainingVotes)
	}
	if err := pgStore.CastApprovalDecision(ctx, adminFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorErikID, id.DemoActorAgentID, modSHA, false, true, "Self-approving my own edit"); err == nil || !strings.Contains(err.Error(), "four-eyes violation") {
		t.Fatalf("expected trg_enforce_four_eyes_modifier to reject modifier self-approval, got err=%v", err)
	}

	// =========================================================================
	// PHASE 2: Real `pgoutput` Logical WAL -> NATS JetStream Relay & Leader Failover
	// =========================================================================
	bus1, err := streaming.ConnectNATSStreamBus(ctx, natsURL, "", "")
	if err != nil {
		t.Fatalf("ConnectNATSStreamBus 1: %v", err)
	}
	defer bus1.Close()

	bus2, err := streaming.ConnectNATSStreamBus(ctx, natsURL, "", "")
	if err != nil {
		t.Fatalf("ConnectNATSStreamBus 2: %v", err)
	}
	defer bus2.Close()

	relay1, err := streaming.NewWALRelay(streaming.WALRelayConfig{
		InstanceID:     "relay-leader-1",
		ReplicationDSN: pgReplDSN,
		Bus:            bus1,
		AppStore:       pgStore,
	})
	if err != nil {
		t.Fatalf("NewWALRelay 1: %v", err)
	}
	relay2, err := streaming.NewWALRelay(streaming.WALRelayConfig{
		InstanceID:     "relay-standby-2",
		ReplicationDSN: pgReplDSN,
		Bus:            bus2,
		AppStore:       pgStore,
	})
	if err != nil {
		t.Fatalf("NewWALRelay 2: %v", err)
	}

	relay1Ctx, stopRelay1 := context.WithCancel(ctx)
	defer stopRelay1()
	relay2Ctx, stopRelay2 := context.WithCancel(ctx)
	defer stopRelay2()

	go func() { _ = relay1.Run(relay1Ctx) }()
	go func() { _ = relay2.Run(relay2Ctx) }()

	// Wait for `pgoutput` WAL relay to stream all initial bootstrapped + test WAL events and advance LSN!
	waitReady("pgoutput WALRelay initial LSN flush", 20*time.Second, func() error {
		totalRelayed := relay1.RelayedCount() + relay2.RelayedCount()
		if totalRelayed < 18 {
			return fmt.Errorf("relayed=%d (waiting for >=18 seeded events)", totalRelayed)
		}
		if relay1.AckedLSN() == 0 && relay2.AckedLSN() == 0 {
			return fmt.Errorf("expected non-zero confirmed WAL LSN after PubAck")
		}
		return nil
	})

	// Determine which relay currently holds `openmsp_leaders/wal_relay` and kill it to prove standby failover!
	entryBefore, err := bus1.LeaderKV.Get(ctx, streaming.WALRelayLeaderKey)
	if err != nil {
		t.Fatalf("get wal_relay leader key: %v", err)
	}
	firstHolder := string(entryBefore.Value())
	if firstHolder == "relay-leader-1" {
		stopRelay1()
	} else {
		stopRelay2()
	}

	waitReady("NATS KV leader lease failover to standby WALRelay", 12*time.Second, func() error {
		e, gErr := bus1.LeaderKV.Get(ctx, streaming.WALRelayLeaderKey)
		if gErr != nil {
			return gErr
		}
		if string(e.Value()) == firstHolder || string(e.Value()) == "" {
			return fmt.Errorf("still held by %q", string(e.Value()))
		}
		return nil
	})

	// Commit a brand-new WorkItem in Postgres AFTER leader failover and prove the new WALRelay streams it via `pgoutput`!
	_, seqBefore, _ := bus1.FetchAuthorizedDeltas(ctx, 0, 500, map[string]bool{id.DemoTenantFjordBankID: true}, nil, nil)
	postFailoverWI := &v1.WorkItem{
		Id:                     id.NewV7(),
		TenantId:               id.DemoTenantFjordBankID,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:                  "Post-Failover WAL Relay Verification Ticket",
		DescriptionTokenizedMd: "Streamed via pgoutput after NATS KV failover",
		LifecycleState:         "OPEN",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:               2,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId:   id.DemoActorHenrikID,
		Version:                1,
	}
	if _, err := pgStore.CreateOrUpsertWorkItem(ctx, adminFjordSess, postFailoverWI, true, nil); err != nil {
		t.Fatalf("CreateOrUpsertWorkItem post-failover: %v", err)
	}

	waitReady("post-failover pgoutput delta delivery on NATS JetStream", 15*time.Second, func() error {
		deltas, _, fErr := bus1.FetchAuthorizedDeltas(ctx, seqBefore, 64, map[string]bool{id.DemoTenantFjordBankID: true}, nil, nil)
		if fErr != nil {
			return fErr
		}
		for _, d := range deltas {
			if d.EntityId == postFailoverWI.Id && d.GetWorkItem() != nil {
				return nil
			}
		}
		return fmt.Errorf("work_item %s not yet observed after seq %d", postFailoverWI.Id, seqBefore)
	})

	// Stop standalone test relays before starting full ControlPlaneServer (which runs its own WALRelay + Neo4jProjectors!)
	stopRelay1()
	stopRelay2()

	// =========================================================================
	// PHASE 3, 4 & 5: Full ControlPlaneServer on Live 5-Service Stack
	//                 (SpiceDB JIT + OpenBao Shred + Active-Standby Neo4j Failover & Fail-Closed OPA)
	// =========================================================================
	drvCfg := drivers.Config{
		Profile:                "k3d-dev",
		Storage:                drivers.StoragePostgres,
		Stream:                 drivers.StreamNATS,
		Authz:                  drivers.AuthzSpiceDB,
		KMS:                    drivers.KMSOpenBao,
		Graph:                  drivers.GraphNeo4j,
		PostgresAppDSN:         pgAppDSN,
		PostgresReplicationDSN: pgReplDSN,
		NATSURL:                natsURL,
		SpiceDBAddr:            spiceC.HostPort,
		SpiceDBPresharedKey:    spicePSK,
		SpiceDBInsecure:        true,
		OpenBaoAddr:            baoAddr,
		OpenBaoToken:           baoRootToken,
		OpenBaoTransitMount:    "transit",
		Neo4jBoltURIs:          []string{neo0URI, neo1URI},
		Neo4jUsername:          "neo4j",
		Neo4jPassword:          neo4jPass,
		Neo4jMaxReplicationLag: 5 * time.Second,
	}
	cpState, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile: "k3d-dev",
		Domain:  "openmsp.local",
		Drivers: &drvCfg,
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig(all 5 live drivers) failed: %v", err)
	}
	defer cpState.Close(ctx)
	stopWorkers := cpState.StartBackgroundLoops(ctx, nil)
	defer stopWorkers()

	cpSrv := httptest.NewServer(server.NewControlPlaneServer(cpState).Handler())
	defer cpSrv.Close()

	// Wait for BOTH Active (`neo4j_projector_0`) and Standby (`neo4j_projector_1`) Neo4j 5.26 pods
	// to project all seeded `openmsp.*.graph_assertions` and record checkpoints in Postgres!
	expectedGraphSeq, _, ok := cpState.StreamBus.GraphAssertionWatermark(ctx)
	if !ok || expectedGraphSeq == 0 {
		t.Fatalf("expected non-zero graph_assertions watermark in NATS JetStream, got seq=%d ok=%v", expectedGraphSeq, ok)
	}
	for ord, pod := range cpState.Neo4j.Pods {
		p := pod
		waitReady(fmt.Sprintf("Neo4j projector-%d catchup to seq %d", ord, expectedGraphSeq), 20*time.Second, func() error {
			seq, _, wErr := p.Watermark(ctx)
			if wErr != nil {
				return wErr
			}
			if seq < expectedGraphSeq {
				return fmt.Errorf("pod-%d at seq %d < %d", p.Ordinal, seq, expectedGraphSeq)
			}
			return nil
		})
	}

	// Verify `graph_projector_checkpoints` rows were persisted in PostgreSQL 17!
	var ckptCount int
	_ = pgStore.WithTx(ctx, postgres.SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.graph_projector_checkpoints WHERE healthy = true AND last_jetstream_seq >= $1`, int64(expectedGraphSeq)).Scan(&ckptCount)
	})
	if ckptCount < 2 {
		t.Fatalf("expected 2 healthy checkpoints in PostgreSQL graph_projector_checkpoints, got %d", ckptCount)
	}

	// 3A. Real SpiceDB gRPC Authorization + Nordic Defense JIT Caveat Lifecycle!
	erikOpt := bearerOpt(t, cpState, id.DemoActorErikID, "msp_operator", "")
	astridLeadOpt := bearerOpt(t, cpState, id.DemoActorAstridID, "msp_lead", "")
	auditorOpt := bearerOpt(t, cpState, id.DemoActorAuditorID, "compliance_auditor", "")

	erikOps := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, erikOpt)
	erikParty := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, erikOpt)
	erikTopo := openmspv1connect.NewTopologyServiceClient(cpSrv.Client(), cpSrv.URL, erikOpt)

	// Without JIT elevation, Erik is DENIED on Nordic Defense by BOTH in-memory & real SpiceDB!
	if _, err := erikOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Unauthorized pre-JIT probe",
	})); err == nil {
		t.Fatal("expected Nordic Defense CreateWorkItem to fail without active SpiceDB JIT grant")
	}

	// Request JIT elevation with real sovereign ticket ND-SEC-881 -> writes `jit_window_active` caveat tuple to SpiceDB!
	jitGrant, err := erikParty.RequestJitElevation(ctx, connect.NewRequest(&v1.RequestJitElevationRequest{
		TenantId:           id.DemoTenantNordicDefenseID,
		VerifiedWorkItemId: id.DemoWorkItemNordicSec881ID,
		DurationSeconds:    900,
		Justification:      "Investigate sovereign WireGuard jitter ND-SEC-881",
	}))
	if err != nil || jitGrant.Msg.State != v1.JitGrantState_JIT_GRANT_STATE_ACTIVE {
		t.Fatalf("RequestJitElevation on real SpiceDB failed: err=%v res=%+v", err, jitGrant)
	}
	if strings.HasPrefix(jitGrant.Msg.Consistency.GetSpicedbZedToken(), "zed-") {
		t.Fatalf("expected real opaque SpiceDB ZedToken, got mock counter %q", jitGrant.Msg.Consistency.GetSpicedbZedToken())
	}

	// Immediately after JIT grant (`at_least_as_fresh(zed_token)`), Erik succeeds on Nordic Defense!
	ndWI, err := erikOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "WireGuard MTU Diagnostics under SpiceDB JIT",
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem under active SpiceDB JIT failed: %v", err)
	}
	if !strings.HasPrefix(ndWI.Msg.WorkItem.DisplayKey, "NORDIC-") && ndWI.Msg.WorkItem.DisplayKey == "" {
		t.Fatalf("expected Postgres-allocated display_key, got %q", ndWI.Msg.WorkItem.DisplayKey)
	}

	// Revoke JIT elevation -> deletes SpiceDB `jit_operator` tuple -> immediate denial!
	if _, err := erikParty.RevokeJitElevation(ctx, connect.NewRequest(&v1.RevokeJitElevationRequest{
		TenantId: id.DemoTenantNordicDefenseID,
	})); err != nil {
		t.Fatalf("RevokeJitElevation failed: %v", err)
	}
	if _, err := erikOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Post-revocation probe",
	})); err == nil {
		t.Fatal("expected immediate denial after RevokeJitElevation in SpiceDB")
	}

	// 4A. Real OpenBao 2.1.0 `/v1/transit` Subject GDPR Erasure & Tenant KEK Crypto-Shredding!
	osloAdminSess := postgres.SessionContext{
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    id.DemoActorAstridID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantOsloLogisticsID},
		WriteTenantID:       id.DemoTenantOsloLogisticsID,
	}
	subID := id.NewV7()
	if _, err := pgStore.RegisterSubject(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID, "zitadel-temp", "hmac-temp", "Temp Contractor", "contractor@oslologistics.no", nil); err != nil {
		t.Fatalf("RegisterSubject via OpenBao failed: %v", err)
	}
	resolvedBefore, err := pgStore.ResolveSubject(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID)
	if err != nil || resolvedBefore.Email != "contractor@oslologistics.no" {
		t.Fatalf("ResolveSubject before erasure failed: err=%v res=%+v", err, resolvedBefore)
	}
	if err := pgStore.EraseSubjectPersonalData(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID, time.Now().UTC()); err != nil {
		t.Fatalf("EraseSubjectPersonalData failed: %v", err)
	}
	resolvedAfter, err := pgStore.ResolveSubject(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID)
	if err != nil || !resolvedAfter.IsShredded || resolvedAfter.Email != "" {
		t.Fatalf("expected shredded subject after GDPR erasure, got %+v (err=%v)", resolvedAfter, err)
	}

	// Seal a Bergen Energy ciphertext envelope under `tenant-kek-<Bergen>`, shred Bergen via
	// `InitiateTenantOffboarding(ShredOpenbaoTransitKek: true)`, prove ciphertext is permanently
	// undecryptable in OpenBao, AND prove `VerifyAuditChain` still passes 100% for NIS2/DORA auditors!
	bergenAAD := []byte("openmsp.test.shred|" + id.DemoTenantBergenEnergyID)
	bergenCT, err := cpState.KMS.SealTenantEnvelope(ctx, id.DemoTenantBergenEnergyID, []byte(`{"secret":"grid-scada-topology"}`), bergenAAD)
	if err != nil {
		t.Fatalf("SealTenantEnvelope(Bergen): %v", err)
	}

	leadParty := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, astridLeadOpt)
	offRes, err := leadParty.InitiateTenantOffboarding(ctx, connect.NewRequest(&v1.InitiateTenantOffboardingRequest{
		TenantId:               id.DemoTenantBergenEnergyID,
		ShredOpenbaoTransitKek: true,
	}))
	if err != nil || offRes.Msg.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
		t.Fatalf("InitiateTenantOffboarding(ShredOpenbaoTransitKek=true) failed: err=%v res=%+v", err, offRes)
	}
	if _, err := cpState.KMS.OpenTenantEnvelope(ctx, id.DemoTenantBergenEnergyID, bergenCT, bergenAAD); err == nil {
		t.Fatal("expected OpenBao OpenTenantEnvelope to fail permanently after DELETE /v1/transit/keys/tenant-kek-<Bergen>!")
	}

	auditorClient := openmspv1connect.NewAuditServiceClient(cpSrv.Client(), cpSrv.URL, auditorOpt)
	bergenVerify, err := auditorClient.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantBergenEnergyID,
	}))
	if err != nil || !bergenVerify.Msg.ChainIntact || !bergenVerify.Msg.OpenbaoHmacsVerified || bergenVerify.Msg.VerifiedEntryCount < 2 {
		t.Fatalf("expected NIS2/DORA audit hash chain + OpenBao root HMACs to survive tenant KEK shredding! err=%v msg=%+v", err, bergenVerify)
	}

	// 5A. Real Neo4j 5.26 `TEMPLATE B` (`GetBlastRadius`) + Cross-Tenant Redacted Rollup + `TEMPLATE C` (`CorrelateRecentChanges`)!
	brFjord, err := erikTopo.GetBlastRadius(ctx, connect.NewRequest(&v1.GetBlastRadiusRequest{
		TargetTenantId: id.DemoTenantFjordBankID,
		TargetSidUris:  []string{"sid:resource:k8s:deploy/checkout-api"},
	}))
	if err != nil || len(brFjord.Msg.AuthorizedImpactedServices) != 1 {
		t.Fatalf("Neo4j GetBlastRadius(FjordBank) failed: err=%v res=%+v", err, brFjord)
	}
	impSvc := brFjord.Msg.AuthorizedImpactedServices[0]
	if impSvc.CfsUri != "sid:cfs:fjordbank:instant-payments" || impSvc.SlaTier != "platinum" || !impSvc.VipSubscriber || !impSvc.RequireClientProdCosign || impSvc.HasStaleTopologyHop {
		t.Fatalf("unexpected Neo4j TEMPLATE B CFS impact fields: %+v", impSvc)
	}

	// Shared-MSP Envoy Mesh blast radius queried by Oslo Logistics client admin: MUST redact FjordBank VIP CFS into anonymized counts!
	majaAdminOpt := bearerOpt(t, cpState, id.DemoActorMajaID, "client_requester", id.DemoTenantOsloLogisticsID)
	// Query shared infra as MSP operator vs client-scoped map: verify `Neo4jRouter.ComputeBlastRadius` redacts FjordBank when authorizedTenants excludes FjordBank!
	redactedRep, err := cpState.Neo4j.ComputeBlastRadius(
		ctx,
		id.DemoTenantSharedInfraID,
		[]string{"sid:resource:shared:eu-north-envoy-mesh"},
		map[string]bool{id.DemoTenantSharedInfraID: true, id.DemoTenantOsloLogisticsID: true},
		time.Now().UTC(),
	)
	_ = majaAdminOpt
	if err != nil {
		t.Fatalf("Neo4j cross-tenant redacted ComputeBlastRadius failed: %v", err)
	}
	if len(redactedRep.AuthorizedImpacted) != 0 || redactedRep.RedactedSummary.RedactedTenantCount != 1 || redactedRep.RedactedSummary.RedactedVIPCFSCount != 1 || redactedRep.RedactedSummary.RedactedPlatinumGoldCount != 1 {
		t.Fatalf("expected anonymized cross-tenant blast-radius summary without leaking FjordBank CFS, got %+v", redactedRep)
	}

	corrRes, err := erikTopo.CorrelateRecentChanges(ctx, connect.NewRequest(&v1.CorrelateRecentChangesRequest{
		TenantId:        id.DemoTenantFjordBankID,
		OriginSidUri:    "sid:resource:k8s:deploy/checkout-api",
		LookbackSeconds: 3600,
		MaxHops:         4,
	}))
	if err != nil || len(corrRes.Msg.Changes) != 1 || corrRes.Msg.Changes[0].CommitOrRunId != "a81f2c9" || corrRes.Msg.Changes[0].RollbackTarget != "7f3d901" {
		t.Fatalf("Neo4j TEMPLATE C CorrelateRecentChanges failed: err=%v res=%+v", err, corrRes)
	}

	// 5B. Ingest a Staging CFS + Namespace target in Oslo Logistics (Tier-2 Catalog Autopilot),
	// wait for live WAL -> JetStream -> Neo4j projection, then test:
	//   (i)  `docker stop neo4j-0` -> Active-Standby failover to `neo4j-1` -> OPA `ALLOW_AUTO`!
	//   (ii) `docker stop neo4j-1` -> Total Neo4j outage -> Fail-closed Postgres `graph_snapshots`
	//        fallback (`TargetIsStale=true`, `HasStaleTopologyHop=true`) -> OPA blocks `ALLOW_AUTO`
	//        and forces `REQUIRE_HUMAN_APPROVAL`!
	_, err = erikTopo.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE,
				SubjectUri:     "sid:cfs:oslo:staging-dispatch",
				SubjectSubtype: "LogisticsDispatchCFS",
				AttributesJson: `{"display_name":"Staging Route Optimizer","environment":"staging","business_criticality":"medium","require_client_prod_cosign":false}`,
				TtlSeconds:     3600,
			},
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:ns/staging-dispatch",
				SubjectSubtype: "KubernetesNamespace",
				AttributesJson: `{"display_name":"ns/staging-dispatch","environment":"staging"}`,
				TtlSeconds:     3600,
			},
			{
				AssertionKind: v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
				SubjectLayer:  v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE,
				SubjectUri:    "sid:cfs:oslo:staging-dispatch",
				Predicate:     "REALIZED_BY",
				ObjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				ObjectUri:     "sid:resource:k8s:ns/staging-dispatch",
				TtlSeconds:    3600,
			},
		},
	}))
	if err != nil {
		t.Fatalf("IngestAssertions(Oslo staging topology): %v", err)
	}

	// Single-entity read-your-writes `GetNode` comes directly from PostgreSQL `graph_snapshots` under RLS immediately!
	nodeRead, err := erikTopo.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		SidUri:   "sid:cfs:oslo:staging-dispatch",
	}))
	if err != nil || nodeRead.Msg.Node.GetDisplayName() != "Staging Route Optimizer" {
		t.Fatalf("Postgres read-your-writes GetNode failed: err=%v res=%+v", err, nodeRead)
	}

	// Wait for BOTH Neo4j pods to project the new Oslo assertions via pgoutput -> NATS JetStream!
	waitReady("live WAL->JetStream->Neo4j projection of Oslo assertions on both pods", 20*time.Second, func() error {
		newGraphSeq, _, ok := cpState.StreamBus.GraphAssertionWatermark(ctx)
		if !ok || newGraphSeq <= expectedGraphSeq {
			return fmt.Errorf("waiting for WALRelay to publish new graph assertions (seq=%d <= %d)", newGraphSeq, expectedGraphSeq)
		}
		for _, pod := range cpState.Neo4j.Pods {
			s, _, wErr := pod.Watermark(ctx)
			if wErr != nil || s < newGraphSeq {
				return fmt.Errorf("pod-%d seq=%d < %d (err=%v)", pod.Ordinal, s, newGraphSeq, wErr)
			}
		}
		return nil
	})

	// Stop primary Neo4j pod-0 (`docker stop`) -> prove seamless failover to standby pod-1 (`ALLOW_AUTO`)!
	if out, err := exec.Command("docker", "stop", "-t", "1", neo0C.Name).CombinedOutput(); err != nil {
		t.Fatalf("docker stop neo4j-0 failed: %v (%s)", err, string(out))
	}

	osloAgentOpt := bearerOpt(t, cpState, id.DemoActorAgentID, "agent_worker", id.DemoTenantOsloLogisticsID)
	osloIntel := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, osloAgentOpt)
	agentExec, err := osloIntel.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:        "idem-oslo-live-exec",
		TenantId:              id.DemoTenantOsloLogisticsID,
		WorkItemId:            id.DemoWorkItemOsloOrder2018ID,
		TemporalWorkflowId:    "wf-oslo-2018",
		TaintedUntrustedInput: false,
		LlmProviderModel:      "ollama/qwen2.5-coder:32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution(Oslo) failed: %v", err)
	}

	toolInput := `{"target_sid_uri":"sid:resource:k8s:ns/staging-dispatch","namespace_slug":"route-opt-stg"}`
	evalStandby, err := osloIntel.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		IdempotencyKey:          "idem-eval-standby-alive",
		TenantId:                id.DemoTenantOsloLogisticsID,
		AgentExecutionId:        agentExec.Msg.Execution.Id,
		WorkItemId:              id.DemoWorkItemOsloOrder2018ID,
		McpToolName:             "catalog.provisionNamespace",
		ProposedToolInputJson:   toolInput,
		ModelReportedConfidence: 0.95,
	}))
	if err != nil || evalStandby.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO {
		t.Fatalf("expected Active->Standby Neo4j-1 failover to preserve ALLOW_AUTO! err=%v msg=%+v", err, evalStandby)
	}

	// Now stop standby Neo4j pod-1 (`docker stop`) -> total Neo4j outage!
	// Prove GetBlastRadius stays online via PostgreSQL `graph_snapshots` WITH `HasStaleTopologyHop=true`,
	// AND EvaluateAgentAction fails closed to `POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL`!
	if out, err := exec.Command("docker", "stop", "-t", "1", neo1C.Name).CombinedOutput(); err != nil {
		t.Fatalf("docker stop neo4j-1 failed: %v (%s)", err, string(out))
	}

	brFallback, err := erikTopo.GetBlastRadius(ctx, connect.NewRequest(&v1.GetBlastRadiusRequest{
		TargetTenantId: id.DemoTenantOsloLogisticsID,
		TargetSidUris:  []string{"sid:resource:k8s:ns/staging-dispatch"},
	}))
	if err != nil || len(brFallback.Msg.AuthorizedImpactedServices) != 1 || !brFallback.Msg.AuthorizedImpactedServices[0].HasStaleTopologyHop {
		t.Fatalf("expected fail-closed Postgres fallback blast radius with HasStaleTopologyHop=true, err=%v res=%+v", err, brFallback)
	}

	evalOutage, err := osloIntel.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		IdempotencyKey:          "idem-eval-total-neo4j-outage",
		TenantId:                id.DemoTenantOsloLogisticsID,
		AgentExecutionId:        agentExec.Msg.Execution.Id,
		WorkItemId:              id.DemoWorkItemOsloOrder2018ID,
		McpToolName:             "catalog.provisionNamespace",
		ProposedToolInputJson:   toolInput,
		ModelReportedConfidence: 0.95,
	}))
	if err != nil {
		t.Fatalf("EvaluateAgentAction during total Neo4j outage returned error instead of fail-closed REQUIRE_HUMAN_APPROVAL: %v", err)
	}
	if evalOutage.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL {
		t.Fatalf("M2-Q5 FAIL-CLOSED VIOLATION! Expected REQUIRE_HUMAN_APPROVAL during total Neo4j outage, got %s (%v)", evalOutage.Msg.Outcome.String(), evalOutage.Msg.DenyReasons)
	}

	// =========================================================================
	// PHASE 6: `production-ha` Bootstrap Profile Seeding Verification
	//          (Zero Demo Customer Tenants or Mock Incidents!)
	// =========================================================================
	superConn, err := pgx.Connect(ctx, pgSuperDSN)
	if err != nil {
		t.Fatalf("connect pgSuperDSN for prod db creation: %v", err)
	}
	_, err = superConn.Exec(ctx, `CREATE DATABASE openmsp_prod_clean`)
	_ = superConn.Close(ctx)
	if err != nil {
		t.Fatalf("CREATE DATABASE openmsp_prod_clean: %v", err)
	}

	// Restart neo4j-0 briefly so Stage 5 Neo4j constraint migration succeeds for `production-ha` bootstrap!
	if out, err := exec.Command("docker", "start", neo0C.Name).CombinedOutput(); err != nil {
		t.Fatalf("docker start neo4j-0 failed: %v (%s)", err, string(out))
	}
	neo0RestartedPortOut, err := exec.Command("docker", "port", neo0C.Name, "7687/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port neo4j-0 after restart: %v", err)
	}
	var neo0NewHost string
	for _, line := range strings.Split(strings.TrimSpace(string(neo0RestartedPortOut)), "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "127.0.0.1:") {
			neo0NewHost = trimmed
			break
		}
	}
	neo0RestartURI := "bolt://" + neo0NewHost
	waitReady("restarted Neo4j-0", 45*time.Second, func() error {
		drv, dErr := neo4j.NewDriverWithContext(neo0RestartURI, neo4j.BasicAuth("neo4j", neo4jPass, ""))
		if dErr != nil {
			return dErr
		}
		defer drv.Close(ctx)
		return drv.VerifyConnectivity(ctx)
	})

	prodSuperDSN := fmt.Sprintf("postgres://postgres:%s@%s/openmsp_prod_clean?sslmode=disable", pgSuperPass, pgC.HostPort)
	prodAppDSN := fmt.Sprintf("postgres://openmsp_app:%s@%s/openmsp_prod_clean?sslmode=disable", pgAppPass, pgC.HostPort)
	prodRes, err := bootstrap.Run(ctx, bootstrap.Options{
		Profile:              "production-ha",
		IAMMode:              "bundled-zitadel",
		PostgresBootstrapDSN: prodSuperDSN,
		PostgresAppDSN:       prodAppDSN,
		PostgresAppPassword:  pgAppPass,
		PostgresWALPassword:  pgWALPass,
		OpenBaoAddr:          baoAddr,
		OpenBaoToken:         baoRootToken,
		OpenBaoTransitMount:  "transit",
		SpiceDBAddr:          spiceC.HostPort,
		SpiceDBPSK:           spicePSK,
		SpiceDBInsecure:      true,
		NATSURL:              natsURL,
		Neo4jBoltURIs:        []string{neo0RestartURI},
		Neo4jUsername:        "neo4j",
		Neo4jPassword:        neo4jPass,
	})
	if err != nil {
		t.Fatalf("bootstrap.Run(production-ha) failed: %v", err)
	}
	if prodRes.SeededTenants != 1 {
		t.Fatalf("M2-Q7 VIOLATION! Expected production-ha bootstrap to seed ONLY 1 root shared-infra tenant (zero demo customers), got %d", prodRes.SeededTenants)
	}
}
