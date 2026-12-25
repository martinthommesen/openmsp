package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/martinthommesen/openmsp/internal/subject"
	"github.com/martinthommesen/openmsp/schemas"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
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
	_ = exec.Command("docker", "rm", "-f", "-v", name).Run()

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
		_ = exec.Command("docker", "rm", "-f", "-v", name).Run()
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

func bearerOptWithToken(t *testing.T, st *server.State, sub, role, boundTenantID string) (connect.ClientOption, string) {
	t.Helper()
	tok, err := st.TokenAuth.MintDevToken(sub, role, boundTenantID, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken(%s,%s): %v", sub, role, err)
	}
	opt := connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+tok)
			return next(ctx, req)
		}
	}))
	return opt, tok
}

func bearerOpt(t *testing.T, st *server.State, sub, role, boundTenantID string) connect.ClientOption {
	opt, _ := bearerOptWithToken(t, st, sub, role, boundTenantID)
	return opt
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
	const relaySlot = "stack_events"
	bootOpts := bootstrap.Options{
		WALReplicationSlot:   relaySlot,
		Profile:              "k3d-dev",
		SeedDemo:             true,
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

	// D05: Edit a seeded tenant + mark a starter blueprint `gitops_managed=true`, then replay bootstrap
	// and verify operator edits, GitOps metadata, and work item counts are preserved non-destructively!
	d05Sess := postgres.SessionContext{
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    id.DemoActorAstridID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantSharedInfraID, id.DemoTenantOsloLogisticsID, id.DemoTenantFjordBankID},
		WriteTenantID:       id.DemoTenantOsloLogisticsID,
	}
	osloBeforeBoot, err := pgStore.GetTenant(ctx, d05Sess, id.DemoTenantOsloLogisticsID)
	if err != nil || osloBeforeBoot == nil {
		t.Fatalf("D05 GetTenant(Oslo): %v", err)
	}
	osloBeforeBoot.DisplayName = "Oslo Logistics AS (Operator Edited)"
	if err := pgStore.UpdateTenant(ctx, d05Sess, osloBeforeBoot, osloBeforeBoot.Version); err != nil {
		t.Fatalf("D05 UpdateTenant(Oslo): %v", err)
	}
	starterBP, err := pgStore.GetBlueprint(ctx, d05Sess, id.DemoBlueprintK8sNamespaceID)
	if err != nil || starterBP == nil {
		t.Fatalf("D05 GetBlueprint(starter): %v", err)
	}
	starterBP.GitopsManaged = true
	starterBP.GitopsManifestSha256 = strings.Repeat("b", 64)
	starterBP.MinorVersion++
	starterBP.Title = "Managed Namespace (GitOps Locked)"
	if err := pgStore.UpsertBlueprint(ctx, d05Sess, starterBP); err != nil {
		t.Fatalf("D05 UpsertBlueprint(starter): %v", err)
	}
	wiBeforeBoot, err := pgStore.ListWorkItems(ctx, d05Sess)
	if err != nil {
		t.Fatalf("D05 ListWorkItems before repeat bootstrap: %v", err)
	}
	if _, err := bootstrap.Run(ctx, bootOpts); err != nil {
		t.Fatalf("idempotent second bootstrap.Run(k3d-dev) failed: %v", err)
	}
	osloAfterBoot, err := pgStore.GetTenant(ctx, d05Sess, id.DemoTenantOsloLogisticsID)
	if err != nil || osloAfterBoot.DisplayName != "Oslo Logistics AS (Operator Edited)" || osloAfterBoot.Version != osloBeforeBoot.Version {
		t.Fatalf("D05 VIOLATION: repeat bootstrap reset edited tenant: got %+v err=%v", osloAfterBoot, err)
	}
	starterAfterBoot, err := pgStore.GetBlueprint(ctx, d05Sess, starterBP.Id)
	if err != nil || !starterAfterBoot.GitopsManaged || starterAfterBoot.GitopsManifestSha256 != strings.Repeat("b", 64) || starterAfterBoot.Title != "Managed Namespace (GitOps Locked)" {
		t.Fatalf("D05 VIOLATION: repeat bootstrap clobbered gitops_managed starter blueprint: got %+v err=%v", starterAfterBoot, err)
	}
	wiAfterBoot, err := pgStore.ListWorkItems(ctx, d05Sess)
	if err != nil || len(wiAfterBoot) != len(wiBeforeBoot) {
		t.Fatalf("D05 VIOLATION: repeat bootstrap altered work_items count (%d -> %d, err=%v)", len(wiBeforeBoot), len(wiAfterBoot), err)
	}

	// B05: Deleting an assigned team MUST null out `assigned_team_id` without SQLSTATE 23502 on `tenant_id`!
	b05Sess := postgres.SessionContext{
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    id.DemoActorAstridID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantFjordBankID},
		WriteTenantID:       id.DemoTenantFjordBankID,
	}
	b05Team := &v1.Team{
		Id:          id.NewV7(),
		TenantId:    id.DemoTenantFjordBankID,
		Slug:        "b05-ephemeral-team",
		DisplayName: "B05 Ephemeral Assigned Team",
	}
	if err := pgStore.UpsertTeam(ctx, b05Sess, b05Team); err != nil {
		t.Fatalf("B05 UpsertTeam: %v", err)
	}
	b05WI := &v1.WorkItem{
		Id:                   id.NewV7(),
		TenantId:             id.DemoTenantFjordBankID,
		Kind:                 v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:                "B05 Ticket Assigned To Ephemeral Team",
		LifecycleState:       "OPEN",
		Severity:             v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:             3,
		Visibility:           v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		RequesterPseudonymId: id.DemoActorAstridID,
		AssignedTeamId:       b05Team.Id,
		Version:              1,
	}
	if _, _, err := pgStore.CreateWorkItemAtomic(ctx, b05Sess, postgres.CreateWorkItemAtomicInput{WorkItem: b05WI, EmitWAL: false}); err != nil {
		t.Fatalf("B05 insert assigned work item: %v", err)
	}
	if err := pgStore.DeleteTeam(ctx, b05Sess, id.DemoTenantFjordBankID, b05Team.Id, b05Team.Version); err != nil {
		t.Fatalf("B05 VIOLATION: deleting assigned team failed (expected PG15 column-scoped ON DELETE SET NULL): %v", err)
	}
	b05After, err := pgStore.GetWorkItem(ctx, b05Sess, id.DemoTenantFjordBankID, b05WI.Id)
	if err != nil || b05After.AssignedTeamId != "" || b05After.TenantId != id.DemoTenantFjordBankID || b05After.Version != 2 {
		t.Fatalf("B05: expected ticket retained with cleared assigned_team_id after team delete, got %+v err=%v", b05After, err)
	}

	// D15: Real nonzero fleet aggregate metrics executed as `openmsp_app` (`NOBYPASSRLS`)!
	fleetMetrics, err := pgStore.ReadPrometheusFleetMetricsForSlot(ctx, id.DemoProviderNordicCloudID, relaySlot)
	if err != nil {
		t.Fatalf("D15 ReadPrometheusFleetMetricsForSlot(openmsp_app): %v", err)
	}
	if fleetMetrics.TenantCount < 5 || fleetMetrics.WorkItemCount == 0 || fleetMetrics.AlarmCount == 0 || !fleetMetrics.SlotPresent {
		t.Fatalf("D15 VIOLATION: expected nonzero seeded fleet metrics and active slot as openmsp_app, got %+v", fleetMetrics)
	}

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
	if _, _, err := pgStore.CreateWorkItemAtomic(ctx, adminFjordSess, postgres.CreateWorkItemAtomicInput{WorkItem: mspOnlyWI, EmitWAL: true}); err != nil {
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

	otherEmployeeWI := &v1.WorkItem{
		Id:                     id.NewV7(),
		TenantId:               id.DemoTenantFjordBankID,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:                  "Colleague HR Laptop Request (PUBLIC_REQUESTER)",
		DescriptionTokenizedMd: "Private employee HR ticket in same tenant",
		LifecycleState:         "OPEN",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:               3,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId:   id.NewV7(),
		Version:                1,
	}
	if _, _, err := pgStore.CreateWorkItemAtomic(ctx, adminFjordSess, postgres.CreateWorkItemAtomicInput{WorkItem: otherEmployeeWI, EmitWAL: true}); err != nil {
		t.Fatalf("insert peer employee PUBLIC_REQUESTER work item failed: %v", err)
	}

	// FjordBank `client_requester` (Henrik) sees his own `PUBLIC_REQUESTER` FB-INC-1042,
	// ZERO `MSP_INTERNAL` rows, AND ZERO colleague `PUBLIC_REQUESTER` rows (`Hardening-Q6` in PG17 RLS)!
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
		if item.Id == otherEmployeeWI.Id {
			t.Fatalf("RLS horizontal breach! client_requester saw colleague's PUBLIC_REQUESTER ticket: %+v", item)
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
		SubjectKind:             "AGENT_MCP_ACTION",
		WorkItemId:              id.DemoWorkItemFjordBank1042ID,
		RequesterPseudonymId:    id.TemporalWorkerID,
		McpToolName:             "argocd.rollbackToRevision",
		TargetResourceUris:      []string{"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api"},
		CurrentPayloadJson:      `{"revision":"v1"}`,
		CurrentPayloadJcsSha256: initialSHA,
		Quorum: &v1.RequiredApprovalQuorum{
			AllProductionCfsUris:    []string{"sid:cfs:fjordbank:instant-payments"},
			RequireClientProdCosign: true,
			EnforceFourEyes:         true,
		},
		ExpiresAt: timestamppb.New(time.Now().UTC().Add(30 * time.Minute)),
	}
	if _, err := pgStore.CreateApprovalRequest(ctx, adminFjordSess, aprSummary, nil); err != nil {
		t.Fatalf("CreateApprovalRequest: %v", err)
	}
	if _, _, _, err := pgStore.CastApprovalDecisionAtomic(ctx, adminFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorAstridID, id.TemporalWorkerID, initialSHA, false, true, nil, "Initial v1 approval", nil, nil); err != nil {
		t.Fatalf("CastApprovalDecision initial: %v", err)
	}
	// Anti-spoofing guard (`003_milestone2_hardening.sql`): Astrid's session CANNOT spoof Erik as `last_modifier_pseudonym_id`!
	_, modSHA, _ := audit.CanonicalizeJCS(map[string]any{"revision": "v2-safe"})
	if _, _, err := pgStore.ModifyApprovalPayload(ctx, adminFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorErikID, initialSHA, execution.Amendment{Payload: `{"revision":"v2-safe"}`, Digest: modSHA}, nil); err == nil || !strings.Contains(err.Error(), "must match authenticated session actor") {
		t.Fatalf("expected anti-spoofing trigger to reject mismatched last_modifier_pseudonym_id, got err=%v", err)
	}
	// Erik modifies the payload under his own authenticated session -> trigger `trg_reset_decisions_on_payload_mod`
	// wipes Astrid's v1 vote, AND `trg_enforce_four_eyes_modifier` blocks Erik from approving his own modification!
	erikFjordSess := adminFjordSess
	erikFjordSess.ActorPseudonymID = id.DemoActorErikID
	if _, _, err := pgStore.ModifyApprovalPayload(ctx, erikFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorErikID, initialSHA, execution.Amendment{Payload: `{"revision":"v2-safe"}`, Digest: modSHA}, nil); err != nil {
		t.Fatalf("ModifyApprovalPayload: %v", err)
	}
	var remainingVotes int
	if err := pgStore.WithTx(ctx, erikFjordSess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.approval_decisions WHERE approval_request_id = $1::UUID`, aprID).Scan(&remainingVotes)
	}); err != nil {
		t.Fatal(err)
	}
	if remainingVotes != 0 {
		t.Fatalf("expected trg_reset_decisions_on_payload_mod to reset prior votes to 0, got %d", remainingVotes)
	}
	if _, _, _, err := pgStore.CastApprovalDecisionAtomic(ctx, erikFjordSess, id.DemoTenantFjordBankID, aprID, id.DemoActorErikID, id.TemporalWorkerID, modSHA, false, true, nil, "Self-approving my own edit", nil, nil); err == nil || !strings.Contains(err.Error(), "four-eyes violation") {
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
		SlotName:       relaySlot,
		Bus:            bus1,
		AppStore:       pgStore,
	})
	if err != nil {
		t.Fatalf("NewWALRelay 1: %v", err)
	}
	relay2, err := streaming.NewWALRelay(streaming.WALRelayConfig{
		InstanceID:     "relay-standby-2",
		ReplicationDSN: pgReplDSN,
		SlotName:       relaySlot,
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
	before, err := bus1.FetchAuthorizedDeltas(ctx, 0, 0, 500, map[string]bool{id.DemoTenantFjordBankID: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seqBefore := before.Target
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
	if _, _, err := pgStore.CreateWorkItemAtomic(ctx, adminFjordSess, postgres.CreateWorkItemAtomicInput{WorkItem: postFailoverWI, EmitWAL: true}); err != nil {
		t.Fatalf("CreateWorkItemAtomic post-failover: %v", err)
	}

	waitReady("post-failover pgoutput delta delivery on NATS JetStream", 15*time.Second, func() error {
		page, fErr := bus1.FetchAuthorizedDeltas(ctx, seqBefore, 0, 64, map[string]bool{id.DemoTenantFjordBankID: true}, nil, nil)
		if fErr != nil {
			return fErr
		}
		for _, d := range page.Deltas {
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
	// PHASE 3, 4 & 5: Multi-Replica Stateless ControlPlane (`Pod A` & `Pod B`)
	//                 on Live 6-Container Stack (Hardening-Q1 through Q6)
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
		WALReplicationSlot:     relaySlot,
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
	sharedAEADKey := []byte("0123456789abcdef0123456789abcdef")
	sharedCapKey := []byte("fedcba9876543210fedcba9876543210")
	sharedPepper := []byte("k3d-dev-bootstrap-email-pepper-0123")

	cpStateA, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile:              "k3d-dev",
		Domain:               "openmsp.local",
		TMFEnabled:           true,
		EdgeTokenAEADKey:     sharedAEADKey,
		CapabilitySigningKey: sharedCapKey,
		EmailPepper:          sharedPepper,
		Drivers:              &drvCfg,
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig(Pod A) failed: %v", err)
	}
	defer cpStateA.Close(ctx)

	cpStateB, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile:              "k3d-dev",
		Domain:               "openmsp.local",
		TMFEnabled:           true,
		EdgeTokenAEADKey:     sharedAEADKey,
		CapabilitySigningKey: sharedCapKey,
		EmailPepper:          sharedPepper,
		Drivers:              &drvCfg,
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig(Pod B) failed: %v", err)
	}
	defer cpStateB.Close(ctx)

	// Share cluster-wide OIDC JWT authority & SPIFFE trust bundle while keeping
	// PGStore, StreamBus, WALRelay, Neo4jRouter, Authz, KMS, Capabilities, and
	// relayedLog 100% independent per pod!
	cpStateB.TokenAuth = cpStateA.TokenAuth
	cpStateB.SpiffeDev = cpStateA.SpiffeDev

	stopWorkersA := cpStateA.StartBackgroundLoops(ctx, nil)
	stoppedA := false
	defer func() {
		if !stoppedA {
			stopWorkersA()
		}
	}()
	stopWorkersB := cpStateB.StartBackgroundLoops(ctx, nil)
	stoppedB := false
	defer func() {
		if !stoppedB {
			stopWorkersB()
		}
	}()

	cpSrvA := httptest.NewServer(server.NewControlPlaneServer(cpStateA).Handler())
	defer cpSrvA.Close()
	cpSrvB := httptest.NewServer(server.NewControlPlaneServer(cpStateB).Handler())
	defer cpSrvB.Close()

	edgeGwA := server.NewEdgeGatewayServer(cpStateA)
	edgeSrvA := httptest.NewUnstartedServer(edgeGwA.Handler())
	edgeSrvA.TLS = cpStateA.SpiffeDev.ServerTLS
	edgeSrvA.StartTLS()
	defer edgeSrvA.Close()

	edgeGwB := server.NewEdgeGatewayServer(cpStateB)
	edgeSrvB := httptest.NewUnstartedServer(edgeGwB.Handler())
	edgeSrvB.TLS = cpStateB.SpiffeDev.ServerTLS
	edgeSrvB.StartTLS()
	defer edgeSrvB.Close()

	// Wait for BOTH Active (`neo4j_projector_0`) and Standby (`neo4j_projector_1`) Neo4j 5.26 pods
	// to project all seeded `openmsp.*.graph_assertions` and record checkpoints in Postgres!
	expectedGraphSeq, _, ok := cpStateA.StreamBus.GraphAssertionWatermark(ctx)
	if !ok || expectedGraphSeq == 0 {
		t.Fatalf("expected non-zero graph_assertions watermark in NATS JetStream, got seq=%d ok=%v", expectedGraphSeq, ok)
	}
	for ord, pod := range cpStateA.Neo4j.Pods {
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

	checkpointsReached := func(target uint64) error {
		var count int
		if err := pgStore.WithTx(ctx, postgres.SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.graph_projector_checkpoints WHERE healthy AND last_jetstream_seq >= $1 AND store_epoch_id=$2`, int64(target), cpStateA.StoreEpochID()).Scan(&count)
		}); err != nil {
			return err
		}
		if count < 2 {
			return fmt.Errorf("found %d checkpoints at %d, expected both projectors", count, target)
		}
		return nil
	}
	waitReady("initial graph checkpoints", 5*time.Second, func() error { return checkpointsReached(expectedGraphSeq) })

	// -------------------------------------------------------------------------
	// 3A. Cross-Pod Sovereign Customer Lockbox `JIT_BREAK_GLASS` + Live
	//     `StreamDeltas` Fan-Out Tombstone Revocation (`Hardening-Q1` + `Q2`)
	// -------------------------------------------------------------------------
	erikOpt, erikTok := bearerOptWithToken(t, cpStateA, id.DemoActorErikID, "msp_operator", "")
	astridLeadOpt, astridToken := bearerOptWithToken(t, cpStateA, id.DemoActorAstridID, "msp_lead", "")
	t.Run("shared_browser_cache", func(t *testing.T) {
		checkSharedBrowserCache(t, ctx, cpSrvA, cpSrvB, astridLeadOpt, astridLeadOpt, astridToken)
	})
	auditorOpt := bearerOpt(t, cpStateA, id.DemoActorAuditorID, "compliance_auditor", "")
	defenseCisoID := id.DeterministicV5("actor:defense-ciso")
	defenseCisoOpt, defenseCisoToken := bearerOptWithToken(t, cpStateA, defenseCisoID, "client_admin", id.DemoTenantNordicDefenseID)

	erikOpsA := openmspv1connect.NewOperationsServiceClient(cpSrvA.Client(), cpSrvA.URL, erikOpt)
	erikOpsB := openmspv1connect.NewOperationsServiceClient(cpSrvB.Client(), cpSrvB.URL, erikOpt)
	erikPartyA := openmspv1connect.NewPartyServiceClient(cpSrvA.Client(), cpSrvA.URL, erikOpt)
	erikTopoA := openmspv1connect.NewTopologyServiceClient(cpSrvA.Client(), cpSrvA.URL, erikOpt)
	erikTopoB := openmspv1connect.NewTopologyServiceClient(cpSrvB.Client(), cpSrvB.URL, erikOpt)
	cisoIntelB := openmspv1connect.NewIntelligenceServiceClient(cpSrvB.Client(), cpSrvB.URL, defenseCisoOpt)
	cisoPartyB := openmspv1connect.NewPartyServiceClient(cpSrvB.Client(), cpSrvB.URL, defenseCisoOpt)

	checkErikDirectory := func(want bool) {
		t.Helper()
		dir, err := erikPartyA.ListAuthorizedTenants(ctx, connect.NewRequest(&v1.ListAuthorizedTenantsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		var visible, targeted bool
		for _, org := range dir.Msg.Tenants {
			if org.Id == id.DemoTenantNordicDefenseID {
				if !org.GetAutonomyGovernance().GetRequireJitForMsp() {
					t.Fatal("temporary access masked the configured policy")
				}
				visible = true
			}
		}
		for _, target := range dir.Msg.JitTargets {
			if target.Id == id.DemoTenantNordicDefenseID && target.Active == want && target.DisplayName != "" && target.MaxJitDurationSecs > 0 {
				targeted = true
			}
		}
		if visible != want || !targeted {
			t.Errorf("want temporary access=%v, got visible=%v target=%v", want, visible, targeted)
		}
	}
	checkErikDirectory(false)
	// Without JIT elevation, Erik is DENIED on Nordic Defense on BOTH Pod A and Pod B!
	if _, err := erikOpsA.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Unauthorized pre-JIT probe Pod A",
	})); err == nil {
		t.Fatal("expected Nordic Defense CreateWorkItem on Pod A to fail without active SpiceDB JIT grant")
	}
	if _, err := erikOpsB.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantNordicDefenseID,
		IdOrDisplayKey: "ND-SEC-881",
	})); err == nil {
		t.Fatal("expected Nordic Defense GetWorkItem on Pod B to fail without active SpiceDB JIT grant")
	}

	// Request JIT elevation on Pod A using human display-key `ND-SEC-881`!
	// Because Nordic Defense is seeded in Postgres with `JIT_APPROVAL_MODE_CLIENT_CUSTOMER_LOCKBOX`,
	// stateless Pod A MUST read Postgres governance and return `JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX`!
	jitPending, err := erikPartyA.RequestJitElevation(ctx, connect.NewRequest(&v1.RequestJitElevationRequest{
		TenantId:           id.DemoTenantNordicDefenseID,
		VerifiedWorkItemId: "ND-SEC-881",
		DurationSeconds:    900,
		Justification:      "Investigate sovereign WireGuard jitter ND-SEC-881",
	}))
	if err != nil || jitPending.Msg.State != v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX || jitPending.Msg.PendingApprovalRequestId == "" {
		t.Fatalf("expected Customer Lockbox PENDING_CUSTOMER_LOCKBOX JIT grant on Pod A, got err=%v res=%+v", err, jitPending)
	}

	// Erik MUST STILL be denied on Pod B while Customer Lockbox approval is pending!
	if _, err := erikOpsB.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantNordicDefenseID,
		IdOrDisplayKey: "ND-SEC-881",
	})); err == nil {
		t.Fatal("expected Erik to remain denied on Pod B while Customer Lockbox approval is pending")
	}

	// `defense-ciso` (`client_admin` of Nordic Defense) approves the Lockbox request on Pod B!
	proposal, err := cisoIntelB.GetApprovalRequest(ctx, connect.NewRequest(&v1.GetApprovalRequestRequest{
		TenantId: id.DemoTenantNordicDefenseID, ApprovalRequestId: jitPending.Msg.PendingApprovalRequestId,
	}))
	if err != nil {
		t.Fatalf("inspect lockbox request: %v", err)
	}
	lockboxDec, err := cisoIntelB.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		ApprovalRequestId:        jitPending.Msg.PendingApprovalRequestId,
		ExpectedPayloadJcsSha256: proposal.Msg.Approval.CurrentPayloadJcsSha256,
		TenantId:                 id.DemoTenantNordicDefenseID,
		Approved:                 true,
		DecisionReason:           "Customer Lockbox co-signed for 15m sovereign WireGuard diagnostics",
	}))
	if err != nil || !lockboxDec.Msg.QuorumFullySatisfied {
		t.Fatalf("DecideApprovalRequest(Customer Lockbox JIT) on Pod B failed: err=%v res=%+v", err, lockboxDec)
	}

	// Immediately after Pod B writes the `jit_window_active` caveat tuple to SpiceDB,
	// Erik can read `ND-SEC-881` on Pod B AND create a Trouble Ticket on Pod A!
	checkErikDirectory(true)
	ndReadB, err := erikOpsB.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantNordicDefenseID,
		IdOrDisplayKey: "ND-SEC-881",
	}))
	if err != nil || ndReadB.Msg.WorkItem.GetId() != id.DemoWorkItemNordicSec881ID {
		t.Fatalf("GetWorkItem(ND-SEC-881) on Pod B after Customer Lockbox approval failed: err=%v res=%+v", err, ndReadB)
	}
	ndWI, err := erikOpsA.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "WireGuard MTU Diagnostics under Cross-Pod Customer Lockbox JIT",
	}))
	if err != nil || ndWI.Msg.WorkItem.GetDisplayKey() == "" {
		t.Fatalf("CreateWorkItem on Pod A under active SpiceDB JIT failed: err=%v res=%+v", err, ndWI)
	}

	// Open a LIVE `SyncService.StreamDeltas` stream for Erik on Pod A (`Hardening-Q2`),
	// wait for initial catch-up, then revoke JIT on Pod B and verify Pod A's pod-shared
	// JetStream fan-out pushes `DELTA_KIND_TOMBSTONE_SCOPE` to Erik's open stream!
	streamCtx, streamCancel := context.WithTimeout(ctx, 15*time.Second)
	defer streamCancel()
	erikSyncA := openmspv1connect.NewSyncServiceClient(cpSrvA.Client(), cpSrvA.URL)
	sReq := connect.NewRequest(&v1.StreamDeltasRequest{
		SubscribedCollections: []v1.SyncCollection{v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS},
	})
	sReq.Header().Set("Authorization", "Bearer "+erikTok)
	liveStream, err := erikSyncA.StreamDeltas(streamCtx, sReq)
	if err != nil {
		t.Fatalf("open live StreamDeltas on Pod A failed: %v", err)
	}
	if !liveStream.Receive() {
		t.Fatalf("expected initial StreamDeltas catch-up frame on Pod A, err=%v", liveStream.Err())
	}

	tombstoneCh := make(chan error, 1)
	go func() {
		for liveStream.Receive() {
			for _, d := range liveStream.Msg().GetDeltas() {
				if d.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE && d.TenantId == id.DemoTenantNordicDefenseID {
					tombstoneCh <- nil
					return
				}
			}
		}
		tombstoneCh <- fmt.Errorf("StreamDeltas closed without DELTA_KIND_TOMBSTONE_SCOPE: %v", liveStream.Err())
	}()

	cisoSync := openmspv1connect.NewSyncServiceClient(cpSrvA.Client(), cpSrvA.URL, defenseCisoOpt)
	cisoSnapshot, err := cisoSync.BootstrapSyncSnapshot(ctx, connect.NewRequest(&v1.BootstrapSyncSnapshotRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(cisoSnapshot.Msg.Cursors) != 4 {
		t.Fatalf("customer scopes: %v", cisoSnapshot.Msg.Cursors)
	}

	// Customer CISO revokes all tenant JIT grants on Pod B -> publishes `openmsp.<tenant>.control` tombstone to JetStream!
	if _, err := cisoPartyB.RevokeJitElevation(ctx, connect.NewRequest(&v1.RevokeJitElevationRequest{
		TenantId: id.DemoTenantNordicDefenseID,
	})); err != nil {
		t.Fatalf("RevokeJitElevation on Pod B failed: %v", err)
	}
	select {
	case tErr := <-tombstoneCh:
		if tErr != nil {
			t.Fatalf("Hardening-Q2 live cross-pod tombstone push failed: %v", tErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Pod A StreamDeltas fan-out to push DELTA_KIND_TOMBSTONE_SCOPE from Pod B revocation")
	}
	streamCancel()
	_ = liveStream.Close()
	checkErikDirectory(false)

	customerRead := connect.NewRequest(&v1.StreamDeltasRequest{
		ExpectedStoreEpochId: cisoSnapshot.Msg.StoreEpochId,
		Cursors:              cisoSnapshot.Msg.Cursors, ResumeSnapshot: true,
	})
	customerRead.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
	customerRead.Header().Set("Authorization", "Bearer "+defenseCisoToken)
	catchup, err := cisoSync.StreamDeltas(ctx, customerRead)
	if err != nil {
		t.Fatal(err)
	}
	defer catchup.Close()
	advanced := false
	for catchup.Receive() {
		for _, delta := range catchup.Msg().Deltas {
			if delta.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE || delta.Kind == v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
				t.Fatalf("revoking an MSP grant evicted the customer: %v", delta)
			}
		}
		for _, cursor := range catchup.Msg().UpdatedCursors {
			if cursor.TenantId == id.DemoTenantNordicDefenseID && cursor.LastJetstreamSeq > cisoSnapshot.Msg.Cursors[0].LastJetstreamSeq {
				advanced = true
			}
		}
	}
	if catchup.Err() != nil || !advanced {
		t.Fatalf("customer stream did not advance past the revocation: %v", catchup.Err())
	}

	if _, err := erikOpsA.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Post-revocation probe on Pod A",
	})); err == nil {
		t.Fatal("expected immediate denial on Pod A after RevokeJitElevation on Pod B")
	}

	// -------------------------------------------------------------------------
	// 3B. `client_requester` Horizontal Isolation & `PermReadPortal` Split
	//     Across Pods (`Hardening-Q6`: ConnectRPC + TMF v5 REST Facade)
	// -------------------------------------------------------------------------
	leadPartyA := openmspv1connect.NewPartyServiceClient(cpSrvA.Client(), cpSrvA.URL, astridLeadOpt)
	larsID := id.NewV7()
	if _, err := leadPartyA.UpsertPartyRole(ctx, connect.NewRequest(&v1.UpsertPartyRoleRequest{
		IdempotencyKey:   id.NewV7(),
		TenantId:         id.DemoTenantOsloLogisticsID,
		RoleName:         "Warehouse Shift Requester",
		EngagedSubjectId: larsID,
		SpicedbRelation:  "client_requester",
	})); err != nil {
		t.Fatalf("UpsertPartyRole(Lars client_requester) on Pod A failed: %v", err)
	}

	majaOpt, majaTok := bearerOptWithToken(t, cpStateA, id.DemoActorMajaID, "client_requester", id.DemoTenantOsloLogisticsID)
	larsOpt, _ := bearerOptWithToken(t, cpStateA, larsID, "client_requester", id.DemoTenantOsloLogisticsID)

	majaOpsA := openmspv1connect.NewOperationsServiceClient(cpSrvA.Client(), cpSrvA.URL, majaOpt)
	majaOpsB := openmspv1connect.NewOperationsServiceClient(cpSrvB.Client(), cpSrvB.URL, majaOpt)
	majaTopoB := openmspv1connect.NewTopologyServiceClient(cpSrvB.Client(), cpSrvB.URL, majaOpt)
	larsOpsB := openmspv1connect.NewOperationsServiceClient(cpSrvB.Client(), cpSrvB.URL, larsOpt)

	majaCreated, err := majaOpsA.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:   id.DemoTenantOsloLogisticsID,
		Kind:       v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:      "Maja Barcode Scanner Pairing Failure",
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
	}))
	if err != nil {
		t.Fatalf("Maja CreateWorkItem on Pod A failed: %v", err)
	}
	larsCreated, err := larsOpsB.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:   id.DemoTenantOsloLogisticsID,
		Kind:       v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:      "Lars Confidential Payroll VPN Token Reset",
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
	}))
	if err != nil {
		t.Fatalf("Lars CreateWorkItem on Pod B failed: %v", err)
	}

	// Maja CAN read her own ticket on Pod B, and ListWorkItems on Pod B MUST omit Lars's ticket!
	if _, err := majaOpsB.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		IdOrDisplayKey: majaCreated.Msg.WorkItem.Id,
	})); err != nil {
		t.Fatalf("Maja GetWorkItem(own ticket) on Pod B failed: %v", err)
	}
	majaListB, err := majaOpsB.ListWorkItems(ctx, connect.NewRequest(&v1.ListWorkItemsRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
	}))
	if err != nil {
		t.Fatalf("Maja ListWorkItems on Pod B failed: %v", err)
	}
	for _, item := range majaListB.Msg.Items {
		if item.Id == larsCreated.Msg.WorkItem.Id {
			t.Fatalf("Hardening-Q6 VIOLATION: Maja's ListWorkItems on Pod B leaked colleague Lars's ticket %s!", item.Id)
		}
	}

	// Maja MUST get `CodeNotFound` on Lars's ticket via ConnectRPC + `404` via TMF621 on Pod B!
	if _, err := majaOpsB.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		IdOrDisplayKey: larsCreated.Msg.WorkItem.Id,
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound when Maja probes Lars's ticket on Pod B, got %v", err)
	}
	tmfLarsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, cpSrvB.URL+"/tmf-api/troubleTicket/v5/troubleTicket/"+larsCreated.Msg.WorkItem.Id, nil)
	tmfLarsReq.Header.Set("Authorization", "Bearer "+majaTok)
	tmfLarsRes, err := cpSrvB.Client().Do(tmfLarsReq)
	if err != nil {
		t.Fatalf("TMF621 GET Lars ticket failed: %v", err)
	}
	_ = tmfLarsRes.Body.Close()
	if tmfLarsRes.StatusCode != http.StatusNotFound {
		t.Fatalf("expected TMF621 404 when Maja probes Lars's ticket on Pod B, got %d", tmfLarsRes.StatusCode)
	}

	// Maja MUST get `CodePermissionDenied` / `403` on operational surfaces (`ListAlarms`, `TopologyService.ListNodes`, `StreamDeltas`, `TMF642`)!
	if _, err := majaOpsB.ListAlarms(ctx, connect.NewRequest(&v1.ListAlarmsRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for client_requester ListAlarms, got %v", err)
	}
	if _, err := majaTopoB.ListNodes(ctx, connect.NewRequest(&v1.ListNodesRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for client_requester TopologyService.ListNodes, got %v", err)
	}
	majaSyncB := openmspv1connect.NewSyncServiceClient(cpSrvB.Client(), cpSrvB.URL)
	majaStreamReq := connect.NewRequest(&v1.StreamDeltasRequest{})
	majaStreamReq.Header().Set("Authorization", "Bearer "+majaTok)
	majaSt, sErr := majaSyncB.StreamDeltas(ctx, majaStreamReq)
	if sErr == nil {
		for majaSt.Receive() {
		}
		sErr = majaSt.Err()
		_ = majaSt.Close()
	}
	if connect.CodeOf(sErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for client_requester StreamDeltas, got %v", sErr)
	}
	tmfAlarmReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, cpSrvB.URL+"/tmf-api/alarmManagement/v5/alarm", nil)
	tmfAlarmReq.Header.Set("Authorization", "Bearer "+majaTok)
	tmfAlarmRes, err := cpSrvB.Client().Do(tmfAlarmReq)
	if err != nil {
		t.Fatalf("TMF642 GET alarms failed: %v", err)
	}
	_ = tmfAlarmRes.Body.Close()
	if tmfAlarmRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected TMF642 403 for client_requester, got %d", tmfAlarmRes.StatusCode)
	}

	// -------------------------------------------------------------------------
	// 3C. Cross-Pod EdgeTask Visibility Lease (`edge_tasks`) via TLS 1.3 SPIFFE mTLS
	// -------------------------------------------------------------------------
	fbTLS, err := cpStateA.SpiffeDev.IssueEdgeWorkerClientTLS(id.DemoTenantFjordBankID, "no-oslo-dc1")
	if err != nil {
		t.Fatalf("IssueEdgeWorkerClientTLS: %v", err)
	}
	fbHTTPClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: fbTLS, ForceAttemptHTTP2: true},
	}
	fbAgentOpt := bearerOpt(t, cpStateA, id.TemporalWorkerID, "agent_worker", id.DemoTenantFjordBankID)
	fbIntelA := openmspv1connect.NewIntelligenceServiceClient(cpSrvA.Client(), cpSrvA.URL, fbAgentOpt)
	fbExec, err := fbIntelA.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:        "idem-fjord-edge-exec",
		TenantId:              id.DemoTenantFjordBankID,
		WorkItemId:            id.DemoWorkItemFjordBank1042ID,
		TemporalWorkflowId:    "wf-fjord-1042-edge",
		TaintedUntrustedInput: false,
		LlmProviderModel:      "ollama/qwen2.5-coder:32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution(FjordBank) on Pod A failed: %v", err)
	}
	edgeToolInput := `{"target_revision":"7f3d901"}`
	_, edgeJCS, _ := audit.CanonicalizeJCS(json.RawMessage(edgeToolInput))
	edgeCapTok, err := cpStateA.Capabilities.Mint(crypto.CapabilityClaims{
		ConnectorBindingID:      id.DemoConnectorFjordBankArgoID,
		ConnectorBindingVersion: 1,
		JTI:                     id.NewV7(),
		TenantID:                id.DemoTenantFjordBankID,
		AgentExecutionID:        fbExec.Msg.Execution.Id,
		MCPToolName:             "argocd.rollbackToRevision",
		ApprovedInputSHA256:     edgeJCS,
		ExpiresAtUnix:           time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("Mint EdgeTask capability token: %v", err)
	}

	// Enqueue mutating EdgeTask on Pod A -> poll/lease on Pod B -> verify Pod A sees HasTask=false -> complete on Pod A!
	if _, err := edgeGwA.EnqueueEdgeTask(ctx, id.DemoTenantFjordBankID, "no-oslo-dc1", fbExec.Msg.Execution.Id, &v1.EdgeTaskEnvelope{
		IdempotencyKey:        "idem-cross-pod-edge-1",
		ConnectorBindingId:    id.DemoConnectorFjordBankArgoID,
		McpToolName:           "argocd.rollbackToRevision",
		ToolInputJson:         edgeToolInput,
		ActionCapabilityToken: edgeCapTok,
	}); err != nil {
		t.Fatalf("EnqueueEdgeTask on Pod A failed: %v", err)
	}

	fbWorkerA := openmspv1connect.NewEdgeGatewayServiceClient(fbHTTPClient, edgeSrvA.URL)
	fbWorkerB := openmspv1connect.NewEdgeGatewayServiceClient(fbHTTPClient, edgeSrvB.URL)

	pollOnB, err := fbWorkerB.PollEdgeTask(ctx, connect.NewRequest(&v1.PollEdgeTaskRequest{WorkerInstanceId: "edge-pod-b"}))
	if err != nil || !pollOnB.Msg.HasTask {
		t.Fatalf("expected EdgeTask enqueued on Pod A to be leased on Pod B via Postgres edge_tasks, err=%v res=%+v", err, pollOnB)
	}
	pollOnA, err := fbWorkerA.PollEdgeTask(ctx, connect.NewRequest(&v1.PollEdgeTaskRequest{WorkerInstanceId: "edge-pod-a"}))
	if err != nil || pollOnA.Msg.HasTask {
		t.Fatalf("expected Postgres edge_tasks visibility lease on Pod B to prevent duplicate delivery on Pod A, err=%v res=%+v", err, pollOnA)
	}
	if hb, err := fbWorkerA.HeartbeatEdgeTask(ctx, connect.NewRequest(&v1.HeartbeatEdgeTaskRequest{AeadSealedTaskToken: pollOnB.Msg.Task.AeadSealedTaskToken})); err != nil || hb.Msg.CancelRequested || !hb.Msg.LeasedUntil.AsTime().After(time.Now()) {
		t.Fatalf("renew lease from a different pod: %v, %v", hb, err)
	}
	if _, err := fbWorkerA.CompleteEdgeTask(ctx, connect.NewRequest(&v1.CompleteEdgeTaskRequest{
		AeadSealedTaskToken: pollOnB.Msg.Task.AeadSealedTaskToken,
		Status:              v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED,
		OutputSummaryJson:   `{"revision":"7f3d901"}`,
	})); err != nil {
		t.Fatalf("CompleteEdgeTask on Pod A for task leased on Pod B failed: %v", err)
	}

	// -------------------------------------------------------------------------
	// 4A & 4B. OpenBao `/v1/transit` GDPR Erasure, Tenant KEK Crypto-Shredding,
	//          AND Chain-Bound `entry_hash` HMAC Tamper Detection (`Hardening-Q3`)
	// -------------------------------------------------------------------------
	osloAdminSess := postgres.SessionContext{
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    id.DemoActorAstridID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantOsloLogisticsID},
		WriteTenantID:       id.DemoTenantOsloLogisticsID,
	}
	subID := id.NewV7()
	if _, err := pgStore.RegisterSubject(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subject.Registration{
		ID: subID, ExternalID: "zitadel-temp", EmailHMAC: "hmac-temp",
		DisplayName: "Temp Contractor", Email: "contractor@oslologistics.no",
	}); err != nil {
		t.Fatalf("RegisterSubject via OpenBao failed: %v", err)
	}
	resolvedBefore, err := pgStore.ResolveSubject(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID)
	if err != nil || resolvedBefore.Email != "contractor@oslologistics.no" {
		t.Fatalf("ResolveSubject before erasure failed: err=%v res=%+v", err, resolvedBefore)
	}
	if err := pgStore.EraseSubjectPersonalData(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID, resolvedBefore.ProfileVersion, time.Now().UTC()); err != nil {
		t.Fatalf("EraseSubjectPersonalData failed: %v", err)
	}
	resolvedAfter, err := pgStore.ResolveSubject(ctx, osloAdminSess, id.DemoTenantOsloLogisticsID, subID)
	if err != nil || !resolvedAfter.IsShredded || resolvedAfter.Email != "" {
		t.Fatalf("expected shredded subject after GDPR erasure, got %+v (err=%v)", resolvedAfter, err)
	}

	bergenAAD := []byte("openmsp.test.shred|" + id.DemoTenantBergenEnergyID)
	bergenCT, err := cpStateA.KMS.SealTenantEnvelope(ctx, id.DemoTenantBergenEnergyID, []byte(`{"secret":"grid-scada-topology"}`), bergenAAD)
	if err != nil {
		t.Fatalf("SealTenantEnvelope(Bergen): %v", err)
	}

	reviewedTenant, err := leadPartyA.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{TenantId: id.DemoTenantBergenEnergyID}))
	if err != nil {
		t.Fatal(err)
	}
	offRes, err := leadPartyA.InitiateTenantOffboarding(ctx, connect.NewRequest(&v1.InitiateTenantOffboardingRequest{
		ExpectedVersion:        reviewedTenant.Msg.Tenant.Version,
		IdempotencyKey:         "retire-bergen",
		TenantId:               id.DemoTenantBergenEnergyID,
		ShredOpenbaoTransitKek: true,
	}))
	if err != nil || offRes.Msg.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
		t.Fatalf("InitiateTenantOffboarding(ShredOpenbaoTransitKek=true) failed: err=%v res=%+v", err, offRes)
	}
	if _, err := cpStateB.KMS.OpenTenantEnvelope(ctx, id.DemoTenantBergenEnergyID, bergenCT, bergenAAD); err == nil {
		t.Fatal("expected OpenBao OpenTenantEnvelope on Pod B to fail permanently after DELETE /v1/transit/keys/tenant-kek-<Bergen>!")
	}

	auditorClientB := openmspv1connect.NewAuditServiceClient(cpSrvB.Client(), cpSrvB.URL, auditorOpt)
	bergenVerify, err := auditorClientB.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantBergenEnergyID,
	}))
	if err != nil || !bergenVerify.Msg.ChainIntact || !bergenVerify.Msg.OpenbaoHmacsVerified || bergenVerify.Msg.VerifiedEntryCount < 2 {
		t.Fatalf("expected NIS2/DORA audit hash chain + OpenBao root HMACs to survive tenant KEK shredding! err=%v msg=%+v", err, bergenVerify)
	}

	// 4B. Compromised-DBA Metadata Tamper Attack (`Hardening-Q3`):
	// Verify Oslo Logistics audit chain is intact, then bypass the SQL append-only trigger via
	// superuser `session_replication_role = 'replica'` to mutate `action` while leaving
	// `jcs_payload_sha256` & `stored_payload_sha256` untouched -> prove chain-bound `entry_hash`
	// + OpenBao `openmsp:audit:v1:<entry_hash>` HMAC catches the tampering immediately!
	osloVerifyBefore, err := auditorClientB.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	}))
	if err != nil || !osloVerifyBefore.Msg.ChainIntact || !osloVerifyBefore.Msg.OpenbaoHmacsVerified {
		t.Fatalf("VerifyAuditChain(Oslo before tamper) failed: err=%v msg=%+v", err, osloVerifyBefore)
	}

	tamperConn, err := pgx.Connect(ctx, pgSuperDSN)
	if err != nil {
		t.Fatalf("connect pgSuperDSN for audit tamper test: %v", err)
	}
	var tamperSeq int64
	var origAction string
	if err := tamperConn.QueryRow(ctx, `
		SELECT tenant_seq, action FROM public.audit_ledger
		 WHERE tenant_id = $1::UUID
		 ORDER BY tenant_seq DESC LIMIT 1
	`, id.DemoTenantOsloLogisticsID).Scan(&tamperSeq, &origAction); err != nil {
		_ = tamperConn.Close(ctx)
		t.Fatalf("select Oslo audit_ledger row for tamper test: %v", err)
	}
	tamperTx, err := tamperConn.Begin(ctx)
	if err != nil {
		_ = tamperConn.Close(ctx)
		t.Fatalf("begin tamperTx: %v", err)
	}
	_, _ = tamperTx.Exec(ctx, `SET LOCAL session_replication_role = 'replica'`)
	if _, err := tamperTx.Exec(ctx, `UPDATE public.audit_ledger SET action = 'forged.dba_coverup' WHERE tenant_id = $1::UUID AND tenant_seq = $2`, id.DemoTenantOsloLogisticsID, tamperSeq); err != nil {
		_ = tamperTx.Rollback(ctx)
		_ = tamperConn.Close(ctx)
		t.Fatalf("tamper UPDATE failed: %v", err)
	}
	_ = tamperTx.Commit(ctx)

	osloVerifyTampered, err := auditorClientB.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	}))
	if err != nil {
		_ = tamperConn.Close(ctx)
		t.Fatalf("VerifyAuditChain(Oslo tampered) RPC error: %v", err)
	}
	if osloVerifyTampered.Msg.ChainIntact && osloVerifyTampered.Msg.OpenbaoHmacsVerified {
		_ = tamperConn.Close(ctx)
		t.Fatalf("Hardening-Q3 VIOLATION! Compromised-DBA action tamper went undetected: %+v", osloVerifyTampered.Msg)
	}

	restoreTx, _ := tamperConn.Begin(ctx)
	_, _ = restoreTx.Exec(ctx, `SET LOCAL session_replication_role = 'replica'`)
	_, _ = restoreTx.Exec(ctx, `UPDATE public.audit_ledger SET action = $3 WHERE tenant_id = $1::UUID AND tenant_seq = $2`, id.DemoTenantOsloLogisticsID, tamperSeq, origAction)
	_ = restoreTx.Commit(ctx)
	_ = tamperConn.Close(ctx)

	osloVerifyRestored, err := auditorClientB.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	}))
	if err != nil || !osloVerifyRestored.Msg.ChainIntact || !osloVerifyRestored.Msg.OpenbaoHmacsVerified {
		t.Fatalf("expected Oslo audit chain to verify cleanly after restoring original action, err=%v msg=%+v", err, osloVerifyRestored)
	}

	// -------------------------------------------------------------------------
	// 5A, 5B & 5C. Multi-Connector `SourcePriority` Compaction, Cross-Pod JTI
	//              Single-Use Replay Rejection, Cold-Start Neo4j Bulk Re-Seed
	//              After PVC Wipe + JetStream Purge, Active-Standby Failover,
	//              and Total-Outage Fail-Closed OPA Gate (`Hardening-Q1` + `Q4`)
	// -------------------------------------------------------------------------
	brFjord, err := erikTopoB.GetBlastRadius(ctx, connect.NewRequest(&v1.GetBlastRadiusRequest{
		TargetTenantId: id.DemoTenantFjordBankID,
		TargetSidUris:  []string{"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api"},
	}))
	if err != nil || len(brFjord.Msg.AuthorizedImpactedServices) != 1 {
		t.Fatalf("Neo4j GetBlastRadius(FjordBank) on Pod B failed: err=%v res=%+v", err, brFjord)
	}
	impSvc := brFjord.Msg.AuthorizedImpactedServices[0]
	if impSvc.CfsUri != "sid:cfs:fjordbank:instant-payments" || impSvc.SlaTier != "platinum" || !impSvc.VipSubscriber || !impSvc.RequireClientProdCosign || impSvc.HasStaleTopologyHop {
		t.Fatalf("unexpected Neo4j TEMPLATE B CFS impact fields: %+v", impSvc)
	}

	redactedRep, err := cpStateB.Neo4j.ComputeBlastRadius(
		ctx,
		id.DemoTenantSharedInfraID,
		[]string{"sid:resource:shared:eu-north-envoy-mesh"},
		map[string]bool{id.DemoTenantSharedInfraID: true, id.DemoTenantOsloLogisticsID: true},
		time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("Neo4j cross-tenant redacted ComputeBlastRadius failed: %v", err)
	}
	if len(redactedRep.AuthorizedImpacted) != 0 || redactedRep.RedactedSummary.RedactedTenantCount != 1 || redactedRep.RedactedSummary.RedactedVIPCFSCount != 1 || redactedRep.RedactedSummary.RedactedPlatinumGoldCount != 1 {
		t.Fatalf("expected anonymized cross-tenant blast-radius summary without leaking FjordBank CFS, got %+v", redactedRep)
	}

	corrRes, err := erikTopoB.CorrelateRecentChanges(ctx, connect.NewRequest(&v1.CorrelateRecentChangesRequest{
		TenantId:        id.DemoTenantFjordBankID,
		OriginSidUri:    "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
		LookbackSeconds: 3600,
		MaxHops:         4,
	}))
	if err != nil || len(corrRes.Msg.Changes) != 1 || corrRes.Msg.Changes[0].CommitOrRunId != "a81f2c9" || corrRes.Msg.Changes[0].RollbackTarget != "7f3d901" {
		t.Fatalf("Neo4j TEMPLATE C CorrelateRecentChanges failed: err=%v res=%+v", err, corrRes)
	}

	// 5B. Register `gitops.argocd` (`MaxSourcePrio: 95`) and `observability.otel` (`MaxSourcePrio: 40`)
	// connectors on Pod A, then assert multi-connector topology across Pod A and Pod B!
	leadConnA := openmspv1connect.NewConnectorServiceClient(cpSrvA.Client(), cpSrvA.URL, astridLeadOpt)
	// Cross-tenant OpenBao secret path traversal MUST be rejected by PostgreSQL CHECK constraint!
	if _, err := leadConnA.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		ConnectorType:  "gitops.argocd",
		Name:           "Cross-Tenant Secret Steal Probe",
		ExecutionPlane: "CONTROL_PLANE",
		SecretRefUri:   "openbao://tenants/" + id.DemoTenantFjordBankID + "/argocd-prod",
	})); err == nil {
		t.Fatal("expected PostgreSQL connector_bindings CHECK constraint to reject cross-tenant openbao:// secret_ref_uri")
	}
	argoBind, err := leadConnA.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		ConnectorType:  "gitops.argocd",
		Name:           "Oslo ArgoCD Staging GitOps",
		ExecutionPlane: "CONTROL_PLANE",
		SecretRefUri:   "openbao://tenants/" + id.DemoTenantOsloLogisticsID + "/argocd-stg",
	}))
	if err != nil || argoBind.Msg.Binding.GetMaxSourcePrio() != 95 {
		t.Fatalf("RegisterConnectorBinding(gitops.argocd) failed: err=%v res=%+v", err, argoBind)
	}
	otelBind, err := leadConnA.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		ConnectorType:  "observability.otel",
		Name:           "Oslo OTel Discovery Collector",
		ExecutionPlane: "CONTROL_PLANE",
		SecretRefUri:   "openbao://tenants/" + id.DemoTenantOsloLogisticsID + "/otel-stg",
	}))
	if err != nil || otelBind.Msg.Binding.GetMaxSourcePrio() != 40 {
		t.Fatalf("RegisterConnectorBinding(observability.otel) failed: err=%v res=%+v", err, otelBind)
	}

	// High-priority ArgoCD (`95`) asserts Oslo Staging CFS + Namespace on Pod A
	if _, err := erikTopoA.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey:          id.NewV7(),
		TenantId:                id.DemoTenantOsloLogisticsID,
		ConnectorBindingId:      argoBind.Msg.Binding.Id,
		ConnectorBindingVersion: argoBind.Msg.Binding.Version,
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
				AttributesJson: `{"display_name":"ns/staging-dispatch (ArgoCD)","environment":"staging","gitops_owner":"platform-k8s"}`,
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
	})); err != nil {
		t.Fatalf("IngestAssertions(ArgoCD prio 95) on Pod A failed: %v", err)
	}

	// Lower-priority OTel (`40`) on Pod B tries to clobber `display_name` & `environment` AND then issues `NODE_RETIRE`!
	if _, err := erikTopoB.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey:          id.NewV7(),
		TenantId:                id.DemoTenantOsloLogisticsID,
		ConnectorBindingId:      otelBind.Msg.Binding.Id,
		ConnectorBindingVersion: otelBind.Msg.Binding.Version,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:ns/staging-dispatch",
				SubjectSubtype: "KubernetesNamespace",
				AttributesJson: `{"display_name":"CLOBBERED-BY-OTEL","environment":"production","otel_collector":"col-01"}`,
				TtlSeconds:     3600,
			},
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:ns/staging-dispatch",
				SubjectSubtype: "KubernetesNamespace",
			},
		},
	})); err != nil {
		t.Fatalf("IngestAssertions(OTel prio 40 upsert+retire) on Pod B failed: %v", err)
	}

	// `GetNode` from Postgres `graph_snapshots` MUST retain ArgoCD's winning attributes and remain active!
	nodeRead, err := erikTopoB.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		SidUri:   "sid:resource:k8s:ns/staging-dispatch",
	}))
	if err != nil || nodeRead.Msg.Node.GetDisplayName() != "ns/staging-dispatch (ArgoCD)" || !strings.Contains(nodeRead.Msg.Node.GetPropertiesJson(), `"environment":"staging"`) {
		t.Fatalf("Hardening-Q4 SourcePriority compaction failed on GetNode: err=%v node=%+v", err, nodeRead)
	}

	// Wait for BOTH Neo4j pods to project the compacted Oslo assertions via pgoutput -> NATS JetStream!
	waitReady("live WAL->JetStream->Neo4j projection of compacted Oslo assertions on both pods", 20*time.Second, func() error {
		newGraphSeq, _, ok := cpStateA.StreamBus.GraphAssertionWatermark(ctx)
		if !ok || newGraphSeq <= expectedGraphSeq {
			return fmt.Errorf("waiting for WALRelay to publish compacted graph assertions (seq=%d <= %d)", newGraphSeq, expectedGraphSeq)
		}
		for _, pod := range cpStateA.Neo4j.Pods {
			s, _, wErr := pod.Watermark(ctx)
			if wErr != nil || s < newGraphSeq {
				return fmt.Errorf("pod-%d seq=%d < %d (err=%v)", pod.Ordinal, s, newGraphSeq, wErr)
			}
		}
		return checkpointsReached(newGraphSeq)
	})

	// Verify `GetServiceSubgraph` served from live Neo4j 5.26 returns the compacted 2-node, 1-edge subgraph!
	subLive, err := erikTopoB.GetServiceSubgraph(ctx, connect.NewRequest(&v1.GetServiceSubgraphRequest{
		TenantId:   id.DemoTenantOsloLogisticsID,
		RootSidUri: "sid:cfs:oslo:staging-dispatch",
		MaxDepth:   3,
	}))
	if err != nil || len(subLive.Msg.Nodes) != 2 || len(subLive.Msg.Edges) != 1 {
		t.Fatalf("Neo4j GetServiceSubgraph failed: err=%v nodes=%d edges=%d", err, len(subLive.Msg.GetNodes()), len(subLive.Msg.GetEdges()))
	}

	// Two tenants deliberately use the same identifiers. Test the projected
	// traversal and its database fallback with a caller who can see both.
	operatorGraph := openmspv1connect.NewTopologyServiceClient(cpSrvA.Client(), cpSrvA.URL, astridLeadOpt)
	checkSharedIDs := seedGraphCollision(t, ctx, operatorGraph)
	waitReady("tenant-scoped paths on the active graph", 25*time.Second, checkSharedIDs)

	// Test Cross-Pod Stateless Capability JTI Single-Use Consumption (`Hardening-Q1`):
	// Mint `ALLOW_AUTO` capability token on Pod A -> consume once on Pod A -> replay on Pod B MUST fail!
	osloAgentOpt := bearerOpt(t, cpStateA, id.TemporalWorkerID, "agent_worker", id.DemoTenantOsloLogisticsID)
	osloIntelA := openmspv1connect.NewIntelligenceServiceClient(cpSrvA.Client(), cpSrvA.URL, osloAgentOpt)
	osloIntelB := openmspv1connect.NewIntelligenceServiceClient(cpSrvB.Client(), cpSrvB.URL, osloAgentOpt)

	agentExec, err := osloIntelA.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:        "idem-oslo-live-exec",
		TenantId:              id.DemoTenantOsloLogisticsID,
		WorkItemId:            id.DemoWorkItemOsloOrder2018ID,
		TemporalWorkflowId:    "wf-oslo-2018",
		TaintedUntrustedInput: false,
		LlmProviderModel:      "ollama/qwen2.5-coder:32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution(Oslo) on Pod A failed: %v", err)
	}

	toolInput := `{"target_sid_uri":"sid:resource:k8s:ns/staging-dispatch","namespace_slug":"route-opt-stg"}`
	evalPodA, err := osloIntelA.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		IdempotencyKey:          "idem-eval-pod-a-jti",
		TenantId:                id.DemoTenantOsloLogisticsID,
		AgentExecutionId:        agentExec.Msg.Execution.Id,
		WorkItemId:              id.DemoWorkItemOsloOrder2018ID,
		McpToolName:             "catalog.provisionNamespace",
		ProposedToolInputJson:   toolInput,
		ModelReportedConfidence: 0.95,
	}))
	if err != nil || evalPodA.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO || evalPodA.Msg.ActionCapabilityToken == "" {
		t.Fatalf("expected ALLOW_AUTO + ActionCapabilityToken on Pod A, got err=%v msg=%+v", err, evalPodA)
	}

	consume := &v1.ConsumeActionCapabilityRequest{
		TenantId:              id.DemoTenantOsloLogisticsID,
		AgentExecutionId:      agentExec.Msg.Execution.Id,
		McpToolName:           "catalog.provisionNamespace",
		ToolInputJson:         toolInput,
		ActionCapabilityToken: evalPodA.Msg.ActionCapabilityToken,
	}
	if _, err := osloIntelA.ConsumeActionCapability(ctx, connect.NewRequest(consume)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected rejection without the selected Argo binding, got %v", err)
	}
	consume.ConnectorBindingId = argoBind.Msg.Binding.Id
	consumedOnce, err := osloIntelA.ConsumeActionCapability(ctx, connect.NewRequest(consume))
	if err != nil || !consumedOnce.Msg.Consumed {
		t.Fatalf("first bound ConsumeActionCapability on Pod A failed: err=%v res=%+v", err, consumedOnce)
	}
	if _, err := osloIntelB.ConsumeActionCapability(ctx, connect.NewRequest(consume)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Hardening-Q1 VIOLATION! Expected cross-pod JTI replay on Pod B to fail with CodePermissionDenied, got %v", err)
	}

	// 5C. Cold-Start Neo4j Bulk Re-Seed After Standby PVC Wipe + 72h JetStream Retention Purge (`Hardening-Q4`):
	// Stop background workers briefly, wipe `neo4j-1` completely (`MATCH (n) DETACH DELETE n`),
	// AND purge `openmsp.*.graph_assertions` from NATS JetStream so `neo4j-1` CANNOT replay from JetStream
	// and MUST cold-seed directly from PostgreSQL `graph_snapshots`!
	stopWorkersA()
	stoppedA = true
	stopWorkersB()
	stoppedB = true

	wipeDrv, err := neo4j.NewDriverWithContext(neo1URI, neo4j.BasicAuth("neo4j", neo4jPass, ""))
	if err != nil {
		t.Fatalf("connect neo4j-1 for PVC wipe simulation: %v", err)
	}
	wipeSess := wipeDrv.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	if _, err := wipeSess.Run(ctx, `MATCH (n) DETACH DELETE n`, nil); err != nil {
		_ = wipeSess.Close(ctx)
		_ = wipeDrv.Close(ctx)
		t.Fatalf("wipe neo4j-1 failed: %v", err)
	}
	_ = wipeSess.Close(ctx)
	_ = wipeDrv.Close(ctx)

	walStream, err := cpStateB.StreamBus.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		t.Fatalf("open JetStream stream for retention purge simulation: %v", err)
	}
	if err := walStream.Purge(ctx, jetstream.WithPurgeSubject("openmsp.*.graph_assertions")); err != nil {
		t.Fatalf("purge openmsp.*.graph_assertions failed: %v", err)
	}

	// Stop primary `neo4j-0` BEFORE restarting Pod B background loops so ONLY cold-seeded `neo4j-1` can serve traffic!
	if out, err := exec.Command("docker", "stop", "-t", "1", neo0C.Name).CombinedOutput(); err != nil {
		t.Fatalf("docker stop neo4j-0 failed: %v (%s)", err, string(out))
	}

	stopWorkersB = cpStateB.StartBackgroundLoops(ctx, nil)
	stoppedB = false

	waitReady("cold-start bulk re-seed of wiped neo4j-1 from PostgreSQL graph_snapshots", 20*time.Second, func() error {
		seq, epoch, _, wErr := cpStateB.Neo4j.Pods[1].WatermarkWithEpoch(ctx)
		if wErr != nil {
			return wErr
		}
		if seq == 0 || epoch == "" {
			return fmt.Errorf("waiting for neo4j-1 cold-seed watermark (seq=%d epoch=%q)", seq, epoch)
		}
		return nil
	})

	// Prove cold-seeded standby `neo4j-1` serves `GetServiceSubgraph` AND preserves `ALLOW_AUTO`!
	subColdSeeded, err := erikTopoB.GetServiceSubgraph(ctx, connect.NewRequest(&v1.GetServiceSubgraphRequest{
		TenantId:   id.DemoTenantOsloLogisticsID,
		RootSidUri: "sid:cfs:oslo:staging-dispatch",
		MaxDepth:   3,
	}))
	if err != nil || len(subColdSeeded.Msg.Nodes) != 2 || len(subColdSeeded.Msg.Edges) != 1 {
		t.Fatalf("expected cold-seeded neo4j-1 to serve 2-node/1-edge Oslo subgraph, got err=%v res=%+v", err, subColdSeeded)
	}

	evalStandby, err := osloIntelB.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		IdempotencyKey:          "idem-eval-cold-seeded-standby",
		TenantId:                id.DemoTenantOsloLogisticsID,
		AgentExecutionId:        agentExec.Msg.Execution.Id,
		WorkItemId:              id.DemoWorkItemOsloOrder2018ID,
		McpToolName:             "catalog.provisionNamespace",
		ProposedToolInputJson:   toolInput,
		ModelReportedConfidence: 0.95,
	}))
	if err != nil || evalStandby.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO {
		t.Fatalf("expected cold-seeded Active->Standby Neo4j-1 failover to preserve ALLOW_AUTO! err=%v msg=%+v", err, evalStandby)
	}

	// Now stop standby Neo4j pod-1 (`docker stop`) -> total Neo4j outage!
	// Prove `GetBlastRadius` & `GetServiceSubgraph` stay online via PostgreSQL `graph_snapshots`
	// (`HasStaleTopologyHop=true`), AND `EvaluateAgentAction` fails closed to `REQUIRE_HUMAN_APPROVAL`!
	if out, err := exec.Command("docker", "stop", "-t", "1", neo1C.Name).CombinedOutput(); err != nil {
		t.Fatalf("docker stop neo4j-1 failed: %v (%s)", err, string(out))
	}

	if err := checkSharedIDs(); err != nil {
		t.Fatalf("PostgreSQL graph fallback: %v", err)
	}

	brFallback, err := erikTopoB.GetBlastRadius(ctx, connect.NewRequest(&v1.GetBlastRadiusRequest{
		TargetTenantId: id.DemoTenantOsloLogisticsID,
		TargetSidUris:  []string{"sid:resource:k8s:ns/staging-dispatch"},
	}))
	if err != nil || len(brFallback.Msg.AuthorizedImpactedServices) != 1 || !brFallback.Msg.AuthorizedImpactedServices[0].HasStaleTopologyHop {
		t.Fatalf("expected fail-closed Postgres fallback blast radius with HasStaleTopologyHop=true, err=%v res=%+v", err, brFallback)
	}
	subFallback, err := erikTopoB.GetServiceSubgraph(ctx, connect.NewRequest(&v1.GetServiceSubgraphRequest{
		TenantId:   id.DemoTenantOsloLogisticsID,
		RootSidUri: "sid:cfs:oslo:staging-dispatch",
		MaxDepth:   3,
	}))
	if err != nil || len(subFallback.Msg.Nodes) != 2 || len(subFallback.Msg.Edges) != 1 {
		t.Fatalf("expected Postgres fallback GetServiceSubgraph to stay online during total Neo4j outage, err=%v res=%+v", err, subFallback)
	}

	evalOutage, err := osloIntelB.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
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

	t.Run("worker assignments and provider automation are independent", func(t *testing.T) {
		checkWorkerGrants(t, ctx, leadPartyA, cpSrvA, cpStateB)
	})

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
	baseProdOpts := bootstrap.Options{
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
		NATSReplicas:         1, // single-node ephemeral NATS test container
		Neo4jBoltURIs:        []string{neo0RestartURI},
		Neo4jUsername:        "neo4j",
		Neo4jPassword:        neo4jPass,
	}
	if _, err := bootstrap.Run(ctx, baseProdOpts); err == nil {
		t.Fatal("expected production-ha bootstrap to fail closed when InitialProviderSlug/Name/PlatformAdmin are omitted")
	}
	demoLeakOpts := baseProdOpts
	demoLeakOpts.InitialProviderSlug = "nordiccloud-msp"
	demoLeakOpts.InitialProviderName = "NordicCloud MSP"
	demoLeakOpts.InitialPlatformAdmin = id.DemoActorAstridID
	if _, err := bootstrap.Run(ctx, demoLeakOpts); err == nil {
		t.Fatal("expected production-ha bootstrap to reject demo NordicCloud / Astrid identifiers")
	}

	seedProdOpts := baseProdOpts
	seedProdOpts.InitialProviderSlug = "scandia-sovereign-ops"
	seedProdOpts.InitialProviderName = "Scandia Sovereign Operations AS"
	seedProdOpts.InitialPlatformAdmin = id.NewV7()
	seedProdOpts.SeedDemo = true
	if _, err := bootstrap.Run(ctx, seedProdOpts); err == nil {
		t.Fatal("D05 VIOLATION! Expected production-ha bootstrap with SeedDemo=true to fail closed")
	}

	validProdOpts := baseProdOpts
	validProdOpts.InitialProviderSlug = "scandia-sovereign-ops"
	validProdOpts.InitialProviderName = "Scandia Sovereign Operations AS"
	validProdOpts.InitialPlatformAdmin = id.NewV7()
	prodRes, err := bootstrap.Run(ctx, validProdOpts)
	if err != nil {
		t.Fatalf("bootstrap.Run(production-ha) failed: %v", err)
	}
	if prodRes.SeededTenants != 1 {
		t.Fatalf("M2-Q7 VIOLATION! Expected production-ha bootstrap to seed ONLY 1 root shared-infra tenant (zero demo customers), got %d", prodRes.SeededTenants)
	}

	// A profile reconciliation must follow the stored policy even if the initial
	// administrator in the deployment configuration subsequently changes.
	engine, err := authz.NewSpiceDBEngine(authz.SpiceDBConfig{Endpoint: spiceC.HostPort, PresharedKey: spicePSK, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	t.Run("ticket relationships after team and sub-unit deletion", func(t *testing.T) {
		tenant, team, unit, user := id.NewV7(), id.NewV7(), id.NewV7(), id.NewV7()
		assigned, watching, managed, owned := id.NewV7(), id.NewV7(), id.NewV7(), id.NewV7()
		member := authz.Relationship{ResourceType: authz.TypeTeam, ResourceID: team, Relation: "member", SubjectType: authz.TypeUser, SubjectID: user}
		manager := authz.Relationship{ResourceType: authz.TypeSubUnit, ResourceID: unit, Relation: "unit_manager", SubjectType: authz.TypeUser, SubjectID: user}
		grants := []authz.Relationship{member, manager,
			{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: "client_requester", SubjectType: authz.TypeUser, SubjectID: user},
			{ResourceType: authz.TypeWorkItem, ResourceID: assigned, Relation: "assigned_team", SubjectType: authz.TypeTeam, SubjectID: team, SubjectRelation: "membership"},
			{ResourceType: authz.TypeWorkItem, ResourceID: watching, Relation: "watcher", SubjectType: authz.TypeTeam, SubjectID: team, SubjectRelation: "membership"},
			{ResourceType: authz.TypeWorkItem, ResourceID: managed, Relation: "sub_unit", SubjectType: authz.TypeSubUnit, SubjectID: unit},
			{ResourceType: authz.TypeWorkItem, ResourceID: owned, Relation: "requester", SubjectType: authz.TypeUser, SubjectID: user},
		}
		tickets := []string{assigned, watching, managed, owned}
		for _, ticket := range tickets {
			grants = append(grants, authz.Relationship{ResourceType: authz.TypeWorkItem, ResourceID: ticket, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenant})
		}
		check := func(ticket string, want bool) {
			t.Helper()
			ok, _, err := engine.CheckPermission(ctx, authz.CheckRequest{ResourceType: authz.TypeWorkItem, ResourceID: ticket, Permission: "view", SubjectType: authz.TypeUser, SubjectID: user, Consistency: authz.ConsistencyFullyConsistent})
			if err != nil || ok != want {
				t.Errorf("ticket %s: want view=%t, got %t (%v)", ticket, want, ok, err)
			}
		}
		if _, err := engine.WriteRelationships(ctx, authz.Changes{Touch: grants}); err != nil {
			t.Fatal(err)
		}
		for _, ticket := range tickets {
			check(ticket, true)
		}
		if _, err := engine.PurgeDirectoryObject(ctx, authz.TypeTeam, team); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.PurgeDirectoryObject(ctx, authz.TypeSubUnit, unit); err != nil {
			t.Fatal(err)
		}
		// A delayed membership touch must not resurrect an assignment to a deleted object.
		if _, err := engine.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{member, manager}}); err != nil {
			t.Fatal(err)
		}
		for _, ticket := range tickets {
			check(ticket, ticket == owned)
		}
	})
	rootCheck := authz.CheckRequest{ResourceType: authz.TypeTenantOrg, ResourceID: prodRes.RootInfraTenantID, Permission: "msp_operator", SubjectType: authz.TypeUser, SubjectID: validProdOpts.InitialPlatformAdmin, Consistency: authz.ConsistencyFullyConsistent}
	if ok, _, err := engine.CheckPermission(ctx, rootCheck); err != nil || !ok {
		t.Fatalf("initial root policy: allowed %v, error %v", ok, err)
	}
	prodConn, err := pgx.Connect(ctx, prodSuperDSN)
	if err != nil {
		t.Fatal(err)
	}
	_, err = prodConn.Exec(ctx, `UPDATE public.tenants SET autonomy_governance='{"require_jit_for_msp":true}', version=version+1 WHERE id=$1`, prodRes.RootInfraTenantID)
	_ = prodConn.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	validProdOpts.InitialPlatformAdmin = id.NewV7()
	if _, err := bootstrap.Run(ctx, validProdOpts); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := engine.CheckPermission(ctx, rootCheck); err != nil || ok {
		t.Fatalf("JIT root policy: allowed %v, error %v", ok, err)
	}
	adminCheck := authz.CheckRequest{ResourceType: authz.TypeProviderOrg, ResourceID: prodRes.ProviderID, Permission: "administer_platform", SubjectType: authz.TypeUser, SubjectID: validProdOpts.InitialPlatformAdmin, Consistency: authz.ConsistencyFullyConsistent}
	if ok, _, err := engine.CheckPermission(ctx, adminCheck); err != nil || ok {
		t.Fatalf("unexpected new administrator: allowed %v, error %v", ok, err)
	}

	// =========================================================================
	// PHASE 7: Live PostgreSQL 17 `B23` Upgrade Matrix
	//   (A) Pre-006 catalog with multi-minor `1.0` + `1.1` -> fixed `006` -> `007`
	//   (B) Legacy v1.0.0 `006` checksum + 4-col constraint -> `007`
	// =========================================================================
	migs := schemas.OrderedPostgresMigrations()
	sha256Str := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	b23AdminConn, err := pgx.Connect(ctx, pgSuperDSN)
	if err != nil {
		t.Fatalf("B23 connect super: %v", err)
	}
	for _, dbName := range []string{"openmsp_b23_pre006", "openmsp_b23_legacy006"} {
		if _, err := b23AdminConn.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
			_ = b23AdminConn.Close(ctx)
			t.Fatalf("B23 CREATE DATABASE %s: %v", dbName, err)
		}
	}
	_ = b23AdminConn.Close(ctx)

	// (A) Pre-006 multi-minor 1.0 + 1.1 -> fixed 006 -> 007
	pre006DSN := fmt.Sprintf("postgres://postgres:%s@%s/openmsp_b23_pre006?sslmode=disable", pgSuperPass, pgC.HostPort)
	preConn, err := pgx.Connect(ctx, pre006DSN)
	if err != nil {
		t.Fatalf("B23(A) connect: %v", err)
	}
	for _, m := range migs[:5] {
		if _, err := preConn.Exec(ctx, m.SQL); err != nil {
			_ = preConn.Close(ctx)
			t.Fatalf("B23(A) apply %s: %v", m.Version, err)
		}
	}
	if _, err := preConn.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', false)`); err != nil {
		_ = preConn.Close(ctx)
		t.Fatalf("B23(A) set_config: %v", err)
	}
	for _, m := range migs[:5] {
		if _, err := preConn.Exec(ctx, `INSERT INTO public.schema_migrations (version, checksum_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING`, m.Version, sha256Str(m.SQL)); err != nil {
			_ = preConn.Close(ctx)
			t.Fatalf("B23(A) record %s: %v", m.Version, err)
		}
	}
	b23ProvID, b23RootID := id.NewV7(), id.NewV7()
	if _, err := preConn.Exec(ctx, `INSERT INTO public.providers (id, slug, display_name) VALUES ($1::UUID, 'b23-prov', 'B23 Provider')`, b23ProvID); err != nil {
		_ = preConn.Close(ctx)
		t.Fatalf("B23(A) seed provider: %v", err)
	}
	if _, err := preConn.Exec(ctx, `
		INSERT INTO public.tenants (id, provider_id, slug, display_name, is_provider_root_infra, status, openbao_transit_kek_name)
		VALUES ($2::UUID, $1::UUID, 'b23-root', 'B23 Root', true, 'active', $3)
	`, b23ProvID, b23RootID, "tenant-kek-"+b23RootID); err != nil {
		_ = preConn.Close(ctx)
		t.Fatalf("B23(A) seed root tenant: %v", err)
	}
	if _, err := preConn.Exec(ctx, `
		INSERT INTO public.blueprints (id, provider_id, owner_tenant_id, key, major_version, minor_version, kind, status, title, json_schema)
		VALUES
			($2::UUID, $1::UUID, NULL, 'b23.multi.minor', 1, 0, 'catalog_spec', 'published', 'Multi Minor v1.0', '{"type":"object"}'),
			($3::UUID, $1::UUID, NULL, 'b23.multi.minor', 1, 1, 'catalog_spec', 'published', 'Multi Minor v1.1', '{"type":"object"}')
	`, b23ProvID, id.NewV7(), id.NewV7()); err != nil {
		_ = preConn.Close(ctx)
		t.Fatalf("B23(A) seed pre-006 multi-minor 1.0+1.1: %v", err)
	}
	if _, err := preConn.Exec(ctx, `
		INSERT INTO public.work_items(tenant_id,kind,display_key,title,lifecycle_state,requester_pseudonym_id,blueprint_id)
		SELECT $1::uuid,'trouble_ticket','OLD-1','Historical ticket','acknowledged',$2::uuid,id
		  FROM public.blueprints WHERE provider_id=$3::uuid AND key='b23.multi.minor' AND minor_version=0`,
		b23RootID, id.NewV7(), b23ProvID); err != nil {
		t.Fatal(err)
	}
	_ = preConn.Close(ctx)

	if err := postgres.ApplyMigrations(ctx, pre006DSN, pgAppPass, pgWALPass, true, "pre006_events"); err != nil {
		t.Fatalf("B23(A) VIOLATION: pre-006 multi-minor upgrade -> 006 -> 007 failed: %v", err)
	}
	preVerify, err := pgx.Connect(ctx, pre006DSN)
	if err != nil {
		t.Fatalf("B23(A) verify connect: %v", err)
	}
	var b23Count, b23LatestCount int
	var b23SchemaVer string
	_, _ = preVerify.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', false)`)
	if err := preVerify.QueryRow(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE is_latest_in_major AND minor_version = 1)
		  FROM public.blueprints
		 WHERE provider_id = $1::UUID AND key = 'b23.multi.minor' AND major_version = 1
	`, b23ProvID).Scan(&b23Count, &b23LatestCount); err != nil {
		_ = preVerify.Close(ctx)
		t.Fatalf("B23(A) verify rows: %v", err)
	}
	if err := preVerify.QueryRow(ctx, `SELECT schema_version FROM public.store_metadata WHERE singleton_key = TRUE`).Scan(&b23SchemaVer); err != nil {
		_ = preVerify.Close(ctx)
		t.Fatalf("B23(A) verify schema_version: %v", err)
	}
	var missing int
	if err := preVerify.QueryRow(ctx, `
		SELECT count(*) FROM app.unresolved_blueprint_pins
		 WHERE tenant_id=$1 AND blueprint_major_version=1 AND blueprint_minor_version=0`, b23RootID).Scan(&missing); err != nil || missing != 1 {
		t.Fatalf("upgrade must identify missing creation rules, count=%d err=%v", missing, err)
	}
	_ = preVerify.Close(ctx)
	if b23Count != 2 || b23LatestCount != 1 || b23SchemaVer != "1.0.1" {
		t.Fatalf("B23(A) unexpected post-upgrade state: count=%d latestV11=%d schema_version=%q", b23Count, b23LatestCount, b23SchemaVer)
	}

	// (B) Legacy v1.0.0 `006` checksum + 4-col unique constraint -> `007`
	legacy006DSN := fmt.Sprintf("postgres://postgres:%s@%s/openmsp_b23_legacy006?sslmode=disable", pgSuperPass, pgC.HostPort)
	legConn, err := pgx.Connect(ctx, legacy006DSN)
	if err != nil {
		t.Fatalf("B23(B) connect: %v", err)
	}
	for _, m := range migs[:6] {
		if _, err := legConn.Exec(ctx, m.SQL); err != nil {
			_ = legConn.Close(ctx)
			t.Fatalf("B23(B) apply %s: %v", m.Version, err)
		}
	}
	_, _ = legConn.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', false)`)
	for _, m := range migs[:6] {
		sum := sha256Str(m.SQL)
		if m.Version == "006_v1_ga_scim_oncall_metering_and_gitops.sql" && len(m.AcceptedLegacyChecksums) > 0 {
			sum = m.AcceptedLegacyChecksums[0]
		}
		if _, err := legConn.Exec(ctx, `INSERT INTO public.schema_migrations (version, checksum_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING`, m.Version, sum); err != nil {
			_ = legConn.Close(ctx)
			t.Fatalf("B23(B) record %s: %v", m.Version, err)
		}
	}
	// Simulate legacy 4-col constraint from original v1.0.0 006 before applying 007!
	if _, err := legConn.Exec(ctx, `ALTER TABLE public.blueprints DROP CONSTRAINT IF EXISTS blueprints_provider_tenant_key_major_minor_uniq`); err != nil {
		_ = legConn.Close(ctx)
		t.Fatalf("B23(B) drop 5-col constraint: %v", err)
	}
	if _, err := legConn.Exec(ctx, `ALTER TABLE public.blueprints ADD CONSTRAINT blueprints_provider_tenant_key_major_uniq UNIQUE NULLS NOT DISTINCT (provider_id, owner_tenant_id, key, major_version)`); err != nil {
		_ = legConn.Close(ctx)
		t.Fatalf("B23(B) simulate legacy 4-col constraint: %v", err)
	}
	_ = legConn.Close(ctx)

	if err := postgres.ApplyMigrations(ctx, legacy006DSN, pgAppPass, pgWALPass, true, "stored006_events"); err != nil {
		t.Fatalf("B23(B) VIOLATION: legacy v1.0.0 006 -> 007 upgrade failed: %v", err)
	}
	legVerify, err := pgx.Connect(ctx, legacy006DSN)
	if err != nil {
		t.Fatalf("B23(B) verify connect: %v", err)
	}
	var legVer string
	var has5Col bool
	_, _ = legVerify.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', false)`)
	_ = legVerify.QueryRow(ctx, `SELECT schema_version FROM public.store_metadata WHERE singleton_key = TRUE`).Scan(&legVer)
	_ = legVerify.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'blueprints_provider_tenant_key_major_minor_uniq')`).Scan(&has5Col)
	_ = legVerify.Close(ctx)
	if legVer != "1.0.1" || !has5Col {
		t.Fatalf("B23(B) unexpected post-upgrade state: schema_version=%q has5Col=%v", legVer, has5Col)
	}
}
