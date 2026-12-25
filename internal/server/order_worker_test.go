package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

type orderWorker struct {
	st       *State
	session  postgres.SessionContext
	db       *pgx.Conn
	url, jwt string
}

func newOrderWorker(t *testing.T) orderWorker {
	t.Helper()
	st, session, _ := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	st.Drivers.K8sConnectorEnabled = true
	st.Drivers.OpenBaoKVSecretMount = "secret"
	_, jwt := bearerOption(t, st, id.NewV7(), "agent_worker", session.WriteTenantID)
	srv := httptest.NewServer(NewControlPlaneServer(st).Handler())
	t.Cleanup(srv.Close)
	db, err := pgx.Connect(t.Context(), os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	return orderWorker{st, session, db, srv.URL, jwt}
}

func (w orderWorker) authorize(t *testing.T, cb *v1.ConnectorBinding) {
	t.Helper()
	if err := w.st.KMS.WriteTenantKVSecret(t.Context(), "secret", cb.TenantId, cb.SecretRefUri, map[string]string{"token": "order-credential"}); err != nil {
		t.Fatal(err)
	}
}

type stepResult struct {
	journal          serviceorder.Journal
	AgentExecutionID string
	Error            string
	Result           *struct {
		ItemCode string
		Mutated  bool
	}
}

func (w orderWorker) attempt(t *testing.T, order *v1.WorkItem, run string, reverse, finish bool, expected v1.OrderOperationPhase) stepResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var dispatch json.RawMessage
	err := w.db.QueryRow(ctx, `SELECT tokenized_payload FROM public.wal_relay_events WHERE tenant_id=$1 AND entity_type='temporal_dispatch' AND entity_id=$2`, order.TenantId, order.TemporalWorkflowId).Scan(&dispatch)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"url": w.url, "jwt": w.jwt, "dispatch": dispatch, "runId": run, "compensate": reverse, "finish": finish})
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, "node", "../../workers/worker-ts/scripts/submit-order-fixture.mjs")
	child.Stdin = bytes.NewReader(payload)
	output, err := child.CombinedOutput()
	var out stepResult
	if err != nil || json.Unmarshal(output, &out) != nil || out.AgentExecutionID == "" {
		t.Fatalf("worker: %v %.800s", err, output)
	}
	journal := &out.journal
	if err := w.db.QueryRow(ctx, `SELECT journal FROM public.service_order_operations WHERE tenant_id=$1 AND order_work_item_id=$2 AND item_code='service'`, order.TenantId, order.Id).Scan(journal); err != nil {
		t.Fatal(err)
	}
	success := expected == serviceorder.Fulfilled || expected == serviceorder.Compensated
	if journal.Phase != expected || success != (out.Error == "") || success != (out.Result != nil) {
		t.Fatalf("wanted %s, got %s: %.450s", expected, journal.Phase, output)
	}
	if finish {
		batch, err := w.st.PGStore.ReadAgentTrace(ctx, w.session, order.TenantId, out.AgentExecutionID, 0)
		frames := batch.Frames
		if err != nil || len(frames) != 1 {
			t.Fatalf("expected 1 terminal trace, got %d %v", len(frames), err)
		}
	}
	return out
}

func TestPostgresOrderWorkerWebhook(t *testing.T) {
	w := newOrderWorker(t)
	tenant := w.session.WriteTenantID
	target := "sid:cfs:" + tenant + ":warehouse"
	var posts, deletes atomic.Int32
	var operation atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Operation                   string `json:"operation_id"`
			Reference, Reverses, Action string
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Header.Get("Authorization") != "Bearer order-credential" || body.Operation == "" || r.Header.Get("X-OpenMSP-Idempotency-Key") != body.Operation {
			t.Error("missing authenticated operation")
			rw.WriteHeader(400)
			return
		}
		switch r.Method {
		case "POST":
			if posts.Add(1) != 1 || body.Action != "add" {
				t.Error("unexpected POST")
			}
			operation.Store(body.Operation)
			// A competing writer takes the target between reservation and
			// publication. A fresh worker must recover the remote receipt.
			if err := w.st.PGStore.UpsertGraphAssertion(r.Context(), w.session, graph.Assertion{
				Kind: "node_upsert", TenantID: tenant, SubjectLayer: "customer_facing_service", SubjectURI: target,
				SubjectSubtype: "Service", SourceConnector: "other", SourcePriority: 80, FreshnessPolicy: "human_attested", Now: time.Now().UTC(), Attributes: map[string]any{"display_name": "Concurrent writer"},
			}); err != nil {
				t.Error(err)
			}
		case "DELETE":
			if deletes.Add(1) != 1 || body.Action != "delete" || body.Reverses != operation.Load() || body.Reference != "committed" || body.Operation != strings.TrimSuffix(body.Reverses, "-apply")+"-reverse" {
				t.Error("unexpected reversal")
			}
		default:
			t.Error("wrong method")
		}
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, `{"operation_id":%q,"outcome":"applied","reference":"committed"}`, body.Operation)
	}))
	defer srv.Close()
	bp, cb := orderFixture(t, w.st, w.session, "provisionWebhookWorkflow", "catalog.webhook", fmt.Sprintf(`{"catalog_keys":["service.testing"],"endpoint_url":%q}`, srv.URL))
	order := createOrder(t, NewControlPlaneServer(w.st), postgresWorkerContext(t, w.session), tenant, bp.Id, target, `{"display_name":"Warehouse"}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	run := id.NewV7()
	denied := w.attempt(t, order, run, false, false, 0)
	if posts.Load() != 0 || deletes.Load() != 0 || !strings.Contains(strings.ToLower(denied.Error), "secret") {
		t.Fatalf("lease denial: %s", denied.Error)
	}
	w.authorize(t, cb)
	first := w.attempt(t, order, run, false, false, serviceorder.Applied)
	retry := w.attempt(t, order, run, false, true, serviceorder.Applied)
	rollback := w.attempt(t, order, id.NewV7(), true, true, serviceorder.Compensated)
	if first.AgentExecutionID != denied.AgentExecutionID || first.AgentExecutionID != retry.AgentExecutionID || first.AgentExecutionID == rollback.AgentExecutionID || !rollback.Result.Mutated || posts.Load() != 1 || deletes.Load() != 1 {
		t.Fatalf("lost idempotency: %d submissions, %d reversals", posts.Load(), deletes.Load())
	}
	node, ok, err := w.st.PGStore.GetGraphNode(t.Context(), w.session, tenant, target)
	if err != nil || !ok || len(node.ActiveSources) != 1 || node.ActiveSources["other"].Attributes["display_name"] != "Concurrent writer" {
		t.Fatalf("concurrent state lost: %v %v", node, err)
	}
}

// Use the shipped catalog definition with an independent UUID, like a new
// publication. Dispatch by UUID must perform all five API writes.
func TestPostgresOrderWorkerNamespace(t *testing.T) {
	w := newOrderWorker(t)
	tenant := w.session.WriteTenantID
	var bp *v1.Blueprint
	for _, candidate := range blueprint.Starters(w.session.ProviderID) {
		if candidate.Id == id.DemoBlueprintK8sNamespaceID {
			bp = candidate
		}
	}
	if bp == nil {
		t.Fatal("missing namespace offering")
	}
	team := &v1.Team{Id: id.NewV7(), TenantId: tenant, Slug: "sre-payments", DisplayName: "Staging"}
	if err := w.st.PGStore.UpsertTeam(t.Context(), w.session, team); err != nil {
		t.Fatal(err)
	}
	bp.Id = id.NewV7()
	if err := w.st.PGStore.UpsertBlueprint(t.Context(), w.session, bp); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	objects := map[string]map[string]any{}
	var kinds, removed []string
	paths := map[string]string{
		"Namespace":      "/api/v1/namespaces",
		"NetworkPolicy":  "/apis/networking.k8s.io/v1/namespaces/warehouse/networkpolicies",
		"ResourceQuota":  "/api/v1/namespaces/warehouse/resourcequotas",
		"ExternalSecret": "/apis/external-secrets.io/v1/namespaces/warehouse/externalsecrets",
		"ApplicationSet": "/apis/argoproj.io/v1alpha1/namespaces/argocd/applicationsets",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer order-credential" {
			t.Error("missing credential")
			rw.WriteHeader(401)
			return
		}
		if r.Method == "POST" {
			var object map[string]any
			if err := json.NewDecoder(r.Body).Decode(&object); err != nil {
				t.Error(err)
				rw.WriteHeader(400)
				return
			}
			kind, _ := object["kind"].(string)
			meta, _ := object["metadata"].(map[string]any)
			name, _ := meta["name"].(string)
			if paths[kind] != r.URL.Path || name == "" || slices.Contains(kinds, kind) {
				t.Errorf("unexpected %s at %s", kind, r.URL.Path)
				rw.WriteHeader(409)
				return
			}
			annotations, _ := meta["annotations"].(map[string]any)
			if annotations["openmsp.io/tenant-id"] != tenant || annotations["openmsp.io/order-operation"] == nil {
				t.Error("missing order owner")
			}
			spec, _ := json.Marshal(object["spec"])
			var want []string
			switch kind {
			case "Namespace":
				if name != "warehouse" {
					t.Errorf("namespace = %s", name)
				}
			case "NetworkPolicy":
				want = []string{`"podSelector":{}`, `"policyTypes":["Ingress","Egress"]`}
			case "ResourceQuota":
				want = []string{`"requests.cpu":"8"`, `"limits.cpu":"8"`}
			case "ExternalSecret":
				want = []string{"ClusterSecretStore", "openbao", "tenants/" + tenant + "/namespaces/warehouse"}
			case "ApplicationSet":
				want = []string{"https://git.example.test/stack", "release", "workloads", "warehouse", "orders"}
			}
			for _, value := range want {
				if !bytes.Contains(spec, []byte(value)) {
					t.Errorf("%s missing %s in %s", kind, value, spec)
				}
			}
			kinds = append(kinds, kind)
			meta["uid"], meta["resourceVersion"] = id.NewV7(), "1"
			objects[r.URL.Path+"/"+name] = object
			rw.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(rw).Encode(object)
			return
		}
		obj, ok := objects[r.URL.Path]
		if !ok {
			rw.WriteHeader(404)
			fmt.Fprintf(rw, `{"kind":"Status","code":404,"status":"Failure","reason":"NotFound","details":{"name":%q}}`, path.Base(r.URL.Path))
			return
		}
		meta := obj["metadata"].(map[string]any)
		switch r.Method {
		case "GET":
			// A status update after creation changes the version, not the UID.
			meta["resourceVersion"] = "2"
			_ = json.NewEncoder(rw).Encode(obj)
		case "DELETE":
			var opts struct {
				Kind, PropagationPolicy string
				Preconditions           struct{ UID, ResourceVersion string }
			}
			if err := json.NewDecoder(r.Body).Decode(&opts); err != nil || opts.Kind != "DeleteOptions" || opts.PropagationPolicy != "Foreground" || opts.Preconditions.UID != meta["uid"] || opts.Preconditions.ResourceVersion != "2" {
				t.Error("unguarded deletion")
				rw.WriteHeader(409)
				return
			}
			removed = append(removed, obj["kind"].(string))
			delete(objects, r.URL.Path)
			rw.WriteHeader(http.StatusAccepted)
		default:
			t.Errorf("unexpected request %s", r.Method)
			rw.WriteHeader(405)
		}
	}))
	defer srv.Close()
	cb := &v1.ConnectorBinding{Id: id.NewV7(), TenantId: tenant, Name: "Namespace", ConnectorType: "cloud.kubernetes", ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tenant + "/orders", Version: 1, Enabled: true,
		ConfigPayloadJson: fmt.Sprintf(`{"catalog_keys":["k8s.namespace.provision"],"api_server_url":%q,
		"cluster_name":"warehouse","cluster_secret_store":"openbao","namespaces":["warehouse","argocd"],
		"argo_namespace":"argocd","argo_project":"orders","argo_repo_url":"https://git.example.test/stack","argo_revision":"release","argo_path":"workloads"}`, srv.URL)}
	if err := w.st.PGStore.CreateConnectorBinding(t.Context(), w.session, cb); err != nil {
		t.Fatal(err)
	}
	w.authorize(t, cb)
	order := createOrder(t, NewControlPlaneServer(w.st), postgresWorkerContext(t, w.session), tenant, bp.Id, "", `{"namespace_slug":"warehouse","environment":"staging","cpu_quota_cores":8,"cost_center":"CC-44"}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	if order.AssignedTeamId != team.Id {
		t.Fatalf("staging route assigned to %q, want %q", order.AssignedTeamId, team.Id)
	}
	result := w.attempt(t, order, id.NewV7(), false, true, serviceorder.Fulfilled)
	node, ok, err := w.st.PGStore.GetGraphNode(t.Context(), w.session, tenant, order.OrderItems[0].TargetCfsUri)
	if err != nil || !ok {
		t.Fatalf("missing service: %v", err)
	}
	attrs := node.ActiveSources["service-order"].Attributes
	if attrs["order_operation_id"] != order.OrderItems[0].Id || len(attrs) != 3 || attrs["display_name"] != "service" || attrs["provisioner"] != "kubernetes" {
		t.Fatalf("unexpected public service attributes: %v", attrs)
	}
	receipt := result.journal.Receipt
	if len(receipt.GetResources()) != 5 {
		t.Fatal("missing resource identities in the private operation journal")
	}
	for _, obj := range receipt.Resources {
		if !id.IsUUID(obj.Uid) {
			t.Errorf("missing uid: %v", obj)
		}
	}
	w.attempt(t, order, id.NewV7(), true, true, serviceorder.Compensated)
	mu.Lock()
	defer mu.Unlock()
	if len(kinds) != 5 || !slices.Equal(removed, []string{"ApplicationSet", "Namespace"}) {
		t.Errorf("created %v deleted %v", kinds, removed)
	}
}

func TestPostgresOrderWorkerRoleExpiry(t *testing.T) {
	w := newOrderWorker(t)
	tenant := w.session.WriteTenantID
	var calls atomic.Int32
	var expiry atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var b struct {
			Operation string `json:"operation_id"`
			Subject   string `json:"requester_pseudonym_id"`
			Expiry    string `json:"expires_at"`
			Reference string
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Subject != w.session.ActorPseudonymID || b.Operation == "" {
			t.Errorf("role order supplied an invalid recipient: %v %q", err, b.Subject)
			rw.WriteHeader(400)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		switch calls.Add(1) {
		case 1:
			end, err := time.Parse(time.RFC3339, b.Expiry)
			if r.Method != "POST" || err != nil || time.Until(end) > 2*time.Hour || time.Until(end) < time.Hour+55*time.Minute {
				t.Errorf("unexpected role grant deadline %q", b.Expiry)
			}
			expiry.Store(b.Expiry)
			// The provider confirms a role change but omits the end time.
			// The worker must retain the reference and compensate it.
		case 2:
			if r.Method != "DELETE" || b.Reference != "role-receipt" || expiry.Load() != b.Expiry {
				t.Error("incorrect role reversal")
			}
		default:
			t.Error("duplicate role change")
		}
		fmt.Fprintf(rw, `{"operation_id":%q,"outcome":"applied","reference":"role-receipt","requester_pseudonym_id":%q}`, b.Operation, b.Subject)
	}))
	defer srv.Close()
	bp, cb := orderFixture(t, w.st, w.session, "grantTimeBoxedRoleWorkflow", "catalog.webhook", fmt.Sprintf(`{"catalog_keys":["service.testing"],"endpoint_url":%q}`, srv.URL))
	w.authorize(t, cb)
	order := createOrder(t, NewControlPlaneServer(w.st), postgresWorkerContext(t, w.session), tenant, bp.Id, "", `{"role_slug":"logs-investigator","business_reason":"Investigate an alert","duration_hours":2}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	w.attempt(t, order, id.NewV7(), false, true, serviceorder.Partial)
	w.attempt(t, order, id.NewV7(), true, true, serviceorder.Compensated)
	if calls.Load() != 2 {
		t.Fatal("missing role reversal")
	}
}

func TestPostgresOrderWorkerRestoresWebhookInputs(t *testing.T) {
	w := newOrderWorker(t)
	tenant := w.session.WriteTenantID
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var b struct {
			Operation           string `json:"operation_id"`
			Reference, Reverses string
			Characteristics     map[string]any
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Operation == "" {
			t.Error("invalid request")
			rw.WriteHeader(400)
			return
		}
		n := calls.Add(1)
		want := "small"
		switch n {
		case 1:
			if r.Method != "POST" || b.Reference != "" {
				t.Error("incorrect initial create")
			}
		case 2:
			want = "large"
			if r.Method != "PATCH" || b.Reference != "ref-1" || b.Reverses != "" {
				t.Error("missing original reference")
			}
		case 3:
			if r.Method != "PATCH" || b.Reference != "ref-2" || b.Reverses == "" {
				t.Error("missing modify reference")
			}
		default:
			t.Error("unexpected repetition")
		}
		if len(b.Characteristics) != 1 || b.Characteristics["size"] != want {
			t.Errorf("expected only size %q, got %v", want, b.Characteristics)
		}
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, `{"operation_id":%q,"outcome":"applied","reference":"ref-%d"}`, b.Operation, n)
	}))
	defer srv.Close()
	bp, cb := orderFixture(t, w.st, w.session, "provisionWebhookWorkflow", "catalog.webhook", fmt.Sprintf(`{"catalog_keys":["service.testing"],"endpoint_url":%q}`, srv.URL))
	w.authorize(t, cb)
	cp := NewControlPlaneServer(w.st)
	ctx := postgresWorkerContext(t, w.session)
	add := createOrder(t, cp, ctx, tenant, bp.Id, "", `{"size":"small"}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	w.attempt(t, add, id.NewV7(), false, true, serviceorder.Fulfilled)
	if _, err := cp.TransitionServiceOrderItem(ctx, connect.NewRequest(&v1.TransitionServiceOrderItemRequest{TenantId: tenant, OrderWorkItemId: add.Id, ItemCode: "service", TargetItemState: "COMPLETED"})); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{TenantId: tenant, WorkItemId: add.Id, TargetLifecycleState: "COMPLETED"})); err != nil {
		t.Fatal(err)
	}
	change := createOrder(t, cp, ctx, tenant, bp.Id, add.OrderItems[0].TargetCfsUri, `{"size":"large"}`, v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY)
	w.attempt(t, change, id.NewV7(), false, true, serviceorder.Fulfilled)
	w.attempt(t, change, id.NewV7(), true, true, serviceorder.Compensated)
	if calls.Load() != 3 {
		t.Fatal("missing provider call")
	}
}
