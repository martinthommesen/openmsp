package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestWebhookFromUsageAndTopology(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		st := c.cp.State
		st.AllowLoopbackWebhooksForTest = true
		type event struct {
			Subject, Type string
			Data          map[string]any
		}
		var mu sync.Mutex
		received := make(map[string][]event)
		receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var e event
			if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			received[e.Subject] = append(received[e.Subject], e)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}))
		defer receiver.Close()
		for _, code := range []string{"TMF635", "TMF638", "TMF639", "TMF621", "TMF641", "TMF655", "TMF656"} {
			_, err := c.cp.RegisterHubSubscription(ctx, v101AuthReq(&v1.RegisterHubSubscriptionRequest{TenantId: c.tenant, TmfApiCode: code, CallbackUrl: receiver.URL, IdempotencyKey: id.NewV7()}, c.token))
			if err != nil {
				t.Fatal(code, err)
			}
		}
		issue := &v1.GenerateTenantUsageStatementRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), BillingPeriod: "2026-03", AllowNewRevision: true}
		var statement string
		for range 2 {
			out, err := c.cp.GenerateTenantUsageStatement(ctx, v101AuthReq(issue, c.token))
			if err != nil {
				t.Fatal(err)
			}
			statement = out.Msg.Statement.Id
		}
		const uri = "sid:resource:service_order"
		nodes := &v1.IngestAssertionsRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Assertions: []*v1.GraphAssertionInput{
			{AssertionKind: v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT, SubjectLayer: v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE, SubjectUri: uri, SubjectSubtype: "Worker", AttributesJson: `{"display_name":"customer_facing_service"}`, FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED},
			{AssertionKind: v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT, SubjectLayer: v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE, SubjectUri: "sid:cfs:billing", SubjectSubtype: "Service", FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED},
		}}
		for range 2 {
			if _, err := c.cp.IngestAssertions(ctx, v101AuthReq(nodes, c.token)); err != nil {
				t.Fatal(err)
			}
		}
		ticket := c.ticket(t, "Problem in service_order", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL)
		c.ticket(t, "Internal only", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		if db := st.PGStore; db != nil {
			// The browser fan-out is stopped. Only acknowledge this test's events.
			var ids []string
			if err := db.WithTx(ctx, postgres.SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
				rows, err := tx.Query(ctx, `SELECT event_id::text FROM public.wal_relay_events e JOIN public.wal_relay_pending p USING(event_id,created_at) WHERE tenant_id=$1::uuid ORDER BY p.position`, c.tenant)
				if err != nil {
					return err
				}
				ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
				return err
			}); err != nil {
				t.Fatal(err)
			}
			receipts := make([]postgres.WALReceipt, len(ids))
			for i, id := range ids {
				receipts[i] = postgres.WALReceipt{EventID: id, Sequence: uint64(i + 1)}
			}
			for range 2 {
				if err := db.AcknowledgeWAL(ctx, receipts); err != nil {
					t.Fatal(err)
				}
			}
		}
		attempted, delivered, err := st.processPendingWebhooksScopedAt(ctx, c.tenant, "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if attempted != 4 || delivered != 4 {
			t.Errorf("expected four public notifications, attempted %d delivered %d", attempted, delivered)
		}
		for _, item := range []struct{ code, suffix, key, value string }{
			{"TMF621", "work_item.upserted", "id", ticket.Id},
			{"TMF635", "metering.usage_statement.generated", "id", statement},
			{"TMF638", "topology.assertion", "SubjectURI", "sid:cfs:billing"},
			{"TMF639", "topology.assertion", "SubjectURI", uri},
		} {
			found := received[item.code]
			if len(found) != 1 || found[0].Type != "io.openmsp.v1."+item.suffix || found[0].Data[item.key] != item.value {
				t.Errorf("%s expected one event for %s, got %d", item.code, item.value, len(found))
			}
		}
	})
}

func publishWorkEvent(t *testing.T, db *postgres.Store, sess postgres.SessionContext, kind v1.WorkItemKind, seq uint64) {
	t.Helper()
	ctx := t.Context()
	tenant := sess.WriteTenantID
	item := &v1.WorkItem{Id: id.NewV7(), TenantId: tenant, Kind: kind}
	var event string
	if err := db.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		event, err = postgres.EmitWALRelayEventTx(ctx, tx, postgres.WALEventInput{
			TenantID: tenant, NATSSubject: "openmsp." + tenant + ".work_items", Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, EntityType: "work_item", EntityID: item.Id,
			EntityVersion: 1, Operation: "upsert", PayloadJSON: postgres.MarshalProtoWALPayload(item), CEType: hub.WorkItemUpserted,
		})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AcknowledgeWAL(ctx, []postgres.WALReceipt{{EventID: event, Sequence: seq}}); err != nil {
		t.Fatal(err)
	}
}
