package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestDeliveryHistoryWhilePublishing(t *testing.T) {
	for _, db := range []bool{false, true} {
		name := "memory"
		if db {
			name = "postgres"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			var s *State
			var tenant, actor string
			var enqueue func(uint64)
			var err error
			if db {
				state, sess, principal := postgresCommandState(t)
				s = state
				s.TokenAuth, err = crypto.NewDevTokenAuthority("test", "test")
				if err != nil {
					t.Fatal(err)
				}
				tenant, actor = sess.WriteTenantID, principal.SubjectID
				enqueue = func(n uint64) {
					if added, err := s.PGStore.EnqueueMatchingHubWebhooks(ctx, sess, tenant, "TMF621", "event", n, []byte("{}")); err != nil || added != 1 {
						t.Fatalf("enqueue: %d %v", added, err)
					}
				}
			} else {
				s, err = NewState(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close(ctx)
				tenant, actor = id.DemoTenantOsloLogisticsID, id.DemoActorAstridID
				enqueue = func(n uint64) {
					s.mu.Lock()
					defer s.mu.Unlock()
					s.enqueueMemoryWebhookTriggerLocked(tenant, "TMF621", "event", n, []byte("{}"))
				}
			}
			s.AllowLoopbackWebhooksForTest = true
			_, token := bearerOption(t, s, actor, "msp_lead", tenant)
			cp := NewControlPlaneServer(s)
			in := &v1.RegisterHubSubscriptionRequest{TenantId: tenant, IdempotencyKey: "subscribe", TmfApiCode: "TMF621", CallbackUrl: "https://hooks.example.com/incoming"}
			in.HmacSecretRefUri = "openbao://tenants/" + tenant + "/signing"
			sub, err := cp.RegisterHubSubscription(ctx, v101AuthReq(in, token))
			if err != nil {
				t.Fatal(err)
			}
			subID := sub.Msg.Subscription.Id
			start, err := s.webhookStartSequence(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i := uint64(1); i <= 5; i++ {
				enqueue(start + i)
			}
			q := &v1.ListWebhookDeliveriesRequest{TenantId: tenant, SubscriptionId: subID, Page: &v1.PageRequest{PageSize: 2, IncludeTotalCount: true}}
			for n, expected := range [][]uint64{{5, 4}, {3, 2}, {1}} {
				result, err := cp.ListWebhookDeliveries(ctx, v101AuthReq(q, token))
				if err != nil {
					t.Fatal(err)
				}
				if len(result.Msg.Deliveries) != len(expected) {
					t.Fatalf("page %d: %v", n, result.Msg)
				}
				for i, seq := range expected {
					if got := result.Msg.Deliveries[i].JetstreamSeq; got != seq+start {
						t.Fatalf("page %d: got seq %d, want %d", n, got, seq)
					}
				}
				q.Page.PageToken = result.Msg.GetPage().GetNextPageToken()
				if (n == 2) != (q.Page.PageToken == "") {
					t.Fatalf("page %d cursor: %q", n, q.Page.PageToken)
				}
				if n == 0 {
					if result.Msg.Page.TotalCount != 5 {
						t.Fatalf("total %d", result.Msg.Page.TotalCount)
					}
					enqueue(start + 6)
				}
			}
			q.Page.PageToken = "invalid"
			if _, err := cp.ListWebhookDeliveries(ctx, v101AuthReq(q, token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("bad cursor: %v", err)
			}
			in.IdempotencyKey = "bad-key"
			in.HmacSecretRefUri = "openbao://tenants/" + id.NewV7() + "/other"
			if _, err := cp.RegisterHubSubscription(ctx, v101AuthReq(in, token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("mismatched signing key: %v", err)
			}
			mux := http.NewServeMux()
			cp.mountHubEndpoints(mux, "/tmf-api", tmfOpenAPISpecMeta{ListPath: "/ticket/v5/troubleTicket", Code: "TMF621"})
			const path = "/tmf-api/ticket/v5/hub"
			request := func(method, suffix string, want int) string {
				t.Helper()
				body := `{"tenantId":"` + tenant + `","callback":"https://receiver.example.com/events"}`
				req := httptest.NewRequestWithContext(ctx, method, path+suffix, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Idempotency-Key", "rest-"+method)
				out := httptest.NewRecorder()
				mux.ServeHTTP(out, req)
				if out.Code != want {
					t.Fatalf("%s %s: %d %s", method, suffix, out.Code, out.Body.String())
				}
				if want == http.StatusCreated || want == http.StatusOK {
					var doc struct {
						ID string `json:"id"`
					}
					if err := json.Unmarshal(out.Body.Bytes(), &doc); err != nil || doc.ID == "" {
						t.Fatalf("invalid subscription: %s", out.Body.String())
					}
					return doc.ID
				}
				return ""
			}
			if request("GET", "/"+subID, http.StatusOK) != subID {
				t.Fatal("GET returned wrong subscription")
			}
			request("DELETE", "/"+subID, http.StatusNoContent)
			request("GET", "/"+subID, http.StatusNotFound)
			if !db {
				s.mu.RLock()
				if len(s.webhookDeliveries[subID]) != 0 || s.hubSecretRefs[subID] != "" {
					t.Error("delivery history or signing reference survived deletion")
				}
				for _, pending := range s.memWebhookQueue {
					if pending.Record.SubscriptionId == subID {
						t.Error("delivery queue survived deletion")
					}
				}
				s.mu.RUnlock()
			}
			created := request("POST", "", http.StatusCreated)
			if request("POST", "", http.StatusCreated) != created {
				t.Fatal("registration retry created a second subscription")
			}
			remove := &v1.UnregisterHubSubscriptionRequest{TenantId: tenant, SubscriptionId: created, IdempotencyKey: "unsubscribe"}
			for range 2 {
				if res, err := cp.UnregisterHubSubscription(ctx, v101AuthReq(remove, token)); err != nil || res.Msg.AuditSeal == nil {
					t.Fatalf("unsubscribe retry: %v %v", res, err)
				}
			}

		})
	}
}
