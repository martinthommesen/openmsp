package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

const (
	ticketsAPI  = "/tmf-api/troubleTicket/v5/troubleTicket"
	problemsAPI = "/tmf-api/serviceProblemManagement/v5/serviceProblem"
	changesAPI  = "/tmf-api/changeManagement/v5/changeRequest"
)

func TestTMFWorkItemCommands(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			api := c.cp.Handler()
			ctx := t.Context()
			request := func(t *testing.T, method, path, typ, body string, want int) string {
				t.Helper()
				req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+c.token)
				if typ != "" {
					req.Header.Set("Content-Type", typ)
				}
				w := httptest.NewRecorder()
				api.ServeHTTP(w, req)
				if w.Code != want {
					t.Errorf("%s %s %s: want %d, got %d: %.210s", method, path, body, want, w.Code, w.Body.String())
				}
				return w.Body.String()
			}
			const (
				jsonType = "application/json"
				merge    = "application/merge-patch+json"
				ops      = "application/json-patch+json"
			)
			createBody := func(priority, attrs string) string {
				return fmt.Sprintf(`{"tenantId":%q,"name":"Test issue","priority":%s,%s}`, c.tenant, priority, attrs)
			}
			t.Run("scope", func(t *testing.T) {
				first := c.ticket(t, "Tenant selection", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
				other := id.DemoTenantFjordBankID
				if pg {
					_, other = c.cp.State.ProviderIDs()
				}
				second := (tenantClient{cp: c.cp, tenant: other, token: c.token}).ticket(t, "Other tenant", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
				if pg && first.DisplayKey != second.DisplayKey {
					t.Fatalf("expected identical local keys, got %s and %s", first.DisplayKey, second.DisplayKey)
				}
				for _, wi := range []*v1.WorkItem{first, second} {
					key := ticketsAPI + "/" + wi.DisplayKey
					only := "?tenantId=" + wi.TenantId
					got := request(t, http.MethodGet, key+only, "", "", 200)
					if !strings.Contains(got, wi.Id) {
						t.Errorf("%s resolved to wrong ticket: %.200s", wi.DisplayKey, got)
					}
					list := request(t, http.MethodGet, ticketsAPI+only, "", "", 200)
					if !strings.Contains(list, wi.Id) || strings.Contains(list, first.Id) && strings.Contains(list, second.Id) {
						t.Error("tenant filter ignored")
					}
				}
				key := ticketsAPI + "/" + first.DisplayKey
				request(t, http.MethodGet, key, "", "", 400)
				request(t, http.MethodPatch, key, merge, `{"name":"Not selected"}`, 400)
				request(t, http.MethodGet, ticketsAPI+"/"+first.Id+"?tenantId="+other, "", "", 404)
				request(t, http.MethodPost, ticketsAPI+"?tenantId="+other, jsonType, createBody("2", `"severity":"minor"`), 400)
				request(t, http.MethodPatch, ticketsAPI+"/"+second.DisplayKey+"?tenantId="+second.TenantId, merge, `{"name":"Reviewed other tenant"}`, 200)
				if got := request(t, http.MethodGet, ticketsAPI+"/"+second.Id, "", "", 200); !strings.Contains(got, "Reviewed other tenant") {
					t.Errorf("scoped edit missed the intended ticket: %.200s", got)
				}
				for _, query := range []string{"?tenantId=%zz", "?tenantId=", "?tenantId=" + first.TenantId + "&tenantId=" + other} {
					request(t, http.MethodGet, ticketsAPI+query, "", "", 400)
					request(t, http.MethodGet, ticketsAPI+"/"+first.Id+query, "", "", 400)
				}
				if _, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{IdOrDisplayKey: first.DisplayKey}, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("unscoped display key: %v", err)
				}
				got, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{IdOrDisplayKey: first.Id}, c.token))
				if err != nil || got.Msg.WorkItem.Title != first.Title {
					t.Fatalf("by ID: %v %v", got, err)
				}
			})
			t.Run("patch validation", func(t *testing.T) {
				wi := c.ticket(t, "Original", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
				path := ticketsAPI + "/" + wi.Id
				for _, body := range []string{
					`{"name":"Invalid status","status":" "}`,
					`{"status":"inProgress","state":"closed"}`,
					`{"severity":"very bad"}`,
					`{"changeType":"normal"}`,
					`{"riskLevel":"high"}`,
					`{"name":"Too many"} {}`,
				} {
					request(t, http.MethodPatch, path, merge, body, 400)
				}
				for _, body := range []string{
					`[{"op":"replace","path":"/name","value":"First"}] []`,
					`[{"op":"add","path":"/riskLevel","value":"high"}]`,
					`[{"op":"REPLACE","path":"/name","value":"bad op"}]`,
				} {
					request(t, http.MethodPatch, path, ops, body, 400)
				}
				request(t, http.MethodPatch, path, ops, `[{"op":"replace","path":"/name ","value":"bad path"}]`, 422)
				after, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: c.tenant, IdOrDisplayKey: wi.Id}, c.token))
				if err != nil || after.Msg.WorkItem.Version != wi.Version || after.Msg.WorkItem.Title != wi.Title {
					t.Fatalf("invalid patch was committed: %v %v", after, err)
				}
				request(t, http.MethodPatch, path, ops, `[{"op":"replace","path":"/priority","value":2},{"op":"test","path":"/priority","value":2.0},{"op":"replace","path":"/name","value":"Prioritized"},{"op":"replace","path":"/status","value":"inProgress"}]`, 200)
				updated, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: c.tenant, IdOrDisplayKey: wi.Id}, c.token))
				if err != nil || updated.Msg.WorkItem.Version != wi.Version+1 || updated.Msg.WorkItem.Title != "Prioritized" || updated.Msg.WorkItem.Priority != 2 || updated.Msg.WorkItem.LifecycleState != "IN_PROGRESS" {
					t.Fatalf("combined edit: %v %v", updated, err)
				}
			})
			t.Run("change commands", func(t *testing.T) {
				raw := &v1.CreateWorkItemRequest{TenantId: c.tenant, Kind: v1.WorkItemKind_WORK_ITEM_KIND_CHANGE, IdempotencyKey: id.NewV7(), Title: "Maintenance window", ChangeType: "Normal", RiskLevel: "HIGH"}
				added, err := c.cp.CreateWorkItem(ctx, v101AuthReq(raw, c.token))
				if err != nil {
					t.Fatal(err)
				}
				item := added.Msg.WorkItem
				if item.ChangeType != "normal" || item.RiskLevel != "high" {
					t.Fatalf("stored change type %q and risk %q", item.ChangeType, item.RiskLevel)
				}
				update := func(kind, risk string) (*v1.WorkItem, error) {
					t.Helper()
					req := &v1.UpdateWorkItemRequest{TenantId: c.tenant, WorkItemId: item.Id, ExpectedVersion: item.Version, IdempotencyKey: id.NewV7(), ChangeType: &kind, RiskLevel: &risk}
					saved, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(req, c.token))
					if err != nil {
						return nil, err
					}
					return saved.Msg.WorkItem, nil
				}
				for _, attrs := range [][2]string{{"emergency", "unknown"}, {"", "critical"}, {"unexpected", "low"}} {
					if _, err := update(attrs[0], attrs[1]); connect.CodeOf(err) != connect.CodeInvalidArgument {
						t.Errorf("edit %v: %v", attrs, err)
					}
				}
				saved, err := update("  Emergency ", "")
				if err != nil || saved.Version != item.Version+1 || saved.ChangeType != "emergency" || saved.RiskLevel != "" {
					t.Fatalf("cleared risk: %v %v", saved, err)
				}
				request(t, http.MethodGet, changesAPI+"/"+item.Id+"?tenantId="+c.tenant, "", "", 200)
			})
			t.Run("creation", func(t *testing.T) {
				for _, path := range []string{ticketsAPI, problemsAPI, changesAPI} {
					attrs := `"severity":"critical"`
					if path == changesAPI {
						attrs = `"changeType":"Normal","riskLevel":"High"`
					}
					body := createBody("2", attrs)
					request(t, http.MethodPost, path, jsonType, createBody(`"2"`, attrs)+" {}", 400)
					got := request(t, http.MethodPost, path, jsonType, body, 201)
					var entity map[string]any
					if err := json.Unmarshal([]byte(got), &entity); err != nil || entity["priority"] != "2" {
						t.Errorf("priority: %.160s", got)
						continue
					}
					href := fmt.Sprint(entity["href"])
					if path == changesAPI {
						if entity["changeType"] != "normal" || entity["riskLevel"] != "high" {
							t.Errorf("change fields: %s", got)
						}
						request(t, http.MethodPatch, href, merge, `{"severity":"critical"}`, 400)
						request(t, http.MethodPatch, href, merge, `{"riskLevel":null}`, 200)
						if doc := request(t, http.MethodGet, href, "", "", 200); strings.Contains(doc, "riskLevel") {
							t.Errorf("risk retained: %s", doc)
						}
					} else if entity["severity"] != "critical" {
						t.Errorf("severity: %s", got)
					}
				}
				for _, bad := range []string{`"riskLevel":"wrong"`, `"changeType":"danger"`, `"severity":"major"`} {
					request(t, http.MethodPost, changesAPI, jsonType, createBody(`"2"`, bad), 400)
				}
				for _, bad := range []string{`"severity":"sparkling"`, `"changeType":"standard"`} {
					request(t, http.MethodPost, ticketsAPI, jsonType, createBody(`"2"`, bad), 400)
				}
			})
		})
	}
}
