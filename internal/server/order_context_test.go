package server

import (
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestOrderRuleContext(t *testing.T) {
	for _, backend := range []string{"memory", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			var st *State
			var sess postgres.SessionContext
			if backend == "postgres" {
				st, sess, _ = postgresCommandState(t)
			} else {
				st, _, _, _, _ = v101StartMemServer(t)
				sess = postgres.SessionContext{ProviderID: id.DemoProviderNordicCloudID, WriteTenantID: id.DemoTenantOsloLogisticsID, ActorPseudonymID: id.NewV7()}
			}
			cp := NewControlPlaneServer(st)
			tenant := sess.WriteTenantID
			ctx := postgresWorkerContext(t, sess)
			team := &v1.Team{Id: id.NewV7(), TenantId: tenant, Slug: "inventory", DisplayName: "Inventory"}
			if st.PGStore != nil {
				if err := st.PGStore.UpsertTeam(ctx, sess, team); err != nil {
					t.Fatal(err)
				}
			} else {
				st.teams[tenant] = append(st.teams[tenant], team)
			}
			ids := map[string]string{}
			for _, key := range []string{"asset.vm", "asset.disk", "asset.extra"} {
				bp := &v1.Blueprint{
					Id: id.NewV7(), ProviderId: sess.ProviderID,
					Title: key, Key: key, MajorVersion: 1,
					Kind:                    v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
					Status:                  v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
					JsonSchema:              `{"type":"object","properties":{"environment":{"type":"string"}},"required":["environment"]}`,
					FulfillmentWorkflowName: "recordInventoryWorkflow",
					CelRules: &v1.BlueprintCelRules{
						PriorityCalcExpr:    `environment == "production" ? 1 : 4`,
						TeamRoutingExpr:     `environment == "production" ? "inventory" : ""`,
						TransitionGuardExpr: `fields["environment"] == "production" && to_state == "IN_PROGRESS"`,
					},
				}
				ids[key] = bp.Id
				if st.PGStore != nil {
					if err := st.PGStore.UpsertBlueprint(ctx, sess, bp); err != nil {
						t.Fatal(err)
					}
				} else {
					st.blueprints[bp.Id] = bp
				}
			}
			for _, tc := range []struct {
				name     string
				header   string
				reverse  bool
				priority string
				fields   string
				want     int32
			}{
				{name: "lines only", want: 1},
				{name: "matching line", header: "asset.vm", want: 1},
				{name: "selected second", header: ids["asset.vm"], reverse: true, want: 1},
				{name: "explicit priority", priority: "3", want: 3},
				{name: "independent header", header: "asset.extra", reverse: true, fields: `{"environment":"production"}`, want: 1},
				{name: "independent header missing fields", header: "asset.extra"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var body tmfWorkCreate
					if err := json.Unmarshal([]byte(`{"name":"Add capacity","serviceOrderItem":[
  {"id":"vm","action":"add","service":{"serviceSpecification":{"id":"asset.vm"},"serviceCharacteristic":[{"name":"environment","value":"production"}]}},
  {"id":"disk","action":"add","service":{"serviceSpecification":{"id":"asset.disk"},"serviceCharacteristic":[{"name":"environment","value":"test"}]}}
]}`), &body); err != nil {
						t.Fatal(err)
					}
					body.BlueprintID = tc.header
					if tc.reverse {
						body.ServiceOrderItem[0], body.ServiceOrderItem[1] = body.ServiceOrderItem[1], body.ServiceOrderItem[0]
					}
					if tc.priority != "" {
						body.Priority = tc.priority
					}
					msg, err := body.request(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER)
					if err != nil {
						t.Fatal(err)
					}
					msg.TenantId = tenant
					msg.CustomFieldsJson = tc.fields
					resp, err := cp.CreateWorkItem(ctx, connect.NewRequest(msg))
					if tc.want == 0 {
						if connect.CodeOf(err) != connect.CodeInvalidArgument {
							t.Fatalf("expected missing required header field, got %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					wi := resp.Msg.WorkItem
					if st.PGStore != nil {
						wi, err = st.PGStore.GetWorkItem(ctx, sess, tenant, wi.Id)
						if err != nil {
							t.Fatal(err)
						}
					}
					if wi.Priority != tc.want || wi.AssignedTeamId != team.Id {
						t.Errorf("priority %d (want %d), team %q (want %q)", wi.Priority, tc.want, wi.AssignedTeamId, team.Id)
					}
					primary := ids["asset.vm"]
					if tc.header == "asset.extra" {
						primary = ids[tc.header]
					}
					fields, err := blueprint.DecodeNormalizedFields(wi.CustomFieldsJson)
					if err != nil || primary == "" || wi.BlueprintId != primary || fields["environment"] != "production" {
						t.Errorf("saved context %q %v: %v", wi.BlueprintId, fields, err)
					}
					transition := func(status string) error {
						_, err := cp.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{
							TenantId: tenant, WorkItemId: wi.Id, TargetLifecycleState: status,
						}))
						return err
					}
					if err := transition("IN_PROGRESS"); err != nil {
						t.Fatalf("begin fulfillment: %v", err)
					}
					if err := transition("COMPENSATION_FAILED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
						t.Fatalf("expected the pinned guard to reject compensation failure, got %v", err)
					}
				})
			}
		})
	}
}
