package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestRequesterPortalSubscriptions(t *testing.T) {
	state, _, srv, _, _ := v101StartMemServer(t)
	tid := id.DemoTenantOsloLogisticsID
	opt, _ := bearerOption(t, state, id.DemoActorMajaID, "client_requester", tid)
	client := openmspv1connect.NewTopologyServiceClient(srv.Client(), srv.URL, opt)
	ctx := t.Context()
	if _, err := client.ListNodes(ctx, connect.NewRequest(&v1.ListNodesRequest{TenantId: tid})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("requester topology read: %v", err)
	}
	if _, err := client.ListPortalServices(ctx, connect.NewRequest(&v1.ListPortalServicesRequest{TenantId: id.DemoTenantFjordBankID})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("other tenant: %v", err)
	}
	list := func() []*v1.PortalService {
		t.Helper()
		res, err := client.ListPortalServices(ctx, connect.NewRequest(&v1.ListPortalServicesRequest{TenantId: tid}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Services
	}
	if got := list(); len(got) != 0 {
		t.Fatalf("services without subscriptions: %v", got)
	}
	apply := func(a graph.Assertion) {
		t.Helper()
		a.TenantID = tid
		a.SourceConnector = "portal-test"
		if err := state.Graph.ApplyAssertion(a); err != nil {
			t.Fatal(err)
		}
	}
	const party = "sid:party:portal"
	apply(graph.Assertion{Kind: "node_upsert", SubjectURI: party, SubjectLayer: "party"})
	for _, name := range []string{"mail", "wifi", "unsubscribed"} {
		uri := "sid:cfs:" + name
		apply(graph.Assertion{Kind: "node_upsert", SubjectURI: uri, SubjectLayer: "customer_facing_service", Attributes: map[string]any{"display_name": name, "environment": "internal"}})
		if name != "unsubscribed" {
			apply(graph.Assertion{Kind: "edge_upsert", SubjectURI: party, SubjectLayer: "party", Predicate: "SUBSCRIBES_TO", ObjectURI: uri, ObjectLayer: "customer_facing_service"})
		}
	}
	services := list()
	if len(services) != 2 || services[0].DisplayName != "mail" || services[1].SidUri != "sid:cfs:wifi" {
		t.Fatalf("subscriptions: %v", services)
	}
	operations := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL, opt)
	ticket, err := operations.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{IdempotencyKey: id.NewV7(), TenantId: tid, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Title: "Cannot connect", ImpactedCfsUris: []string{services[1].SidUri}}))
	if err != nil || len(ticket.Msg.WorkItem.ImpactedCfsUris) != 1 || ticket.Msg.WorkItem.ImpactedCfsUris[0] != "sid:cfs:wifi" {
		t.Fatalf("selected service not retained: %v, %v", ticket, err)
	}
}

func TestTicketSubscriptionCheckedOnCreationNotReplay(t *testing.T) {
	for _, mode := range []string{"memory", "postgres"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			st, _, _, _, _ := v101StartMemServer(t)
			tenant := id.DemoTenantOsloLogisticsID
			var sess postgres.SessionContext
			if mode == "postgres" {
				pg, scope, _ := postgresCommandState(t)
				pg.Config, pg.TokenAuth = st.Config, st.TokenAuth
				st, sess, tenant = pg, scope, scope.WriteTenantID
			}
			change := func(a graph.Assertion) {
				t.Helper()
				a.TenantID, a.SourceConnector = tenant, "order"
				var err error
				if st.PGStore == nil {
					err = st.Graph.ApplyAssertion(a)
				} else {
					err = st.PGStore.UpsertGraphAssertion(ctx, sess, a)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			const svc = "sid:cfs:orders"
			const customer = "sid:party:customer"
			change(graph.Assertion{Kind: "node_upsert", SubjectURI: customer, SubjectLayer: "party"})
			change(graph.Assertion{Kind: "node_upsert", SubjectURI: svc, SubjectLayer: "customer_facing_service"})
			link := graph.Assertion{Kind: "edge_upsert", SubjectURI: customer, SubjectLayer: "party", Predicate: "SUBSCRIBES_TO", ObjectURI: svc, ObjectLayer: "customer_facing_service"}
			change(link)
			cp := NewControlPlaneServer(st)
			_, jwt := bearerOption(t, st, id.NewV7(), "client_requester", tenant)
			create := func(key string, uris ...string) (*v1.WorkItem, error) {
				res, err := cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
					IdempotencyKey: key, TenantId: tenant, Title: "Orders delayed", ImpactedCfsUris: uris,
				}, jwt))
				if err != nil {
					return nil, err
				}
				return res.Msg.WorkItem, nil
			}
			key := id.NewV7()
			first, err := create(key, svc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = create(id.NewV7(), svc, "sid:cfs:other"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("accepted a mix of current and missing subscriptions: %v", err)
			}
			link.Kind = "edge_retire"
			change(link)
			if replay, err := create(key, svc); err != nil || replay.Id != first.Id {
				t.Fatalf("replay: %v %v", replay, err)
			}
			if _, err = create(id.NewV7(), svc); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("retired subscription: %v", err)
			}
			if _, err = create(id.NewV7()); err != nil {
				t.Fatalf("ticket without a service: %v", err)
			}
		})
	}
}
