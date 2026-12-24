package server

import (
	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"testing"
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
