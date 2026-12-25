package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestTicketTransitionRequiresReviewedVersion(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		wi := c.ticket(t, "Stale view", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
		for _, v := range []int64{0, -1, wi.Version + 1, wi.Version} {
			res, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{
				TenantId: c.tenant, WorkItemId: wi.Id, IdempotencyKey: id.NewV7(), TargetLifecycleState: "IN_PROGRESS", ExpectedVersion: v,
			}, c.token))
			switch {
			case v <= 0:
				if connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("version %d accepted: %v", v, err)
				}
			case v != wi.Version:
				if connect.CodeOf(err) != connect.CodeAborted {
					t.Errorf("version %d did not conflict: %v", v, err)
				}
			default:
				if err != nil || res.Msg.WorkItem.Version != wi.Version+1 {
					t.Errorf("rejected attempts changed ticket: %v %v", res, err)
				}
			}
		}
	})
}

func TestTerminalChangesAndOrdersResolvePages(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		request := c.manualPager(t)
		page := func(ticket string) string {
			t.Helper()
			r, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(request(ticket, ""), c.token))
			if err != nil {
				t.Fatal(err)
			}
			return r.Msg.Page.Id
		}
		check := func(key string) {
			t.Helper()
			for _, p := range c.pagesForAlarm(t, "") {
				if p.Id == key {
					if p.Status != "RESOLVED" || p.ResolvedAt == nil {
						t.Errorf("page %s still %s", key, p.Status)
					}
					return
				}
			}
			t.Errorf("missing page %s", key)
		}
		res, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
			TenantId: c.tenant, Kind: v1.WorkItemKind_WORK_ITEM_KIND_CHANGE, Title: "Replace device",
		}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		change := res.Msg.WorkItem
		changePage := page(change.Id)
		if _, err = c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{
			TenantId: c.tenant, WorkItemId: change.Id, ExpectedVersion: change.Version, IdempotencyKey: id.NewV7(), TargetLifecycleState: "ABORTED",
		}, c.token)); err != nil {
			t.Fatal(err)
		}
		check(changePage)

		prov, _ := c.cp.State.ProviderIDs()
		sess := postgres.SessionContext{ScopeMode: "platform_admin", ActorRole: "msp_lead", ProviderID: prov, ActorPseudonymID: id.NewV7(), AuthorizedTenantIDs: []string{c.tenant}, WriteTenantID: c.tenant}
		bp, _ := orderFixture(t, c.cp.State, sess, "provisionWebhookWorkflow", "catalog.webhook", `{"endpoint_url":"https://example.test/orders","catalog_keys":["service.testing"]}`)
		worker := postgresWorkerContext(t, sess)
		order := createOrder(t, c.cp, worker, c.tenant, bp.Id, "", `{}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
		orderPage := page(order.Id)
		if _, err = c.cp.TransitionServiceOrderItem(worker, connect.NewRequest(&v1.TransitionServiceOrderItemRequest{
			TenantId: c.tenant, OrderWorkItemId: order.Id, ItemCode: order.OrderItems[0].ItemCode, TargetItemState: "COMPENSATION_FAILED", IdempotencyKey: id.NewV7(),
		})); err != nil {
			t.Fatal(err)
		}
		check(orderPage)
	})
}
