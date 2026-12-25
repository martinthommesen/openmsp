package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTicketReceiptsRequireBothCurrentAndOriginalAccess(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		const internal = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
		const provider = v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL
		user, staff := c.clientIdentity(t, "client_it_staff", "client_operator")
		_, lead := bearerOption(t, c.cp.State, user, "msp_lead", "")
		create := &v1.CreateWorkItemRequest{
			TenantId: c.tenant, IdempotencyKey: id.NewV7(), Visibility: internal, Title: "Payments unavailable",
		}
		opened, err := c.cp.CreateWorkItem(ctx, v101AuthReq(create, staff))
		if err != nil {
			t.Fatal(err)
		}
		id1 := opened.Msg.WorkItem.Id
		setAudience := func(version int64, vis v1.VisibilityTier) {
			t.Helper()
			if _, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
				TenantId: c.tenant, WorkItemId: id1, IdempotencyKey: id.NewV7(), ExpectedVersion: version, Visibility: &vis,
			}, lead)); err != nil {
				t.Fatal(err)
			}
		}
		setAudience(1, provider)
		if _, err := c.cp.CreateWorkItem(ctx, v101AuthReq(create, staff)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Errorf("creation receipt after restriction: %v", err)
		}
		edit := &v1.UpdateWorkItemRequest{
			IdempotencyKey: id.NewV7(), TenantId: c.tenant, WorkItemId: id1, ExpectedVersion: 2, Title: proto.String("Provider response"),
		}
		if _, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(edit, lead)); err != nil {
			t.Fatal(err)
		}
		change := &v1.TransitionWorkItemRequest{
			IdempotencyKey: id.NewV7(), TenantId: c.tenant, WorkItemId: id1, ExpectedVersion: 3, TargetLifecycleState: "IN_PROGRESS",
		}
		if _, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(change, lead)); err != nil {
			t.Fatal(err)
		}
		setAudience(4, internal)
		if res, err := c.cp.CreateWorkItem(ctx, v101AuthReq(create, staff)); err != nil || !proto.Equal(res.Msg.WorkItem, opened.Msg.WorkItem) {
			t.Errorf("allowed original receipt: %v %v", res, err)
		}
		if _, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(edit, staff)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Errorf("edit receipt for earlier restricted revision: %v", err)
		}
		if _, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(change, staff)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Errorf("transition receipt for earlier restricted revision: %v", err)
		}
	})
}

func TestTicketReceiptsCheckRequesterOwnership(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		user, requester := c.clientIdentity(t, "client_requester", "client_requester")
		other, _ := c.clientIdentity(t, "client_requester", "client_requester")
		_, lead := bearerOption(t, c.cp.State, user, "msp_lead", "")
		req := &v1.CreateWorkItemRequest{
			TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "New laptop", RequesterPseudonymId: &other,
		}
		res, err := c.cp.CreateWorkItem(t.Context(), v101AuthReq(req, lead))
		if err != nil || res.Msg.WorkItem.RequesterPseudonymId != other {
			t.Fatalf("ticket on behalf of another user: %v %v", res, err)
		}
		if _, err := c.cp.CreateWorkItem(t.Context(), v101AuthReq(req, requester)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("requester received another user's ticket: %v", err)
		}
	})
}
