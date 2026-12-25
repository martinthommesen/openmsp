package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTicketAssignmentRemoval(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			upsert := func(name string) *v1.SubUnit {
				t.Helper()
				r, err := c.cp.UpsertSubUnit(ctx, v101AuthReq(&v1.UpsertSubUnitRequest{
					IdempotencyKey: id.NewV7(), TenantId: c.tenant, Slug: "ticket-ops", Name: name,
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return r.Msg.SubUnit
			}
			unit := upsert("Payments")
			changed := upsert("Payment services")
			if unit.Id != changed.Id || changed.UnitKind != "department" || changed.Name != "Payment services" {
				t.Errorf("upsert duplicated or changed the unit: %v, %v", unit, changed)
			}
			team, err := c.cp.UpsertTeam(ctx, v101AuthReq(&v1.UpsertTeamRequest{TenantId: c.tenant, Slug: "ops-assigned", IdempotencyKey: id.NewV7()}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			assigned := team.Msg.Team.Id
			ticket, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
				IdempotencyKey: id.NewV7(), TenantId: c.tenant, Title: "Slow payments", AssignedTeamId: assigned, SubUnitId: unit.Id,
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			ticketID := ticket.Msg.WorkItem.Id
			get := func() *v1.WorkItem {
				t.Helper()
				r, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: c.tenant, IdOrDisplayKey: ticketID}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return r.Msg.WorkItem
			}
			if err = c.deleteTeam(t, assigned, 1); err != nil {
				t.Fatal(err)
			}
			if wi := get(); wi.Version != 2 || wi.AssignedTeamId != "" || wi.SubUnitId != unit.Id || wi.TenantId != c.tenant {
				t.Errorf("after team deletion: version=%d team=%q unit=%q", wi.Version, wi.AssignedTeamId, wi.SubUnitId)
			}
			remove := func(key string) (*v1.DeleteSubUnitResponse, error) {
				r, err := c.cp.DeleteSubUnit(ctx, v101AuthReq(&v1.DeleteSubUnitRequest{
					TenantId: c.tenant, SubUnitId: unit.Id, IdempotencyKey: key,
				}, c.token))
				if err != nil {
					return nil, err
				}
				return r.Msg, nil
			}
			if _, err := remove(""); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("empty key: %v", err)
			}
			once, err := remove("delete")
			if err != nil {
				t.Fatal(err)
			}
			again, err := remove("delete")
			if err != nil || !proto.Equal(once, again) {
				t.Errorf("idempotent delete: %v, %v", again, err)
			}
			if _, err := remove("different"); connect.CodeOf(err) != connect.CodeNotFound {
				t.Errorf("missing unit: %v", err)
			}
			if wi := get(); wi.Version != 3 || wi.AssignedTeamId != "" || wi.SubUnitId != "" || wi.TenantId != c.tenant {
				t.Errorf("after unit deletion: version=%d team=%q unit=%q", wi.Version, wi.AssignedTeamId, wi.SubUnitId)
			}
			for rel, typ := range map[string]string{"assigned_team": authz.TypeTeam, "sub_unit": authz.TypeSubUnit} {
				ids, err := c.cp.State.Authz.LookupRelationSubjects(ctx, authz.TypeWorkItem, ticketID, rel, typ)
				if err != nil || len(ids) != 0 {
					t.Errorf("%s still granted: %v %v", rel, ids, err)
				}
			}
			_, err = c.cp.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
				TenantId: c.tenant, WorkItemId: ticketID, IdempotencyKey: id.NewV7(), ExpectedVersion: 1, Title: proto.String("Late edit"),
			}, c.token))
			if connect.CodeOf(err) != connect.CodeAborted {
				t.Errorf("old ticket version accepted: %v", err)
			}
		})
	}
}
