package server

import (
	"errors"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestSwarmMembership(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		master := c.ticket(t, "Provider incident", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		child := c.ticket(t, "Customer incident", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
		attach := func(key, expected, target string, enabled bool) (*connect.Response[v1.AttachToMajorIncidentSwarmResponse], error) {
			return c.cp.AttachToMajorIncidentSwarm(ctx, v101AuthReq(&v1.AttachToMajorIncidentSwarmRequest{
				IdempotencyKey: key, ExpectedMembershipId: expected, MasterTenantId: c.tenant, MasterWorkItemId: master.DisplayKey,
				ChildTenantId: c.tenant, ChildWorkItemId: target, PropagateSanitizedUpdates: enabled}, c.token))
		}
		detach := func(key, expected string) (*connect.Response[v1.DetachFromMajorIncidentSwarmResponse], error) {
			return c.cp.DetachFromMajorIncidentSwarm(ctx, v101AuthReq(&v1.DetachFromMajorIncidentSwarmRequest{
				IdempotencyKey: key, MembershipId: expected, MasterTenantId: c.tenant, MasterWorkItemId: master.Id,
				ChildTenantId: c.tenant, ChildWorkItemId: child.DisplayKey}, c.token))
		}
		list := func() []*v1.SwarmChildSummary {
			t.Helper()
			res, err := c.cp.ListSwarmChildren(ctx, v101AuthReq(&v1.ListSwarmChildrenRequest{MasterTenantId: c.tenant, MasterWorkItemId: master.Id}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Children
		}
		if _, err := attach("", "", child.Id, true); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("blank key: %v", err)
		}
		if _, err := attach("self", "", master.Id, true); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("self: %v", err)
		}
		if _, err := detach("remove", ""); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("unreviewed removal: %v", err)
		}
		original, err := attach("join", "", child.Id, true)
		if err != nil || original.Msg.AuditSeal == nil || !id.IsUUID(original.Msg.MembershipId) {
			t.Fatalf("join: %v %v", original, err)
		}
		if _, err := attach("add-again", "", child.DisplayKey, false); connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("unreviewed change: %v", err)
		}
		changed := singleCommit(t, 4, connect.CodeAborted, func(int) (*connect.Response[v1.AttachToMajorIncidentSwarmResponse], error) {
			return attach(id.NewV7(), original.Msg.MembershipId, child.Id, false)
		})
		if changed.MembershipId == original.Msg.MembershipId {
			t.Fatal("consent change retained membership ID")
		}
		if _, err := detach("late", original.Msg.MembershipId); connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("obsolete detach: %v", err)
		}
		if again, err := attach("join", "", child.Id, true); err != nil || !proto.Equal(original.Msg, again.Msg) {
			t.Fatalf("replay: %v %v", again, err)
		}
		_, err = c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{TenantId: c.tenant, WorkItemId: child.Id, ExpectedVersion: child.Version, IdempotencyKey: id.NewV7(), TargetLifecycleState: "IN_PROGRESS"}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		if rows := list(); len(rows) != 1 || rows[0].MembershipId != changed.MembershipId || rows[0].PropagateSanitizedUpdates || rows[0].ChildDisplayKey != child.DisplayKey || rows[0].LifecycleState != "IN_PROGRESS" {
			t.Fatalf("stale child: %v", rows)
		}
		gone, err := detach("leave", changed.MembershipId)
		if err != nil || gone.Msg.AuditSeal == nil || len(list()) != 0 {
			t.Fatalf("detach: %v %v", gone, err)
		}
		fresh, err := attach("rejoin", "", child.Id, true)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := detach("leave", changed.MembershipId); err != nil || !proto.Equal(again.Msg, gone.Msg) {
			t.Fatalf("lost reply: %v %v", again, err)
		}
		if _, err := attach("edit", changed.MembershipId, child.Id, false); connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("stale edit: %v", err)
		}
		if rows := list(); len(rows) != 1 || !rows[0].PropagateSanitizedUpdates || rows[0].MembershipId != fresh.Msg.MembershipId {
			t.Fatalf("lost new recipient: %v", rows)
		}
	})
}

func TestSwarmRespectsPinnedRulesAndChangedConsent(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		bp, err := c.cp.ApplyBlueprint(ctx, v101AuthReq(&v1.ApplyBlueprintRequest{Key: "guarded." + id.NewV7(), Title: "Guarded", MajorVersion: 1, JsonSchema: `{"type":"object","properties":{}}`, CelRules: &v1.BlueprintCelRules{TransitionGuardExpr: `to_state != "RESOLVED"`}}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		master := c.ticket(t, "Database outage", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		create, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{TenantId: c.tenant, Title: "Review needed", Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Priority: 2, BlueprintId: bp.Msg.Blueprint.Id, IdempotencyKey: id.NewV7()}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		child := create.Msg.WorkItem
		edit := func(old string, enabled bool) string {
			t.Helper()
			res, err := c.cp.AttachToMajorIncidentSwarm(ctx, v101AuthReq(&v1.AttachToMajorIncidentSwarmRequest{
				MasterTenantId: c.tenant, ChildTenantId: c.tenant, MasterWorkItemId: master.Id, ChildWorkItemId: child.Id,
				IdempotencyKey: id.NewV7(), ExpectedMembershipId: old, PropagateSanitizedUpdates: enabled}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.MembershipId
		}
		original := edit("", true)
		send := func(key string, resolve bool) (*connect.Response[v1.BroadcastSwarmUpdateResponse], error) {
			return c.cp.BroadcastSwarmUpdate(ctx, v101AuthReq(&v1.BroadcastSwarmUpdateRequest{MasterTenantId: c.tenant, MasterWorkItemId: master.Id, IdempotencyKey: key, ResolveAllChildren: resolve, SanitizedPublicMessageMd: "Database restarted."}, c.token))
		}
		_, err = send("resolve", true)
		var ce *connect.Error
		if !errors.As(err, &ce) || ce.Code() != connect.CodeAborted || len(ce.Details()) != 1 {
			t.Fatalf("pinned rule did not block resolution: %v", err)
		}
		raw, err := ce.Details()[0].Value()
		detail, ok := raw.(*v1.BroadcastSwarmUpdateResponse)
		if err != nil || !ok || len(detail.Outcomes) != 1 || detail.Outcomes[0].ErrorCode != "failed_precondition" || detail.Outcomes[0].MembershipId != original {
			t.Fatalf("pinned guard failure: %v %v", raw, err)
		}
		current := edit(edit(original, false), true)
		resumed, err := send("resolve", true)
		if err != nil || resumed.Msg.OperationId != detail.OperationId || resumed.Msg.UpdatedChildTicketCount != 0 || len(resumed.Msg.Outcomes) != 1 || resumed.Msg.Outcomes[0].Status != v1.SwarmChildStatus_SWARM_CHILD_STATUS_SKIPPED || resumed.Msg.Outcomes[0].MembershipId != original {
			t.Fatalf("old resolution applied to new consent: %v %v", resumed, err)
		}
		update, err := send("inform", false)
		if err != nil || update.Msg.UpdatedChildTicketCount != 1 || update.Msg.Outcomes[0].MembershipId != current {
			t.Fatalf("new broadcast: %v %v", update, err)
		}
		list, err := c.cp.ListSwarmChildren(ctx, v101AuthReq(&v1.ListSwarmChildrenRequest{MasterTenantId: c.tenant, MasterWorkItemId: master.Id}, c.token))
		if err != nil || len(list.Msg.Children) != 1 || list.Msg.Children[0].LifecycleState != child.LifecycleState {
			t.Fatalf("unexpected resolution: %v %v", list, err)
		}
	})
}

func TestCrossTenantSwarmResolution(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		master := c.ticket(t, "Infrastructure outage", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		created, err := c.cp.CreateTenant(ctx, v101AuthReq(&v1.CreateTenantRequest{IdempotencyKey: id.NewV7(), Slug: "customer-" + id.NewV7(), DisplayName: "Other customer"}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		other := c
		other.tenant = created.Msg.Tenant.Id
		child := other.ticket(t, "Broken connection", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
		if _, err := c.cp.LinkWorkItems(ctx, v101AuthReq(&v1.LinkWorkItemsRequest{TenantId: c.tenant, SourceWorkItemId: master.Id, TargetWorkItemId: child.Id, LinkKind: "blocks", IdempotencyKey: id.NewV7()}, c.token)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("ordinary cross-tenant link: %v", err)
		}
		req := &v1.AttachToMajorIncidentSwarmRequest{MasterTenantId: c.tenant, MasterWorkItemId: master.Id, ChildTenantId: created.Msg.Tenant.Slug, ChildWorkItemId: child.DisplayKey, PropagateSanitizedUpdates: true, IdempotencyKey: "join"}
		_, client := bearerOption(t, c.cp.State, id.NewV7(), "client_admin", c.tenant)
		if _, err := c.cp.AttachToMajorIncidentSwarm(ctx, v101AuthReq(req, client)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("tenant joined a cross-tenant swarm: %v", err)
		}
		link, err := c.cp.AttachToMajorIncidentSwarm(ctx, v101AuthReq(req, c.token))
		if err != nil {
			t.Fatal(err)
		}
		members := func() []*v1.SwarmChildSummary {
			t.Helper()
			res, err := c.cp.ListSwarmChildren(ctx, v101AuthReq(&v1.ListSwarmChildrenRequest{MasterTenantId: c.tenant, MasterWorkItemId: master.Id}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Children
		}
		if list := members(); len(list) != 1 || list[0].MembershipId != link.Msg.MembershipId || list[0].ChildTenantId != child.TenantId || list[0].ChildWorkItemId != child.Id {
			t.Fatalf("cross-tenant members: %v", list)
		}
		send := func(key string) *v1.BroadcastSwarmUpdateResponse {
			t.Helper()
			res, err := c.cp.BroadcastSwarmUpdate(ctx, v101AuthReq(&v1.BroadcastSwarmUpdateRequest{IdempotencyKey: key, MasterTenantId: c.tenant, MasterWorkItemId: master.Id, SanitizedPublicMessageMd: "Service restored.", ResolveAllChildren: true}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg
		}
		first := send("service-restored")
		if first.UpdatedChildTicketCount != 1 || len(first.Outcomes) != 1 || first.Outcomes[0].MembershipId != link.Msg.MembershipId || first.Outcomes[0].ChildTenantId != child.TenantId || !proto.Equal(first, send("service-restored")) {
			t.Fatalf("resolution: %v", first)
		}
		if res := send("another"); res.UpdatedChildTicketCount != 0 || len(res.Outcomes) != 1 || res.Outcomes[0].Status != v1.SwarmChildStatus_SWARM_CHILD_STATUS_SKIPPED {
			t.Fatalf("already resolved: %v", res)
		}
		timeline, err := c.cp.ListTimelineEntries(ctx, v101AuthReq(&v1.ListTimelineEntriesRequest{TenantId: child.TenantId, WorkItemId: child.Id}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, row := range timeline.Msg.Entries {
			if row.EntryType == "SWARM_BROADCAST" {
				if row.ToLifecycleState != "RESOLVED" || row.Visibility != v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER {
					t.Fatalf("child entry: %v", row)
				}
				count++
			}
		}
		if count != 1 {
			t.Fatalf("got %d resolutions: %v", count, timeline.Msg.Entries)
		}
		_, err = c.cp.DetachFromMajorIncidentSwarm(ctx, v101AuthReq(&v1.DetachFromMajorIncidentSwarmRequest{
			IdempotencyKey: id.NewV7(), MembershipId: link.Msg.MembershipId, MasterTenantId: c.tenant, MasterWorkItemId: master.Id,
			ChildTenantId: child.TenantId, ChildWorkItemId: child.Id,
		}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		if list := members(); len(list) != 0 {
			t.Fatalf("detached member: %v", list)
		}
	})
}
