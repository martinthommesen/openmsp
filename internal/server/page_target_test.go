package server

import (
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func (c tenantClient) manualPager(t *testing.T) func(string, string) *v1.TriggerIncidentPageRequest {
	t.Helper()
	sc := c.createRotation(t)
	res, err := c.cp.UpsertEscalationPolicy(t.Context(), v101AuthReq(&v1.UpsertEscalationPolicyRequest{
		TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: "Manual paging", TeamId: sc.TeamId,
		Steps: []*v1.EscalationStep{{TargetKind: "schedule", TargetId: sc.Id}},
	}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Msg.Policy
	return func(ticket, alarm string) *v1.TriggerIncidentPageRequest {
		return &v1.TriggerIncidentPageRequest{
			TenantId: c.tenant, IdempotencyKey: id.NewV7(), EscalationPolicyId: p.Id,
			WorkItemId: ticket, AlarmId: alarm, Summary: "Payments stuck",
			ExpectedPolicyVersion: p.Version, ExpectedTeamVersion: 1,
		}
	}
}

func (c tenantClient) pagesForAlarm(t *testing.T, alarm string) []*v1.IncidentPage {
	t.Helper()
	res, err := c.cp.ListIncidentPages(t.Context(), v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: c.tenant}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	var pages []*v1.IncidentPage
	for _, p := range res.Msg.Pages {
		if p.AlarmId == alarm {
			pages = append(pages, p)
		}
	}
	return pages
}

func TestManualPageTargetAndReceipt(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		request := c.manualPager(t)
		send := func(req *v1.TriggerIncidentPageRequest) (*connect.Response[v1.TriggerIncidentPageResponse], error) {
			return c.cp.TriggerIncidentPage(ctx, v101AuthReq(req, c.token))
		}
		alarm := c.alarm(t, "sid:resource:rds:table", "table", "Timeout")
		other := c.ticket(t, "Other issue", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL)
		for _, target := range []string{other.Id, "", id.NewV7()} {
			if _, err := send(request(target, alarm.Id)); connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("unrelated ticket %q: %v", target, err)
			}
		}
		req := request(strings.ToUpper(alarm.WorkItemId), strings.ToUpper(alarm.Id))
		page, err := send(req)
		if err != nil || page.Msg.Page.AlarmId != alarm.Id || page.Msg.Page.WorkItemId != alarm.WorkItemId || page.Msg.AuditSeal == nil || page.Msg.ReusedActivePage {
			t.Fatalf("target: %v %v", page, err)
		}
		if res, err := send(request(alarm.WorkItemId, "")); err != nil || res.Msg.Page.Id != page.Msg.Page.Id || !res.Msg.ReusedActivePage || res.Msg.AuditSeal != nil {
			t.Fatalf("duplicate page: %v %v", res, err)
		}
		if _, err := c.cp.ClearAlarm(ctx, v101AuthReq(&v1.ClearAlarmRequest{TenantId: c.tenant, AlarmId: alarm.Id, ExpectedVersion: alarm.Version, IdempotencyKey: id.NewV7(), ClearReason: "Healthy"}, c.token)); err != nil {
			t.Fatal(err)
		}
		if _, err := send(request(alarm.WorkItemId, alarm.Id)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("reopened cleared alarm: %v", err)
		}
		if replay, err := send(req); err != nil || replay.Msg.Page.Id != page.Msg.Page.Id {
			t.Fatalf("replay: %v %v", replay, err)
		}
		if pages := c.pagesForAlarm(t, alarm.Id); len(pages) != 1 || pages[0].Status != "RESOLVED" {
			t.Fatalf("pages after replay: %v", pages)
		}
		if _, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{
			TenantId: c.tenant, WorkItemId: other.Id, ExpectedVersion: other.Version,
			IdempotencyKey: id.NewV7(), TargetLifecycleState: "RESOLVED", StatusChangeReason: "Restored", CommentMd: "Recovery confirmed", CommentVisibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		}, c.token)); err != nil {
			t.Fatal(err)
		}
		if _, err := send(request(other.Id, "")); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("paged resolved ticket: %v", err)
		}
	})
}

func TestConcurrentStandaloneAlarmPages(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		request := c.manualPager(t)
		start := windowRequest(c.tenant, suppressAlarms, time.Now().Add(-time.Minute))
		win, err := c.cp.UpsertMaintenanceWindow(ctx, v101AuthReq(start, c.token))
		if err != nil {
			t.Fatal(err)
		}
		alarm := c.alarm(t, start.AffectedSidUris[0], "replica", "Recovery delayed")
		if alarm.WorkItemId != "" || alarm.SuppressedByMaintId == "" {
			t.Fatal(alarm)
		}
		type result struct {
			id  string
			err error
		}
		out := make(chan result, 6)
		gate := make(chan struct{})
		for range 6 {
			go func() {
				<-gate
				res, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(request("", alarm.Id), c.token))
				if err != nil {
					out <- result{err: err}
					return
				}
				out <- result{id: res.Msg.Page.Id}
			}()
		}
		close(gate)
		var first string
		for range 6 {
			r := <-out
			if r.err != nil || r.id == "" || first != "" && first != r.id {
				t.Errorf("expected one page: first=%q next=%v", first, r)
			}
			first = r.id
		}
		if pages := c.pagesForAlarm(t, alarm.Id); len(pages) != 1 || pages[0].Id != first {
			t.Fatal(pages)
		}
		w := win.Msg.MaintenanceWindow
		_, err = c.cp.CancelMaintenanceWindow(ctx, v101AuthReq(&v1.CancelMaintenanceWindowRequest{
			IdempotencyKey: id.NewV7(), TenantId: c.tenant, MaintenanceWindowId: w.Id, ExpectedVersion: w.Version,
		}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		linked := c.alarm(t, start.AffectedSidUris[0], "replica", "Recovery delayed")
		if linked.Id != alarm.Id || linked.WorkItemId == "" {
			t.Fatalf("expected ticket on same alarm: %v", linked)
		}
		res, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(request(linked.WorkItemId, linked.Id), c.token))
		if err != nil || res.Msg.Page.Id != first || !res.Msg.ReusedActivePage || len(c.pagesForAlarm(t, alarm.Id)) != 1 {
			t.Fatalf("correlation duplicated active page %s: %v %v", first, res, err)
		}

	})
}

func TestPageAndAlarmClearRace(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		request := c.manualPager(t)
		for range 4 {
			alarm := c.alarm(t, "sid:resource:rds:db", id.NewV7(), "Timeout")
			paging := make(chan error, 1)
			go func() {
				_, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(request(alarm.WorkItemId, alarm.Id), c.token))
				paging <- err
			}()
			_, clearErr := c.cp.ClearAlarm(ctx, v101AuthReq(&v1.ClearAlarmRequest{TenantId: c.tenant, AlarmId: alarm.Id, ExpectedVersion: alarm.Version, IdempotencyKey: id.NewV7(), ClearReason: "Restored"}, c.token))
			pageErr := <-paging
			if clearErr != nil {
				t.Fatal(clearErr)
			}
			pages := c.pagesForAlarm(t, alarm.Id)
			if pageErr != nil {
				if connect.CodeOf(pageErr) != connect.CodeFailedPrecondition || len(pages) != 0 {
					t.Fatalf("page after recovery: %v %v", pages, pageErr)
				}
			} else if len(pages) != 1 || pages[0].Status != "RESOLVED" {
				t.Fatalf("recovery missed page: %v", pages)
			}
		}
	})
}

func TestPageReceiptsCheckCurrentVisibility(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		user := c.scim(t).do("POST", "/Users", `{"userName":"pager@tenant.example","externalId":"pager"}`, 201)["id"].(string)
		_, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Support", EngagedSubjectId: user, SpicedbRelation: "client_operator"}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		_, msp := bearerOption(t, c.cp.State, user, "msp_lead", "")
		_, staff := bearerOption(t, c.cp.State, user, "client_it_staff", c.tenant)
		ticket := c.ticket(t, "Infrastructure", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		req := c.manualPager(t)(ticket.Id, "")
		triggered, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(req, msp))
		if err != nil {
			t.Fatal(err)
		}
		ack := &v1.AcknowledgeIncidentPageRequest{TenantId: c.tenant, PageId: triggered.Msg.Page.Id, IdempotencyKey: id.NewV7()}
		if _, err := c.cp.AcknowledgeIncidentPage(ctx, v101AuthReq(ack, msp)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(req, staff)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Errorf("trigger receipt after role change: %v", err)
		}
		if _, err := c.cp.AcknowledgeIncidentPage(ctx, v101AuthReq(ack, staff)); connect.CodeOf(err) != connect.CodeNotFound {
			t.Errorf("acknowledgement after role change: %v", err)
		}
	})
}

func TestIncidentPageHistory(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		request := c.manualPager(t)
		send := func(ticket string) *v1.IncidentPage {
			t.Helper()
			res, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(request(ticket, ""), c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Page
		}
		list := func(token string, statuses ...string) *v1.ListIncidentPagesResponse {
			t.Helper()
			res, err := c.cp.ListIncidentPages(ctx, v101AuthReq(&v1.ListIncidentPagesRequest{
				TenantId: c.tenant, Statuses: statuses,
				Page: &v1.PageRequest{PageSize: 1, PageToken: token, IncludeTotalCount: token == ""},
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg
		}
		first := send("")
		second := send("")
		p := list("", "TRIGGERED", "ACKNOWLEDGED")
		if len(p.Pages) != 1 || p.Pages[0].Id != second.Id || p.Page.GetTotalCount() != 2 || p.Page.GetNextPageToken() == "" {
			t.Fatalf("first page: %v", p)
		}
		send("")
		beforeInsert := list(p.Page.NextPageToken, "TRIGGERED")
		if len(beforeInsert.Pages) != 1 || beforeInsert.Pages[0].Id != first.Id || beforeInsert.Page.GetTotalCount() != 0 || beforeInsert.Page.GetNextPageToken() != "" {
			t.Fatalf("insert shifted the cursor: %v", beforeInsert)
		}
		if _, err := c.cp.AcknowledgeIncidentPage(ctx, v101AuthReq(&v1.AcknowledgeIncidentPageRequest{
			TenantId: c.tenant, PageId: second.Id, Resolve: true, IdempotencyKey: id.NewV7(),
		}, c.token)); err != nil {
			t.Fatal(err)
		}
		if next := list(p.Page.NextPageToken, "TRIGGERED"); len(next.Pages) != 1 || next.Pages[0].Id != first.Id {
			t.Fatalf("resolved page broke the cursor: %v", next)
		}
		if hist := list("", "RESOLVED"); len(hist.Pages) != 1 || hist.Pages[0].Id != second.Id || hist.Page.GetTotalCount() != 1 {
			t.Fatalf("history: %v", hist)
		}
		hidden := c.ticket(t, "Provider only", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		send(hidden.Id)
		user := c.scim(t).do("POST", "/Users", `{"userName":"desk@tenant.example","externalId":"desk"}`, 201)["id"].(string)
		_, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Support", EngagedSubjectId: user, SpicedbRelation: "client_operator"}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		_, c.token = bearerOption(t, c.cp.State, user, "client_it_staff", c.tenant)
		if vis := list("", "TRIGGERED"); len(vis.Pages) != 1 || vis.Pages[0].WorkItemId == hidden.Id || vis.Page.GetTotalCount() != 2 {
			t.Fatalf("visibility applied after pagination: %v", vis)
		}
		for _, bad := range []*v1.ListIncidentPagesRequest{
			{TenantId: c.tenant, Statuses: []string{"INVALID"}},
			{TenantId: c.tenant, Page: &v1.PageRequest{PageToken: p.Page.NextPageToken, Offset: 1}},
			{TenantId: c.tenant, Page: &v1.PageRequest{PageToken: "bad"}},
		} {
			if _, err := c.cp.ListIncidentPages(ctx, v101AuthReq(bad, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("invalid filter: %v: %v", bad, err)
			}
		}
	})
}
