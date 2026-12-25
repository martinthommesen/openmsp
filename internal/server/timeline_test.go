package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTimelineCommands(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			create := func() *v1.WorkItem {
				res, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Check delivery"}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg.WorkItem
			}
			first := create()
			list := func(page *v1.PageRequest) *v1.ListTimelineEntriesResponse {
				res, err := c.cp.ListTimelineEntries(ctx, v101AuthReq(&v1.ListTimelineEntriesRequest{TenantId: c.tenant, WorkItemId: first.Id, Page: page}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg
			}
			appendNote := func(key, body string, vis v1.VisibilityTier) (*v1.TimelineEntry, error) {
				res, err := c.cp.AppendTimelineEntry(ctx, v101AuthReq(&v1.AppendTimelineEntryRequest{TenantId: c.tenant, IdempotencyKey: key, WorkItemId: first.Id, BodyMd: body, Visibility: vis}, c.token))
				if err != nil {
					return nil, err
				}
				return res.Msg.Entry, nil
			}
			const staff = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
			for _, in := range []struct {
				key, body string
				audience  v1.VisibilityTier
			}{
				{"", "Reply", staff}, {id.NewV7(), "  \t", staff}, {id.NewV7(), "Private note", 0}, {id.NewV7(), "Unknown audience", 99},
			} {
				if _, err := appendNote(in.key, in.body, in.audience); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("invalid note %v should be rejected: %v", in, err)
				}
			}
			for _, audience := range []v1.VisibilityTier{0, 99} {
				_, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), WorkItemId: first.Id, ExpectedVersion: first.Version, TargetLifecycleState: "IN_PROGRESS", CommentMd: "Internal diagnostic", CommentVisibility: audience}, c.token))
				if connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("invalid comment audience %d: %v", audience, err)
				}
			}
			if got := list(nil); len(got.Entries) != 0 {
				t.Errorf("invalid commands added %d timeline entries", len(got.Entries))
			}
			current, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: c.tenant, IdOrDisplayKey: first.Id}, c.token))
			if err != nil || current.Msg.WorkItem.Version != first.Version {
				t.Fatalf("rejected command changed ticket version: %v, %v", current, err)
			}
			key := id.NewV7()
			note, err := appendNote(key, "  Verify the callback  ", staff)
			if err != nil {
				t.Fatal(err)
			}
			if note.EntryType != "COMMENT" || note.AuthorKind != "human" || note.Visibility != staff || note.BodyTokenizedMd != "Verify the callback" || note.CreatedAt == nil {
				t.Fatalf("unexpected comment: %v", note)
			}
			replay, err := appendNote(key, "  Verify the callback  ", staff)
			if err != nil || !proto.Equal(note, replay) {
				t.Fatalf("lost reply: %v, %v", replay, err)
			}
			if _, err := appendNote(key, "Different text", staff); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Errorf("changed key payload: %v", err)
			}
			const address = "contact@example.test"
			changed, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), WorkItemId: first.Id, ExpectedVersion: first.Version, TargetLifecycleState: "IN_PROGRESS", StatusChangeReason: "Call " + address, CommentMd: "Send updates to " + address, CommentVisibility: staff}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(changed.Msg.WorkItem.StatusChangeReason, address) {
				t.Error("raw email in stored reason")
			}
			page := list(&v1.PageRequest{PageSize: 1, IncludeTotalCount: true})
			if len(page.Entries) != 1 || page.Entries[0].Id == note.Id || page.Page.TotalCount != 2 || page.Page.NextPageToken == "" {
				t.Fatalf("first page: %v", page)
			}
			if _, err := appendNote(id.NewV7(), "New reply after first page", staff); err != nil {
				t.Fatal(err)
			}
			next := list(&v1.PageRequest{PageSize: 1, PageToken: page.Page.NextPageToken, IncludeTotalCount: true})
			if len(next.Entries) != 1 || !proto.Equal(note, next.Entries[0]) || next.Page.TotalCount != 3 || next.Page.NextPageToken != "" {
				t.Fatalf("last page: %v", next)
			}
			end := list(&v1.PageRequest{Offset: 100, PageSize: 1, IncludeTotalCount: true})
			if len(end.Entries) != 0 || end.Page.TotalCount != 3 || end.Page.NextPageToken != "" {
				t.Fatalf("past end: %v", end)
			}
			for _, bad := range []*v1.PageRequest{{PageToken: "not_a_timestamp"}, {Offset: 1, PageToken: page.Page.NextPageToken}, {PageSize: -1}} {
				_, err := c.cp.ListTimelineEntries(ctx, v101AuthReq(&v1.ListTimelineEntriesRequest{TenantId: c.tenant, WorkItemId: first.Id, Page: bad}, c.token))
				if connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("invalid window accepted: %v %v", bad, err)
				}
			}
			transition := page.Entries[0]
			if transition.EntryType != "STATE_TRANSITION" || transition.AuthorKind != "human" || transition.FromLifecycleState != first.LifecycleState || transition.ToLifecycleState != "IN_PROGRESS" || transition.Visibility != staff || transition.StatusChangeReason != changed.Msg.WorkItem.StatusChangeReason || strings.Contains(transition.String(), address) {
				t.Errorf("bad transition: %v", transition)
			}
		})
	}
}

func TestTimelineAudienceAndReceiptAccess(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			user := do("POST", "/Users", `{"userName":"requester@tenant.example","externalId":"requester"}`, 201)["id"].(string)
			_, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Requester", EngagedSubjectId: user, SpicedbRelation: "client_requester"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			_, token := bearerOption(t, c.cp.State, user, "client_requester", c.tenant)
			const public = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
			const internal = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
			opened, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Help", Visibility: public}, token))
			if err != nil {
				t.Fatal(err)
			}
			wi := opened.Msg.WorkItem
			post := func(jwt, key, body, email string, visibility v1.VisibilityTier) error {
				_, err := c.cp.AppendTimelineEntry(ctx, v101AuthReq(&v1.AppendTimelineEntryRequest{TenantId: c.tenant, WorkItemId: wi.Id, IdempotencyKey: key, BodyMd: body, EmailMessageId: email, Visibility: visibility}, jwt))
				return err
			}
			if err := post(c.token, id.NewV7(), "Staff only", "", internal); err != nil {
				t.Fatal(err)
			}
			if err := post(c.token, id.NewV7(), "Status update", "delivery-message", public); err != nil {
				t.Fatal(err)
			}
			if err := post(c.token, id.NewV7(), "Duplicate", "delivery-message", public); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Errorf("duplicate message: %v", err)
			}
			if err := post(token, id.NewV7(), "Restricted reply", "", internal); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("audience: %v", err)
			}
			key := id.NewV7()
			if err := post(token, key, "Customer reply", "", public); err != nil {
				t.Fatal(err)
			}
			if _, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{TenantId: c.tenant, WorkItemId: wi.Id, ExpectedVersion: wi.Version, IdempotencyKey: id.NewV7(), TargetLifecycleState: "IN_PROGRESS", CommentVisibility: internal, CommentMd: "Wrong audience"}, token)); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Fatalf("unauthorized transition audience: %v", err)
			}
			pageToken := ""
			for _, want := range []string{"Customer reply", "Status update"} {
				result, err := c.cp.ListTimelineEntries(ctx, v101AuthReq(&v1.ListTimelineEntriesRequest{TenantId: c.tenant, WorkItemId: wi.Id, Page: &v1.PageRequest{PageToken: pageToken, PageSize: 1, IncludeTotalCount: true}}, token))
				if err != nil {
					t.Fatal(err)
				}
				if result.Msg.Page.TotalCount != 2 || len(result.Msg.Entries) != 1 || result.Msg.Entries[0].BodyTokenizedMd != want {
					t.Fatalf("visible entries: %v", result.Msg)
				}
				pageToken = result.Msg.Page.NextPageToken
			}
			if pageToken != "" {
				t.Error("extra page after the last visible comment")
			}
			do("PATCH", "/Users/"+user, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
			if err := post(token, key, "Customer reply", "", public); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Fatalf("receipt after deactivation: %v", err)
			}
		})
	}
}

func TestWorkItemReceiptsRequireCurrentAccess(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			user := do("POST", "/Users", `{"userName":"ops@tenant.example","externalId":"ops"}`, 201)["id"].(string)
			_, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Support", EngagedSubjectId: user, SpicedbRelation: "client_operator"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			_, token := bearerOption(t, c.cp.State, user, "client_it_staff", c.tenant)
			opened, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Payment timeout", Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL}, token))
			if err != nil {
				t.Fatal(err)
			}
			wi := opened.Msg.WorkItem
			edit := &v1.UpdateWorkItemRequest{TenantId: c.tenant, WorkItemId: wi.Id, IdempotencyKey: id.NewV7(), ExpectedVersion: wi.Version, Title: proto.String("Card payments time out")}
			advance := &v1.TransitionWorkItemRequest{TenantId: c.tenant, WorkItemId: wi.Id, IdempotencyKey: id.NewV7(), ExpectedVersion: wi.Version + 1, TargetLifecycleState: "IN_PROGRESS"}
			for i := 0; i < 2; i++ {
				before, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(edit, token))
				if err != nil {
					t.Fatal(err)
				}
				after, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(advance, token))
				if err != nil {
					t.Fatal(err)
				}
				if before.Msg.WorkItem.Version != advance.ExpectedVersion || after.Msg.WorkItem.Version != advance.ExpectedVersion+1 {
					t.Fatal("wrong version during retry")
				}
			}
			do("PATCH", "/Users/"+user, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
			if _, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(edit, token)); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("edit receipt after deactivation: %v", err)
			}
			if _, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(advance, token)); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("status receipt after deactivation: %v", err)
			}
		})
	}
}
