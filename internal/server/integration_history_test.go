package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestConnectorHistory(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			register := func(name string) *v1.ConnectorBinding {
				t.Helper()
				got, err := c.cp.RegisterConnectorBinding(ctx, v101AuthReq(&v1.RegisterConnectorBindingRequest{
					TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: name,
					ConnectorType: "observability.otel", ExecutionPlane: "CONTROL_PLANE",
					SecretRefUri: "openbao://tenants/" + c.tenant + "/telemetry", ConfigPayloadJson: "{}",
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return got.Msg.Binding
			}
			list := func(cursor string, offset int32) (*v1.ListConnectorBindingsResponse, error) {
				resp, err := c.cp.ListConnectorBindings(ctx, v101AuthReq(&v1.ListConnectorBindingsRequest{
					TenantId: c.tenant, Page: &v1.PageRequest{PageSize: 1, PageToken: cursor, Offset: offset, IncludeTotalCount: cursor == ""},
				}, c.token))
				if err != nil {
					return nil, err
				}
				return resp.Msg, nil
			}
			if _, err := c.cp.RegisterConnectorBinding(ctx, v101AuthReq(&v1.RegisterConnectorBindingRequest{
				TenantId: c.tenant, Name: "No receipt", ConnectorType: "observability.otel", ExecutionPlane: "CONTROL_PLANE", ConfigPayloadJson: "{}", SecretRefUri: "openbao://tenants/" + c.tenant + "/telemetry",
			}, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("registration without key: %v", err)
			}
			first := register("Alpha")
			middle := register("Beta")
			latest := register("Zulu")
			got, err := c.cp.GetConnectorBinding(ctx, v101AuthReq(&v1.GetConnectorBindingRequest{
				TenantId: c.tenant, ConnectorBindingId: strings.ToUpper(latest.Id),
			}, c.token))
			if err != nil || got.Msg.GetBinding().GetId() != latest.Id {
				t.Errorf("get latest: %v", err)
			}
			page, err := list("", 0)
			if err != nil || len(page.Bindings) != 1 || page.Page.GetTotalCount() < 3 || page.Bindings[0].Id != latest.Id || page.Page.GetNextPageToken() == "" {
				t.Fatalf("latest connector %s: %v %v", latest.Id, page, err)
			}
			cursor := page.Page.NextPageToken
			if _, err := list(cursor, 1); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("offset and token: %v", err)
			}
			if _, err := c.cp.DeleteConnectorBinding(ctx, v101AuthReq(&v1.DeleteConnectorBindingRequest{
				TenantId: c.tenant, ConnectorBindingId: strings.ToUpper(latest.Id), IdempotencyKey: id.NewV7(), ExpectedVersion: latest.Version,
			}, c.token)); err != nil {
				t.Fatal(err)
			}
			page, err = list(cursor, 0)
			if err != nil || len(page.Bindings) != 1 || page.Bindings[0].Id != middle.Id || page.Page.GetTotalCount() != 0 || page.Page.GetNextPageToken() == "" {
				t.Fatalf("page after deletion: %v %v", page, err)
			}
			register("Delta")
			page, err = list(page.Page.NextPageToken, 0)
			if err != nil || len(page.Bindings) != 1 || page.Bindings[0].Id != first.Id {
				t.Fatalf("page after arrival: %v %v", page, err)
			}
			if _, err := c.cp.GetConnectorBinding(ctx, v101AuthReq(&v1.GetConnectorBindingRequest{TenantId: c.tenant, ConnectorBindingId: "?"}, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("invalid binding ID: %v", err)
			}
		})
	}
}

func TestHubHistory(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			c.cp.State.AllowLoopbackWebhooksForTest = true
			ctx := t.Context()
			register := func(code string) *v1.HubSubscription {
				t.Helper()
				got, err := c.cp.RegisterHubSubscription(ctx, v101AuthReq(&v1.RegisterHubSubscriptionRequest{
					TenantId: c.tenant, IdempotencyKey: id.NewV7(), TmfApiCode: code, CallbackUrl: "https://hooks.example.com/" + id.NewV7(), HmacSecretRefUri: "openbao://tenants/" + c.tenant + "/signing",
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return got.Msg.Subscription
			}
			if _, err := c.cp.RegisterHubSubscription(ctx, v101AuthReq(&v1.RegisterHubSubscriptionRequest{
				TenantId: c.tenant, TmfApiCode: "TMF642", CallbackUrl: "https://hooks.example.com/missing-key",
			}, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("subscription without key: %v", err)
			}
			first := register("TMF621")
			latest := register("TMF621")
			register("TMF642")
			get := func(sub string) (*v1.HubSubscription, error) {
				res, err := c.cp.GetHubSubscription(ctx, v101AuthReq(&v1.GetHubSubscriptionRequest{TenantId: c.tenant, SubscriptionId: sub}, c.token))
				if err != nil {
					return nil, err
				}
				return res.Msg.Subscription, nil
			}
			if got, err := get(strings.ToUpper(latest.Id)); err != nil || got.GetId() != latest.Id {
				t.Errorf("latest subscription %v: %v", got, err)
			}
			if _, err := get("invalid"); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("invalid subscription ID: %v", err)
			}
			list := func(code, cursor string, offset int32) (*v1.ListHubSubscriptionsResponse, error) {
				res, err := c.cp.ListHubSubscriptions(ctx, v101AuthReq(&v1.ListHubSubscriptionsRequest{TenantId: c.tenant, TmfApiCode: code, Page: &v1.PageRequest{PageSize: 1, Offset: offset, PageToken: cursor, IncludeTotalCount: cursor == ""}}, c.token))
				if err != nil {
					return nil, err
				}
				return res.Msg, nil
			}
			if _, err := list("TMF000", "", 0); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("unknown API code: %v", err)
			}
			page, err := list(" tmf621 ", "", 0)
			if err != nil || len(page.Subscriptions) != 1 || page.Subscriptions[0].Id != latest.Id || page.Page.GetTotalCount() != 2 || page.Page.GetNextPageToken() == "" {
				t.Fatalf("latest subscription %s: %v %v", latest.Id, page, err)
			}
			cursor := page.Page.NextPageToken
			if _, err := list("TMF621", cursor, 1); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("offset with cursor: %v", err)
			}
			register("TMF621")
			page, err = list("TMF621", cursor, 0)
			if err != nil || len(page.Subscriptions) != 1 || page.Subscriptions[0].Id != first.Id || page.Page.GetTotalCount() != 0 || page.Page.GetNextPageToken() != "" {
				t.Fatalf("older subscription: %v %v", page, err)
			}
			upper := strings.ToUpper(latest.Id)
			if _, err := c.cp.ListWebhookDeliveries(ctx, v101AuthReq(&v1.ListWebhookDeliveriesRequest{TenantId: c.tenant, SubscriptionId: upper}, c.token)); err != nil {
				t.Errorf("delivery list: %v", err)
			}
			replay := &v1.ReplayDeadLetterDeliveriesRequest{TenantId: c.tenant, SubscriptionId: upper}
			if _, err := c.cp.ReplayDeadLetterDeliveries(ctx, v101AuthReq(replay, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("replay without key: %v", err)
			}
			replay.IdempotencyKey = id.NewV7()
			if _, err := c.cp.ReplayDeadLetterDeliveries(ctx, v101AuthReq(replay, c.token)); err != nil {
				t.Errorf("replay: %v", err)
			}
			remove := &v1.UnregisterHubSubscriptionRequest{TenantId: c.tenant, SubscriptionId: upper}
			if _, err := c.cp.UnregisterHubSubscription(ctx, v101AuthReq(remove, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("unsubscribe without key: %v", err)
			}
			remove.IdempotencyKey = id.NewV7()
			if _, err := c.cp.UnregisterHubSubscription(ctx, v101AuthReq(remove, c.token)); err != nil {
				t.Fatal(err)
			}
			if _, err := get(latest.Id); connect.CodeOf(err) != connect.CodeNotFound {
				t.Errorf("removed subscription: %v", err)
			}
		})
	}
}
