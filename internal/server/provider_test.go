package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestProviderIdentity(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		state := c.cp.State
		expected, root := state.ProviderIDs()
		read := func() *v1.Provider {
			t.Helper()
			res, err := c.cp.GetProvider(ctx, v101AuthReq(&v1.GetProviderRequest{}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			p := res.Msg.Provider
			if p.Id != expected || p.RootInfraTenantId != root {
				t.Fatalf("read %s instead of configured provider %s", p.Id, expected)
			}
			return p
		}
		before := read()
		if before.Version != 1 {
			t.Fatalf("version %d", before.Version)
		}
		msg := &v1.UpdateProviderRequest{ProviderId: expected, DisplayName: "  Acme IT  ", ExpectedVersion: before.Version, IdempotencyKey: id.NewV7()}
		rejected := func(token string, change func(*v1.UpdateProviderRequest), want connect.Code) {
			t.Helper()
			req := proto.CloneOf(msg)
			if change != nil {
				change(req)
			}
			if _, err := c.cp.UpdateProvider(ctx, v101AuthReq(req, token)); connect.CodeOf(err) != want {
				t.Fatalf("update %v expected %v, got %v", req, want, err)
			}
		}
		rejected(c.token, func(p *v1.UpdateProviderRequest) { p.ProviderId = id.NewV7() }, connect.CodeInvalidArgument)
		rejected(c.token, func(p *v1.UpdateProviderRequest) { p.DisplayName = "  " }, connect.CodeInvalidArgument)
		rejected(c.token, func(p *v1.UpdateProviderRequest) { p.ExpectedVersion = 0 }, connect.CodeInvalidArgument)
		rejected(c.token, func(p *v1.UpdateProviderRequest) { p.IdempotencyKey = "" }, connect.CodeInvalidArgument)
		_, operator := bearerOption(t, state, id.NewV7(), "msp_operator", "")
		rejected(operator, nil, connect.CodePermissionDenied)
		if !proto.Equal(before, read()) {
			t.Fatal("invalid update changed the provider")
		}

		// A role alone cannot authorize a write or replay in SpiceDB mode.
		subject := id.NewV7()
		_, lead := bearerOption(t, state, subject, "msp_lead", "")
		state.Drivers.Authz = drivers.AuthzSpiceDB
		grant := []authz.Relationship{{ResourceType: authz.TypeProviderOrg, ResourceID: expected, Relation: "platform_admin", SubjectType: authz.TypeUser, SubjectID: subject}}
		rejected(lead, nil, connect.CodePermissionDenied)
		if _, err := state.Authz.WriteRelationships(ctx, authz.Changes{Touch: grant}); err != nil {
			t.Fatal(err)
		}
		update := func() *v1.UpdateProviderResponse {
			t.Helper()
			res, err := c.cp.UpdateProvider(ctx, v101AuthReq(msg, lead))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg
		}
		first := update()
		if first.AuditSeal.GetEntryHash() == "" || first.Provider.DisplayName != "Acme IT" || first.Provider.Version != 2 || !proto.Equal(first.Provider, read()) || !proto.Equal(first, update()) {
			t.Fatal("provider rename or receipt mismatch")
		}
		rejected(lead, func(p *v1.UpdateProviderRequest) { p.DisplayName = "New" }, connect.CodeAlreadyExists)
		rejected(lead, func(p *v1.UpdateProviderRequest) { p.IdempotencyKey = id.NewV7() }, connect.CodeAborted)
		if _, err := state.Authz.WriteRelationships(ctx, authz.Changes{Delete: grant}); err != nil {
			t.Fatal(err)
		}
		rejected(lead, nil, connect.CodePermissionDenied)
		if !proto.Equal(first.Provider, read()) {
			t.Fatal("stale or revoked update changed name")
		}
	})
}

func TestProviderConcurrentRenames(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		provider, _ := c.cp.State.ProviderIDs()
		first := singleCommit(t, 4, connect.CodeAborted, func(i int) (*connect.Response[v1.UpdateProviderResponse], error) {
			return c.cp.UpdateProvider(t.Context(), v101AuthReq(&v1.UpdateProviderRequest{
				ProviderId: provider, DisplayName: id.NewV7(), ExpectedVersion: 1, IdempotencyKey: id.NewV7(),
			}, c.token))
		})
		observed, err := c.cp.GetProvider(t.Context(), v101AuthReq(&v1.GetProviderRequest{}, c.token))
		if err != nil || first.Provider.Version != 2 || !proto.Equal(first.Provider, observed.Msg.Provider) {
			t.Fatalf("concurrent rename: %v", err)
		}
	})
}

func TestPostgresProviderSelection(t *testing.T) {
	ctx := t.Context()
	first, _, _ := postgresCommandState(t)
	second, sess, _ := postgresCommandState(t)
	if err := first.hydrateFromPostgres(ctx); err == nil || !strings.Contains(err.Error(), "OPENMSP_PROVIDER_ID") {
		t.Fatalf("ambiguous provider: %v", err)
	}
	second.Config.ProviderID = id.NewV7()
	if err := second.hydrateFromPostgres(ctx); err == nil {
		t.Fatal("unexpected autodiscovery for missing pinned provider")
	}
	second.Config.ProviderID = sess.ProviderID
	if err := second.hydrateFromPostgres(ctx); err != nil {
		t.Fatal(err)
	}
	if p, err := second.ProviderMetadata(ctx); err != nil || p.Id != sess.ProviderID {
		t.Fatalf("provider: %v %v", p, err)
	}
}
