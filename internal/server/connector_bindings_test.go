package server

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func TestConnectorBindingChanges(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		state, err := NewState(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer state.Close(t.Context())
		testBindingChanges(t, state, id.DemoTenantOsloLogisticsID, id.DemoActorAstridID)
	})
	t.Run("postgres", func(t *testing.T) {
		state, sess, actor := postgresCommandState(t)
		var err error
		state.TokenAuth, err = crypto.NewDevTokenAuthority("test", "test")
		if err != nil {
			t.Fatal(err)
		}
		testBindingChanges(t, state, sess.WriteTenantID, actor.SubjectID)
	})
}

func testBindingChanges(t *testing.T, state *State, tenant, actor string) {
	ctx := t.Context()
	_, token := bearerOption(t, state, actor, "msp_lead", tenant)
	cp := NewControlPlaneServer(state)
	in := &v1.RegisterConnectorBindingRequest{
		IdempotencyKey: "register", TenantId: tenant, Name: "Metrics", ExecutionPlane: "CONTROL_PLANE", ConnectorType: "observability.otel",
		SecretRefUri: "openbao://tenants/" + tenant + "/telemetry", ConfigPayloadJson: "{}",
	}
	reg, err := cp.RegisterConnectorBinding(ctx, v101AuthReq(in, token))
	if err != nil {
		t.Fatal(err)
	}
	again, err := cp.RegisterConnectorBinding(ctx, v101AuthReq(in, token))
	if err != nil || !proto.Equal(reg.Msg, again.Msg) {
		t.Fatalf("register retry changed result: %v", err)
	}
	binding := reg.Msg.Binding
	pause := &v1.UpdateConnectorBindingRequest{IdempotencyKey: "pause", TenantId: tenant, ConnectorBindingId: strings.ToUpper(binding.Id), ExpectedVersion: binding.Version, Enabled: proto.Bool(false)}
	updated, err := cp.UpdateConnectorBinding(ctx, v101AuthReq(pause, token))
	if err != nil || updated.Msg.Binding.Version != binding.Version+1 || updated.Msg.Binding.Enabled {
		t.Fatalf("pause: %v %v", updated, err)
	}
	againUpdate, err := cp.UpdateConnectorBinding(ctx, v101AuthReq(pause, token))
	if err != nil || !proto.Equal(updated.Msg, againUpdate.Msg) {
		t.Fatalf("pause retry changed result: %v", err)
	}
	stale := proto.Clone(pause).(*v1.UpdateConnectorBindingRequest)
	stale.IdempotencyKey = "stale"
	stale.Enabled = proto.Bool(true)
	if _, err := cp.UpdateConnectorBinding(ctx, v101AuthReq(stale, token)); connect.CodeOf(err) != connect.CodeAborted {
		t.Errorf("stale change: %v", err)
	}
	del := &v1.DeleteConnectorBindingRequest{TenantId: tenant, ConnectorBindingId: binding.Id, ExpectedVersion: binding.Version, IdempotencyKey: "delete-old"}
	if _, err := cp.DeleteConnectorBinding(ctx, v101AuthReq(del, token)); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("stale deletion: %v", err)
	}
	get := &v1.GetConnectorBindingRequest{TenantId: tenant, ConnectorBindingId: binding.Id}
	current, err := cp.GetConnectorBinding(ctx, v101AuthReq(get, token))
	if err != nil || current.Msg.Binding.Enabled || current.Msg.Binding.Version != updated.Msg.Binding.Version {
		t.Fatalf("stale action changed binding: %v %v", current, err)
	}
	del.IdempotencyKey = "delete"
	del.ExpectedVersion = updated.Msg.Binding.Version
	removed, err := cp.DeleteConnectorBinding(ctx, v101AuthReq(del, token))
	if err != nil || removed.Msg.AuditSeal == nil {
		t.Fatalf("delete: %v %v", removed, err)
	}
	repeated, err := cp.DeleteConnectorBinding(ctx, v101AuthReq(del, token))
	if err != nil || !proto.Equal(removed.Msg, repeated.Msg) {
		t.Fatalf("delete retry changed result: %v", err)
	}
	if _, err := cp.GetConnectorBinding(ctx, v101AuthReq(get, token)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("after deletion: %v", err)
	}
}

func TestPostgresBindingCannotBeResurrectedByConcurrentUpdate(t *testing.T) {
	state, sess, _ := postgresCommandState(t)
	ctx := t.Context()
	db := state.PGStore
	cb := &v1.ConnectorBinding{TenantId: sess.WriteTenantID, Id: id.NewV7(), Name: "Traces", ConnectorType: "observability.otel", ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + sess.WriteTenantID + "/key", Enabled: true, Version: 1}
	if err := db.CreateConnectorBinding(ctx, sess, cb); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeleteConnectorBinding(ctx, sess, cb.TenantId, cb.Id, cb.Version); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateConnectorBinding(ctx, sess, cb, cb.Version); !errors.Is(err, postgres.ErrVersionConflict) {
		t.Fatalf("update after deletion: %v", err)
	}
}

func TestConnectorRegistrationValidation(t *testing.T) {
	tenant := id.NewV7()
	ref := "openbao://tenants/" + tenant + "/monitor"
	for _, c := range []struct {
		config, ref string
		valid       bool
	}{
		{"{}", ref, true},
		{"{} trailing", ref, false},
		{"null", ref, false},
		{"{}", "", false},
		{"{}", ref + "/..", false},
		{"{}", ref + "/", false},
		{"{}", "openbao://tenants/" + id.NewV7() + "/other", false},
	} {
		err := validateConnectorBindingConfig(tenant, &v1.ConnectorBinding{TenantId: tenant, Name: "metrics", ConnectorType: "observability.otel", ExecutionPlane: "CONTROL_PLANE", SecretRefUri: c.ref, ConfigPayloadJson: c.config})
		if (err == nil) != c.valid {
			t.Errorf("config %q, ref %q: %v", c.config, c.ref, err)
		}
	}
}
