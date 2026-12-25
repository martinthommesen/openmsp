package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestWorkItemRulesNeverSubstituteCurrentCatalog(t *testing.T) {
	state, cp, _, _, _ := v101StartMemServer(t)
	ctx := t.Context()
	sess := postgres.SessionContext{}
	state.mu.Lock()
	defer state.mu.Unlock()
	tenant := id.DemoTenantOsloLogisticsID
	provider, _ := state.ProviderIDs()
	bp := &v1.Blueprint{ProviderId: provider, Id: id.NewV7(), Key: "pinned.test", Status: v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED, MajorVersion: 1, MinorVersion: 3, JsonSchema: `{"type":"object","properties":{"cores":{"type":"integer"}}}`}
	state.blueprints[bp.Id] = bp
	ov := &v1.TenantBlueprintOverride{ProviderId: provider, Id: id.NewV7(), TenantId: tenant, BlueprintKey: bp.Key, CompatibleMajorVersion: 1, OverrideVersion: 2, Enabled: true, SchemaSubtypePatchJson: `{"properties":{"cores":{"maximum":4}}}`, CelGuardExtensions: &v1.BlueprintCelRules{TransitionGuardExpr: "false"}}
	state.overrides[overrideKey(tenant, bp.Key, 1)] = ov
	wi, err := cp.createWorkItemLockedWithValidation(ctx, CallerPrincipal{Role: "msp_operator", SubjectID: id.DemoActorAstridID}, &v1.CreateWorkItemRequest{
		TenantId: tenant, Title: "Task", Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, BlueprintId: bp.Key, CustomFieldsJson: `{"cores":2}`})
	if err != nil {
		t.Fatal(err)
	}
	ov.CelGuardExtensions.TransitionGuardExpr = "true"
	ov.SchemaSubtypePatchJson = `{"properties":{"cores":{"maximum":40}}}`
	ov.OverrideVersion++
	if _, err := cp.validateUpdatedWorkItemCustomFields(ctx, sess, wi, `{"cores":16}`); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("applied new override: %v", err)
	}
	if err := cp.evaluateWorkItemTransitionGuard(ctx, sess, wi, "RESOLVED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("applied new transition guard: %v", err)
	}
	delete(state.workItemPins, wi.Id)
	if _, err := cp.validateUpdatedWorkItemCustomFields(ctx, sess, wi, `{"cores":2}`); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("edited ticket without historical rules: %v", err)
	}
	if err := cp.evaluateWorkItemTransitionGuard(ctx, sess, wi, "RESOLVED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("transition without historical rules: %v", err)
	}
}

func TestGuardRequiresReadableStoredFields(t *testing.T) {
	state, cp, _, _, _ := v101StartMemServer(t)
	ctx := t.Context()
	sess := postgres.SessionContext{}
	state.mu.Lock()
	defer state.mu.Unlock()
	bp := &v1.Blueprint{Id: id.NewV7(), Key: "guard.test", MajorVersion: 1, CelRules: &v1.BlueprintCelRules{TransitionGuardExpr: "true"}}
	wi := &v1.WorkItem{Id: id.NewV7(), BlueprintId: bp.Id, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, LifecycleState: "OPEN", CustomFieldsJson: `{"cores":2}`}
	state.workItemPins[wi.Id] = blueprint.Pins{bp.Id: blueprint.Capture(bp, nil)}
	if err := cp.evaluateWorkItemTransitionGuard(ctx, sess, wi, "RESOLVED"); err != nil {
		t.Fatal(err)
	}
	wi.CustomFieldsJson = `{"cores":9223372036854775808}`
	if err := cp.evaluateWorkItemTransitionGuard(ctx, sess, wi, "RESOLVED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("guard used empty values for unreadable fields: %v", err)
	}
}
