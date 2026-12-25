package postgres

import (
	"encoding/json"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestPostgresBlueprintJSONRoundTrip(t *testing.T) {
	st, provider, tid, actor, sess := openHardeningTestStore(t)
	ctx := t.Context()
	// Compact on the wire. JSONB expands both whitespace and exponent notation.
	nearLimit := `[` + strings.Repeat(`0,`, 30000) + `1]`
	smallDecimals := `[` + strings.Repeat(`1e-80,`, 900) + `2e-80]`
	schema := `{"type":"object","examples":[` + nearLimit + `],"properties":{"key":{"type":"integer"}}}`
	layout := `{"sections":[{"title":"Key","description":"` + strings.Repeat("a", 65472) + `","fields":["key"]}]}`
	bp := &v1.Blueprint{Id: id.NewV7(), ProviderId: provider, Key: "capacity-" + id.NewV7(), MajorVersion: 1, JsonSchema: schema, UiFormLayoutJson: layout}
	hash, err := blueprint.ComputeBlueprintProtoManifestSHA256(bp)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertBlueprint(ctx, sess, bp); err != nil {
		t.Fatal(err)
	}
	live, err := st.GetBlueprint(ctx, sess, bp.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blueprint.ParseAndValidateSchemaSpec(live.JsonSchema); err != nil {
		t.Errorf("stored schema (%d bytes): %v", len(live.JsonSchema), err)
	}
	if _, err := blueprint.CanonicalUIFormLayoutJCS(schema, live.UiFormLayoutJson); err != nil {
		t.Errorf("stored layout (%d bytes): %v", len(live.UiFormLayoutJson), err)
	}
	if actual, err := blueprint.ComputeBlueprintProtoManifestSHA256(live); err != nil || hash != actual {
		t.Errorf("hash changed after reload: %s, want %s: %v", actual, hash, err)
	}
	patch := `{"examples":[` + nearLimit + `]}`
	ov, err := st.UpsertTenantBlueprintOverride(ctx, sess, &v1.TenantBlueprintOverride{TenantId: tid, ProviderId: provider, BlueprintKey: bp.Key, CompatibleMajorVersion: 1, Enabled: true, SchemaSubtypePatchJson: patch})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blueprint.ParseAndValidateSchemaSpec(ov.SchemaSubtypePatchJson); err != nil {
		t.Errorf("stored override (%d bytes): %v", len(ov.SchemaSubtypePatchJson), err)
	}
	fields := `{"key":9007199254740993,"value":` + nearLimit + `}`
	params := `{"key":9007199254740993,"value":` + smallDecimals + `}`
	wi := &v1.WorkItem{TenantId: tid, RequesterPseudonymId: actor, Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, Title: "Stored JSON", BlueprintId: bp.Id, LifecycleState: "OPEN", CustomFieldsJson: fields, OrderItems: []*v1.ServiceOrderItem{
		{ItemCode: "capacity", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, BlueprintId: bp.Id, ItemState: "ACKNOWLEDGED", ServiceCharacteristicsJson: params},
	}}
	first, _, err := st.CreateWorkItemAtomic(ctx, sess, CreateWorkItemAtomicInput{WorkItem: wi, Pins: blueprint.Pins{bp.Id: blueprint.Capture(bp, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	row, err := st.GetWorkItem(ctx, sess, tid, first.Id)
	if err != nil || len(row.GetOrderItems()) != 1 {
		t.Fatalf("reload order: %v", err)
	}
	for name, pair := range map[string][2]string{
		"ticket": {fields, row.CustomFieldsJson},
		"line":   {params, row.OrderItems[0].ServiceCharacteristicsJson},
	} {
		want, err := blueprint.DecodeNormalizedFields(pair[0])
		if err != nil {
			t.Fatalf("submitted %s: %v", name, err)
		}
		got, err := blueprint.DecodeNormalizedFields(pair[1])
		if err != nil || got["key"] != int64(9007199254740993) || !reflect.DeepEqual(got, want) {
			t.Errorf("stored %s (%d bytes) differs on reload: %v", name, len(pair[1]), err)
		}
	}
}

func TestStoredBlueprintNumbers(t *testing.T) {
	// Keep quoted digits and the entire precision of decimals beyond float64.
	tiny := "-0." + strings.Repeat("0", 80) + "12345678901234567890"
	numbers := []string{tiny, "-9223372036854775808", "9223372036854775807", "-0.0000", "1000000.000", "-120.001000", "0.00016200", "9007199254740993.000", "-1000000000000000000"}
	raw := `{"note":"\"` + tiny + `\"","numbers":[` + strings.Join(numbers, ",") + strings.Repeat(","+tiny, 700) + `]}`
	if len(raw) <= blueprint.MaxBlueprintPayloadBytes {
		t.Fatal("expected an expanded JSONB document")
	}
	var stored blueprintDocument
	if err := stored.ScanText(pgtype.Text{String: raw, Valid: true}); err != nil {
		t.Fatal(err)
	}
	if len(stored) > blueprint.MaxBlueprintPayloadBytes {
		t.Fatalf("still too large: %d", len(stored))
	}
	var result struct {
		Note    string
		Numbers []json.Number
	}
	if err := json.Unmarshal([]byte(stored), &result); err != nil {
		t.Fatal(err)
	}
	if result.Note != `"`+tiny+`"` || len(result.Numbers) != len(numbers)+700 {
		t.Fatal("quoted text or array length changed")
	}
	for i, token := range numbers {
		before, ok := new(big.Rat).SetString(token)
		if !ok {
			t.Fatal(token)
		}
		after, ok := new(big.Rat).SetString(result.Numbers[i].String())
		if !ok || before.Cmp(after) != 0 {
			t.Errorf("changed %s to %s", token, result.Numbers[i])
		}
	}
}
