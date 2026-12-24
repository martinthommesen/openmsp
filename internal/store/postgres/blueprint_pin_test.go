package postgres

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestServiceOrderPinsEachOffering(t *testing.T) {
	st, provider, tid, actor, sess := openHardeningTestStore(t)
	ctx := t.Context()
	root := &v1.Blueprint{ProviderId: provider, Key: "parent-" + id.NewV7(), MajorVersion: 1, JsonSchema: `{"type":"object"}`}
	line := &v1.Blueprint{ProviderId: provider, Key: "line-" + id.NewV7(), MajorVersion: 3, MinorVersion: 2, JsonSchema: `{"required":["name"],"type":"object"}`}
	for _, bp := range []*v1.Blueprint{root, line} {
		if err := st.UpsertBlueprint(ctx, sess, bp); err != nil {
			t.Fatal(err)
		}
	}
	wi := &v1.WorkItem{TenantId: tid, RequesterPseudonymId: actor, Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, Title: "Test order", BlueprintId: root.Id, LifecycleState: "OPEN", OrderItems: []*v1.ServiceOrderItem{
		{ItemCode: "primary", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, BlueprintId: root.Id, ItemState: "ACKNOWLEDGED"},
		{ItemCode: "service", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, BlueprintId: line.Id, ItemState: "ACKNOWLEDGED", ServiceCharacteristicsJson: `{"name":"example"}`},
	}}
	pins := blueprint.Pins{root.Id: blueprint.Capture(root, nil)}
	in := CreateWorkItemAtomicInput{WorkItem: wi, Pins: pins}
	if _, _, err := st.CreateWorkItemAtomic(ctx, sess, in); !errors.Is(err, blueprint.ErrMissingPin) {
		t.Fatalf("missing line rules: %v", err)
	}
	pins[line.Id] = blueprint.Capture(line, &v1.TenantBlueprintOverride{Id: id.NewV7(), OverrideVersion: 4, Enabled: true, CelGuardExtensions: &v1.BlueprintCelRules{TransitionGuardExpr: "false"}})
	first, _, err := st.CreateWorkItemAtomic(ctx, sess, in)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := st.GetWorkItemPin(ctx, sess, tid, first.Id); err != nil || stored != pins[root.Id] {
		t.Fatalf("root pin %v %v", stored, err)
	}
	var raw []byte
	var major, minor, ov int32
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT blueprint_major_version,blueprint_minor_version,tenant_override_version,pinned_effective_schema
   FROM public.service_order_items WHERE tenant_id=$1 AND order_work_item_id=$2 AND item_code='service'`, tid, first.Id).Scan(&major, &minor, &ov, &raw)
	}); err != nil {
		t.Fatal(err)
	}
	var stored blueprint.Pin
	if err := json.Unmarshal(raw, &stored); err != nil || stored != pins[line.Id] || major != 3 || minor != 2 || ov != 4 {
		t.Fatalf("line rules %v v%d.%d override=%d err=%v", stored, major, minor, ov, err)
	}

	if _, err := st.GetWorkItemPin(ctx, sess, tid, id.NewV7()); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing work item lookup: %v", err)
	}
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.work_items SET pinned_effective_schema=jsonb_set(pinned_effective_schema,'{base_transition_guard}','null') WHERE tenant_id=$1 AND id=$2`, tid, first.Id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetWorkItemPin(ctx, sess, tid, first.Id); !errors.Is(err, blueprint.ErrMissingPin) {
		t.Fatalf("accepted corrupt snapshot: %v", err)
	}
}
