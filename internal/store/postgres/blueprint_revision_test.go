package postgres

import (
	"errors"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestConcurrentBlueprintPublicationPreservesWinner(t *testing.T) {
	st, provider, _, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	key := "product-" + id.NewV7()
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, title := range []string{"First", "Second"} {
		go func() {
			<-start
			results <- st.UpsertBlueprint(ctx, sess, &v1.Blueprint{ProviderId: provider, Key: key, Title: title, JsonSchema: `{"type":"object","properties":{}}`, CelRules: &v1.BlueprintCelRules{TransitionGuardExpr: "true"}})
		}()
	}
	close(start)
	success, conflicts := 0, 0
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			success++
		case errors.Is(err, blueprint.ErrRevisionConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("accepted %d, conflicts %d", success, conflicts)
	}
	stored, err := st.GetBlueprintByVersion(ctx, sess, provider, "", key, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	retry := proto.Clone(stored).(*v1.Blueprint)
	retry.JsonSchema = `{"properties": {}, "type": "object"}`
	retry.UiFormLayoutJson = ""
	retry.CelRules.TransitionGuardExpr = " true "
	if err := st.UpsertBlueprint(ctx, sess, retry); err != nil {
		t.Fatal(err)
	}
	retry.CelRules.TransitionGuardExpr = "false"
	if err := st.UpsertBlueprint(ctx, sess, retry); !errors.Is(err, blueprint.ErrRevisionConflict) {
		t.Fatalf("accepted guard rewrite: %v", err)
	}
	unchanged, err := st.GetBlueprint(ctx, sess, stored.Id)
	if err != nil || !proto.Equal(unchanged, stored) {
		t.Fatalf("publication changed: %v, %v", unchanged, err)
	}
}
