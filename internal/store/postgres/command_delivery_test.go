package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestDeliveryRecoveryPreservesOrderAndCompletedRequests(t *testing.T) {
	db, provider, tenant, actor, sess := openHardeningTestStore(t)
	ctx := t.Context()
	cmd := Command{TenantID: tenant, ActorID: actor, Method: "membership", Key: "one", RequestSHA256: "first"}
	failure := errors.New("temporarily unavailable")
	execute := func(end error) (CommandResult, error) {
		return db.ExecuteCommand(ctx, sess, cmd, func(ctx context.Context) (proto.Message, error) {
			for _, action := range []string{"first", "second"} {
				ready, err := db.QueueDelivery(ctx, tenant, TenantOrder, []byte(`{"action":"`+action+`"}`))
				if err != nil {
					return nil, err
				}
				if ready != "" {
					return nil, errors.New("uncommitted delivery visible")
				}
			}
			return &v1.Tenant{Id: tenant}, end
		}, &v1.Tenant{})
	}
	if _, err := execute(failure); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := db.RecoverDeliveries(ctx, provider, func(_ context.Context, tid string, raw []byte) error {
		if tid == tenant {
			t.Errorf("delivered rolled back request: %s", raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	first, err := execute(nil)
	if err != nil || first.Replayed || first.DeliveryID == "" {
		t.Fatalf("first command: %+v %v", first, err)
	}
	foreign := id.NewV7()
	reject := func(_ context.Context, tid string, raw []byte) error {
		return errors.New("another provider claimed this delivery")
	}
	if err := db.RecoverDeliveries(ctx, foreign, reject); err != nil {
		t.Fatal(err)
	}
	if err := db.DeliverCommand(ctx, foreign, first.DeliveryID, reject); err != nil {
		t.Fatal(err)
	}
	if err := db.RecoverDeliveries(ctx, "", reject); err == nil {
		t.Fatal("missing provider accepted")
	}
	var mu sync.Mutex
	var calls []string
	handler := func(_ context.Context, tid string, raw []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if tid != tenant {
			return errors.New("wrong tenant")
		}
		var d struct{ Action string }
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		calls = append(calls, d.Action)
		if len(calls) == 2 {
			return failure
		}
		return nil
	}
	if err := db.DeliverCommand(ctx, provider, first.DeliveryID, handler); !errors.Is(err, failure) {
		t.Fatalf("expected provider interruption: %v", err)
	}
	page, err := db.QueueDelivery(ctx, tenant, Independent, []byte(`{"action":"page"}`))
	if err != nil {
		t.Fatal(err)
	}
	pages := 0
	if err := db.DeliverCommand(ctx, provider, page, func(_ context.Context, tid string, raw []byte) error {
		pages++
		var queued struct{ Action string }
		if err := json.Unmarshal(raw, &queued); err != nil {
			return err
		}
		if queued.Action != "page" || tid != tenant {
			return errors.New("independent page included a stalled provider operation")
		}
		return nil
	}); err != nil || pages != 1 {
		t.Fatalf("unrelated outage blocked paging: %d %v", pages, err)
	}
	replay, err := execute(failure)
	if err != nil || !replay.Replayed || replay.DeliveryID != first.DeliveryID {
		t.Fatalf("replay: %+v %v", replay, err)
	}
	later, err := db.QueueDelivery(ctx, tenant, TenantOrder, []byte(`{"action":"third"}`))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, op := range []string{later, replay.DeliveryID} {
		wg.Go(func() {
			if err := db.DeliverCommand(ctx, provider, op, handler); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := db.RecoverDeliveries(ctx, provider, handler); err != nil {
		t.Fatal(err)
	}
	want := []string{"first", "second", "second", "third"}
	if len(calls) != len(want) {
		t.Fatalf("calls %v", calls)
	}
	for i, call := range calls {
		if call != want[i] {
			t.Fatalf("calls %v", calls)
		}
	}
}
