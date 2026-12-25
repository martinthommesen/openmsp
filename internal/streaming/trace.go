package streaming

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nats-io/nats.go"
)

// WatchTrace listens only for new publications on the WAL subject. The
// consumer reads committed frames in step order from PostgreSQL, so duplicate
// wakeups may coalesce and no per-viewer durable consumer is needed.
func (b *NATSStreamBus) WatchTrace(ctx context.Context, tenant, run string) (<-chan struct{}, func(), error) {
	wake := make(chan struct{}, 1)
	sub, err := b.Conn.Subscribe("openmsp."+tenant+".agent_traces", func(msg *nats.Msg) {
		var ev RelayedWALEvent
		if json.Unmarshal(msg.Data, &ev) != nil || ev.TenantID != tenant || ev.EntityID != run {
			return
		}
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return nil, nil, err
	}
	release := func() { _ = sub.Unsubscribe() }
	// Confirm the subscription before the reader takes its next snapshot.
	ready, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := b.Conn.FlushWithContext(ready); err != nil {
		release()
		return nil, nil, err
	}
	return wake, release, nil
}
