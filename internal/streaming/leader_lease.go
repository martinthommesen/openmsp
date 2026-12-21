package streaming

import (
	"context"
	"errors"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// RunWithKVLeaderLease runs `leaderFn(leaseCtx)` only while this instance holds
// the exclusive NATS JetStream KeyValue lease `leaseKey` inside `kv` (configured with
// a 5s TTL bucket). If renewal fails (network partition or loss of quorum), `leaseCtx`
// is cancelled immediately so the active worker steps down without split-brain.
func RunWithKVLeaderLease(
	ctx context.Context,
	kv jetstream.KeyValue,
	leaseKey string,
	holderID string,
	renewInterval time.Duration,
	retryInterval time.Duration,
	leaderFn func(leaseCtx context.Context) error,
) error {
	if renewInterval <= 0 {
		renewInterval = 1500 * time.Millisecond
	}
	if retryInterval <= 0 {
		retryInterval = 500 * time.Millisecond
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		rev, err := kv.Create(ctx, leaseKey, []byte(holderID))
		if err != nil {
			// Another pod currently holds the active lease; wait for retryInterval or cancellation.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryInterval):
				continue
			}
		}

		leaseCtx, cancelLease := context.WithCancel(ctx)
		doneCh := make(chan error, 1)

		// Background CAS lease heartbeat loop
		go func(initialRev uint64) {
			curRev := initialRev
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()
			for {
				select {
				case <-leaseCtx.Done():
					return
				case <-ticker.C:
					nextRev, uErr := kv.Update(leaseCtx, leaseKey, []byte(holderID), curRev)
					if uErr != nil {
						cancelLease()
						return
					}
					curRev = nextRev
				}
			}
		}(rev)

		go func() {
			doneCh <- leaderFn(leaseCtx)
		}()

		runErr := <-doneCh
		cancelLease()

		// Best-effort immediate release if we are shutting down cleanly so a standby pod takes over in <50ms.
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		if entry, gErr := kv.Get(releaseCtx, leaseKey); gErr == nil && string(entry.Value()) == holderID {
			_ = kv.Delete(releaseCtx, leaseKey, jetstream.LastRevision(entry.Revision()))
		}
		releaseCancel()

		if ctx.Err() != nil {
			return ctx.Err()
		}
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryInterval):
			}
		}
	}
}
