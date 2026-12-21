package streaming

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

const (
	DefaultLeaseHardFenceWindow = 3500 * time.Millisecond // Strictly < 5s NATS KV TTL
	DefaultLeaseUpdateTimeout   = 900 * time.Millisecond
)

// RunWithKVLeaderLease runs `leaderFn(leaseCtx)` only while this instance holds
// the exclusive NATS JetStream KeyValue lease `leaseKey` inside `kv` (configured with
// a 5s TTL bucket). It enforces BOTH a bounded per-call `kv.Update` timeout (900ms)
// AND a hard local step-down timer (`lastConfirmedStart + 3.5s < 5s TTL`) so a paused
// or network-partitioned pod self-fences BEFORE another pod can acquire the expired key.
func RunWithKVLeaderLease(
	ctx context.Context,
	kv jetstream.KeyValue,
	leaseKey string,
	holderID string,
	renewInterval time.Duration,
	retryInterval time.Duration,
	leaderFn func(leaseCtx context.Context) error,
) error {
	return runWithKVLeaderLeaseConfig(
		ctx,
		kv,
		leaseKey,
		holderID,
		renewInterval,
		retryInterval,
		DefaultLeaseHardFenceWindow,
		DefaultLeaseUpdateTimeout,
		leaderFn,
	)
}

func runWithKVLeaderLeaseConfig(
	ctx context.Context,
	kv jetstream.KeyValue,
	leaseKey string,
	holderID string,
	renewInterval time.Duration,
	retryInterval time.Duration,
	hardFenceWindow time.Duration,
	updateTimeout time.Duration,
	leaderFn func(leaseCtx context.Context) error,
) error {
	if renewInterval <= 0 {
		renewInterval = 1200 * time.Millisecond
	}
	if retryInterval <= 0 {
		retryInterval = 500 * time.Millisecond
	}
	if hardFenceWindow <= 0 {
		hardFenceWindow = DefaultLeaseHardFenceWindow
	}
	if updateTimeout <= 0 {
		updateTimeout = DefaultLeaseUpdateTimeout
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		acquireStart := time.Now()
		cCtx, cCancel := context.WithTimeout(ctx, updateTimeout)
		rev, err := kv.Create(cCtx, leaseKey, []byte(holderID))
		cCancel()
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryInterval):
				continue
			}
		}

		leaseCtx, cancelLease := context.WithCancel(ctx)
		doneCh := make(chan error, 1)
		var leaseLost atomic.Bool

		// Background CAS lease heartbeat + local hard-deadline fencing loop
		go func(initialRev uint64, initialStart time.Time) {
			curRev := initialRev
			fenceTimer := time.NewTimer(time.Until(initialStart.Add(hardFenceWindow)))
			defer fenceTimer.Stop()
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()

			stepDown := func(reason string, cause error) {
				if leaseLost.CompareAndSwap(false, true) {
					slog.Default().Warn("kv_leader_lease_fenced_step_down",
						"lease_key", leaseKey,
						"holder_id", holderID,
						"reason", reason,
						"error", cause,
					)
				}
				cancelLease()
			}

			for {
				select {
				case <-leaseCtx.Done():
					return
				case <-fenceTimer.C:
					stepDown("local_hard_fence_deadline_exceeded", errors.New("lease renewal exceeded hard fence window"))
					return
				case <-ticker.C:
					callStart := time.Now()
					if !callStart.Before(initialStart) && time.Until(callStart.Add(0)) > 0 {
						// no-op monotonic guard
					}
					uCtx, uCancel := context.WithTimeout(leaseCtx, updateTimeout)
					nextRev, uErr := kv.Update(uCtx, leaseKey, []byte(holderID), curRev)
					uCancel()
					if uErr != nil {
						stepDown("kv_cas_update_failed", uErr)
						return
					}
					curRev = nextRev
					// Anchor next hard fence deadline to `callStart` (BEFORE the network roundtrip)
					// so network latency can never stretch our local lease beyond the 5s server TTL!
					nextWindow := time.Until(callStart.Add(hardFenceWindow))
					if nextWindow <= 0 {
						stepDown("renewal_roundtrip_exceeded_fence_window", nil)
						return
					}
					if !fenceTimer.Stop() {
						select {
						case <-fenceTimer.C:
						default:
						}
					}
					fenceTimer.Reset(nextWindow)
				}
			}
		}(rev, acquireStart)

		go func() {
			doneCh <- leaderFn(leaseCtx)
		}()

		runErr := <-doneCh
		cancelLease()

		// Best-effort immediate release on clean shutdown (only if we still own the revision)
		if !leaseLost.Load() {
			releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			if entry, gErr := kv.Get(releaseCtx, leaseKey); gErr == nil && string(entry.Value()) == holderID {
				_ = kv.Delete(releaseCtx, leaseKey, jetstream.LastRevision(entry.Revision()))
			}
			releaseCancel()
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}
		if leaseLost.Load() || (runErr != nil && !errors.Is(runErr, context.Canceled)) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryInterval):
			}
		}
	}
}
