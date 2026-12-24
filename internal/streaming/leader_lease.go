package streaming

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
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

	baseHolder := strings.TrimSpace(holderID)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		// Ensure every acquisition has a non-empty full 36-char UUIDv7 identity when
		// no caller-provided holder token is supplied (`D10`).
		acquiredHolder := baseHolder
		if acquiredHolder == "" {
			acquiredHolder = id.NewV7()
		}

		acquireStart := time.Now()
		cCtx, cCancel := context.WithTimeout(ctx, updateTimeout)
		rev, err := kv.Create(cCtx, leaseKey, []byte(acquiredHolder))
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
		hbDone := make(chan struct{})
		var leaseLost atomic.Bool
		var lastRevision atomic.Uint64
		lastRevision.Store(rev)

		// Background CAS lease heartbeat + local hard-deadline fencing loop
		go func(initialRev uint64, initialStart time.Time) {
			defer close(hbDone)
			curRev := initialRev
			fenceTimer := time.NewTimer(time.Until(initialStart.Add(hardFenceWindow)))
			defer fenceTimer.Stop()
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()

			stepDown := func(reason string, cause error) {
				if leaseLost.CompareAndSwap(false, true) {
					slog.Default().Warn("kv_leader_lease_fenced_step_down",
						"lease_key", leaseKey,
						"holder_id", acquiredHolder,
						"last_revision", lastRevision.Load(),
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
					nextRev, uErr := kv.Update(uCtx, leaseKey, []byte(acquiredHolder), curRev)
					uCancel()
					if uErr != nil {
						stepDown("kv_cas_update_failed", uErr)
						return
					}
					curRev = nextRev
					lastRevision.Store(nextRev)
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

		// Wait for the heartbeat loop to stop so `lastRevision` and `leaseLost` are
		// settled before deciding whether we still own the exact revision to delete.
		hbStopped := false
		select {
		case <-hbDone:
			hbStopped = true
		case <-time.After(updateTimeout + 100*time.Millisecond):
		}

		// Best-effort immediate release on clean shutdown ONLY if we still hold our
		// exact last confirmed revision AND holder value (`D10`). Even if a delayed
		// callback finishes after TTL expiry and a successor re-acquires with the same
		// holder prefix, `entry.Revision() != lastRev` guarantees we NEVER delete the
		// successor's lease.
		if hbStopped && !leaseLost.Load() {
			lastRev := lastRevision.Load()
			releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			if entry, gErr := kv.Get(releaseCtx, leaseKey); gErr == nil &&
				entry != nil &&
				entry.Revision() == lastRev &&
				string(entry.Value()) == acquiredHolder {
				_ = kv.Delete(releaseCtx, leaseKey, jetstream.LastRevision(lastRev))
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
