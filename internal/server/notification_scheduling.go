package server

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"

	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *State) tenantProjector(tenant string) postgres.SessionContext {
	provider, _ := s.ProviderIDs()
	return postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provider, AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant}
}

// Keep a separate position per queue. A slow tenant may consume a whole tick.
// Remember where dispatch started even if none of those requests completed.
type tenantCursor struct {
	mu   sync.Mutex
	last string
}

// Each tenant gets one worker, up to four at a time. Split spare HTTP slots
// between the active workers so claims never wait behind another tenant's I/O.
// The caller owns the input slice. Results keep dispatch order.
func runTenantSweep[T any](ctx context.Context, cursor *tenantCursor, tenants []string, visit func(tenant string, slots int) (T, error)) ([]T, error) {
	if len(tenants) == 0 {
		return nil, ctx.Err()
	}
	slices.Sort(tenants)
	cursor.mu.Lock()
	start := sort.Search(len(tenants), func(i int) bool { return tenants[i] > cursor.last })
	cursor.mu.Unlock()
	results := make([]T, len(tenants))
	errs := make([]error, len(tenants))
	const parallelism = 4
	workers := min(parallelism, len(tenants))
	var wg sync.WaitGroup
	next := 0
	for range workers {
		wg.Go(func() {
			for {
				cursor.mu.Lock()
				if next == len(tenants) || ctx.Err() != nil {
					cursor.mu.Unlock()
					return
				}
				index := next
				next++
				tenant := tenants[(start+index)%len(tenants)]
				cursor.last = tenant
				cursor.mu.Unlock()
				results[index], errs[index] = visit(tenant, parallelism/workers)
			}
		})
	}
	wg.Wait()
	if next < len(tenants) {
		errs[next] = ctx.Err()
	}
	return results[:next], errors.Join(errs...)
}

type deliveryCounts struct{ attempted, delivered int }

func runDeliveries(ctx context.Context, cursor *tenantCursor, tenants []string, visit func(string, int) (deliveryCounts, error)) (int, int, error) {
	results, err := runTenantSweep(ctx, cursor, tenants, visit)
	var total deliveryCounts
	for _, r := range results {
		total.attempted += r.attempted
		total.delivered += r.delivered
	}
	return total.attempted, total.delivered, err
}
