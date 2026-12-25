package server

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type webhookClaim struct {
	postgres.ClaimedWebhookDelivery
	memory *memQueuedWebhook
}

func (s *State) dueWebhookLocked(item *memQueuedWebhook, cutoff time.Time) bool {
	r := item.Record
	sub := s.hubSubscriptions[r.SubscriptionId]
	return r.Status == "pending" && !r.NextAttemptAt.AsTime().After(cutoff) && sub.GetActive() && sub.TenantId == item.TenantID
}

func (s *State) dueWebhookTenants(ctx context.Context, cutoff time.Time) ([]string, error) {
	if s.PGStore != nil {
		provider, _ := s.ProviderIDs()
		return s.PGStore.ListTenantsWithDueWebhooks(ctx, provider, cutoff)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	due := map[string]bool{}
	for _, item := range s.memWebhookQueue {
		if s.dueWebhookLocked(item, cutoff) {
			due[item.TenantID] = true
		}
	}
	return slices.Collect(maps.Keys(due)), nil
}

func (s *State) claimWebhooks(ctx context.Context, sess postgres.SessionContext, subscriptionID string, cutoff time.Time, limit int) ([]webhookClaim, error) {
	tenant := sess.WriteTenantID
	if s.PGStore != nil {
		rows, err := s.PGStore.ClaimPendingWebhookDeliveries(ctx, sess, tenant, subscriptionID, cutoff, limit)
		if err != nil {
			return nil, err
		}
		claims := make([]webhookClaim, len(rows))
		for i, row := range rows {
			claims[i].ClaimedWebhookDelivery = row
		}
		return claims, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var claims []webhookClaim
	for _, item := range s.memWebhookQueue {
		r := item.Record
		if tenant != item.TenantID || (subscriptionID != "" && subscriptionID != r.SubscriptionId) {
			continue
		}
		if !s.dueWebhookLocked(item, cutoff) {
			continue
		}
		sub := s.hubSubscriptions[r.SubscriptionId]
		leaseStart := time.Now().UTC()
		if cutoff.After(leaseStart) {
			leaseStart = cutoff
		}
		r.NextAttemptAt = timestamppb.New(leaseStart.Add(30 * time.Second))
		item.ClaimID = id.NewV7()
		claims = append(claims, webhookClaim{memory: item, ClaimedWebhookDelivery: postgres.ClaimedWebhookDelivery{
			ClaimID: item.ClaimID, QueuedAt: item.QueuedAt, DeliveryID: r.Id, TenantID: item.TenantID, SubscriptionID: r.SubscriptionId,
			CallbackURL: sub.CallbackUrl, TMFAPICode: sub.TmfApiCode, HMACSecretRefURI: s.hubSecretRefs[r.SubscriptionId],
			JetStreamSeq: r.JetstreamSeq, AttemptCount: r.AttemptCount, CEType: item.CEType, EventPayloadJSON: item.EventPayloadJSON,
		}})
		if len(claims) == limit {
			break
		}
	}
	return claims, nil
}

func (s *State) completeWebhook(ctx context.Context, sess postgres.SessionContext, c webhookClaim, r postgres.WebhookAttemptResult) (bool, error) {
	if s.PGStore != nil {
		complete, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return s.PGStore.CompleteWebhookDeliveryAttempt(complete, sess, c.ClaimedWebhookDelivery, r)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	item := c.memory
	if item.ClaimID != c.ClaimID || s.hubSubscriptions[c.SubscriptionID] == nil {
		return false, nil
	}
	item.ClaimID = ""
	item.Record.AttemptCount = r.AttemptCount
	item.Record.LastHttpStatus = int32(r.HTTPStatus)
	item.Record.NextAttemptAt = timestamppb.New(r.NextAttemptAt)
	item.Record.Status = r.Status
	if r.Status == "delivered" {
		s.memWebhookQueue = slices.DeleteFunc(s.memWebhookQueue, func(p *memQueuedWebhook) bool { return p == item })
	}
	return true, nil
}

func (s *State) dispatchWebhook(ctx context.Context, sess postgres.SessionContext, c webhookClaim, now time.Time) (bool, error) {
	started := time.Now()
	send, cancel := context.WithTimeout(ctx, 20*time.Second)
	ok, status, reason := s.deliverSingleCloudEvent(send, c.ClaimedWebhookDelivery, now)
	cancel()
	now = now.Add(time.Since(started))
	result := postgres.WebhookAttemptResult{AttemptCount: c.AttemptCount + 1, HTTPStatus: status, Error: reason, NextAttemptAt: now}
	switch {
	case ok:
		result.Status = "delivered"
	case result.AttemptCount >= MaxWebhookDeliveryAttempts:
		result.Status = "dead_letter"
	default:
		result.Status = "pending"
		result.NextAttemptAt = now.Add(webhookBackoffDuration(result.AttemptCount))
	}
	applied, err := s.completeWebhook(ctx, sess, c, result)
	return applied && ok && err == nil, err
}

func (s *State) ProcessPendingWebhooksAt(ctx context.Context, at time.Time) (int, int, error) {
	return s.processPendingWebhooksScopedAt(ctx, "", "", at)
}

func (s *State) processPendingWebhooksScopedAt(ctx context.Context, tenant, subscription string, cutoff time.Time) (int, int, error) {
	started := time.Now()
	cursor := &s.webhookCursor
	var tenants []string
	if tenant != "" {
		cursor = &tenantCursor{}
		tenants = []string{tenant}
	} else {
		var err error
		tenants, err = s.dueWebhookTenants(ctx, cutoff)
		if err != nil {
			return 0, 0, err
		}
	}
	// Fix eligibility at the start of the pass. Advance timestamps by the
	// time spent on discovery, claims and earlier HTTP requests.
	cutoff = cutoff.UTC()
	return runDeliveries(ctx, cursor, tenants, func(tenant string, slots int) (deliveryCounts, error) {
		sess := s.tenantProjector(tenant)
		var result deliveryCounts
		var deliveryErr error
		for result.attempted < 16 {
			if ctx.Err() != nil {
				return result, errors.Join(deliveryErr, ctx.Err())
			}
			batch, err := s.claimWebhooks(ctx, sess, subscription, cutoff, slots)
			if err != nil {
				return result, errors.Join(deliveryErr, err)
			}
			var wg sync.WaitGroup
			var mu sync.Mutex
			result.attempted += len(batch)
			for _, c := range batch {
				wg.Go(func() {
					ok, e := s.dispatchWebhook(ctx, sess, c, cutoff.Add(time.Since(started)))
					mu.Lock()
					defer mu.Unlock()
					if e != nil {
						deliveryErr = errors.Join(deliveryErr, e)
					}
					if ok {
						result.delivered++
					}
				})
			}
			wg.Wait()
			if len(batch) < slots {
				break
			}
		}
		return result, deliveryErr
	})
}
