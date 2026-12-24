package server

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Each batch starts immediately. Claiming a backlog in advance could leave
// work waiting for an HTTP slot longer than its 30-second lease.
const webhookParallelism = 4

type webhookClaim struct {
	postgres.ClaimedWebhookDelivery
	memory *memQueuedWebhook
}

func (s *State) claimWebhooks(ctx context.Context, sess postgres.SessionContext, subscriptionID string, cutoff time.Time) ([]webhookClaim, error) {
	tenant := sess.WriteTenantID
	if s.PGStore != nil {
		rows, err := s.PGStore.ClaimPendingWebhookDeliveries(ctx, sess, tenant, subscriptionID, cutoff, webhookParallelism)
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
		if (tenant != "" && tenant != item.TenantID) || (subscriptionID != "" && subscriptionID != r.SubscriptionId) {
			continue
		}
		sub := s.hubSubscriptions[r.SubscriptionId]
		if !sub.GetActive() || sub.TenantId != item.TenantID || r.Status != "pending" || r.NextAttemptAt.AsTime().After(cutoff) {
			continue
		}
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
		if len(claims) == webhookParallelism {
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

func (s *State) ProcessPendingWebhooksAt(ctx context.Context, now time.Time) (int, int, error) {
	return s.processPendingWebhooksScopedAt(ctx, "", "", now)
}

func (s *State) processPendingWebhooksScopedAt(ctx context.Context, tenant, subscription string, now time.Time) (attempted, delivered int, err error) {
	// Fix eligibility at the start of the pass. Advance delivery timestamps
	// and retry delays as earlier batches consume their HTTP deadlines.
	started := time.Now()
	now = now.UTC()
	tenants := []string{tenant}
	if s.PGStore != nil {
		if tenant == "" {
			s.drainWebhookTriggerChannelToPostgres(ctx)
			provider, _ := s.ProviderIDs()
			tenants, err = s.PGStore.ListActiveTenantIDsForBackgroundOps(ctx, provider)
			if err != nil {
				return 0, 0, err
			}
		}
	} else if tenant == "" {
		s.mu.Lock()
		s.drainPendingWebhookTriggersToMemoryLocked(now)
		s.mu.Unlock()
	}
	for _, tid := range tenants {
		provider, _ := s.ProviderIDs()
		sess := postgres.SessionContext{ProviderID: provider, ScopeMode: "system_projector", AuthorizedTenantIDs: []string{tid}, WriteTenantID: tid}
		for n := 0; n < 16; n += webhookParallelism {
			if ctx.Err() != nil {
				return attempted, delivered, errors.Join(err, ctx.Err())
			}
			batch, claimErr := s.claimWebhooks(ctx, sess, subscription, now)
			if claimErr != nil {
				err = errors.Join(err, claimErr)
				break
			}
			var wg sync.WaitGroup
			var mu sync.Mutex
			attempted += len(batch)
			for _, c := range batch {
				wg.Go(func() {
					ok, e := s.dispatchWebhook(ctx, sess, c, now.Add(time.Since(started)))
					mu.Lock()
					defer mu.Unlock()
					if e != nil {
						err = errors.Join(err, e)
					}
					if ok {
						delivered++
					}
				})
			}
			wg.Wait()
			if len(batch) < webhookParallelism {
				break
			}
		}
	}
	return
}
