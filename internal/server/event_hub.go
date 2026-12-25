package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/schemas/webhooks"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func isSupportedHubTMFAPICode(code string) bool {
	code = strings.ToLower(strings.TrimSpace(code))
	spec, ok := allowedOpenAPISpecs[code]
	return ok && strings.EqualFold(code, spec.Code)
}

func (s *ControlPlaneServer) RegisterHubSubscription(ctx context.Context, req *connect.Request[v1.RegisterHubSubscriptionRequest]) (*connect.Response[v1.RegisterHubSubscriptionResponse], error) {
	scope, err := s.State.adminCommandScope(ctx, req.Header(), req.Msg.TenantId, req.Msg.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return s.registerHubSubscription(ctx, scope, req.Msg)
}

func (s *ControlPlaneServer) registerHubSubscription(ctx context.Context, scope tenantScope, input *v1.RegisterHubSubscriptionRequest) (*connect.Response[v1.RegisterHubSubscriptionResponse], error) {
	caller, tenantID, sess := scope.caller, scope.tenant, scope.session
	tmfCode := strings.ToUpper(strings.TrimSpace(input.TmfApiCode))
	if !webhooks.Publishes(tmfCode) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported tmf_api_code %q", input.TmfApiCode))
	}
	if _, err := hub.ParseFilter(tmfCode, input.QueryFilter); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	signingRef := strings.TrimSpace(input.HmacSecretRefUri)
	if signingRef != "" && !validTenantSecretRef(tenantID, signingRef) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("webhook signing key must reference a secret under openbao://tenants/"+tenantID+"/"))
	}
	isProd := s.State.Config.Profile == "production-ha"
	if vErr := ValidateHubCallbackURLAtRegistration(input.CallbackUrl, isProd && !s.State.AllowLoopbackWebhooksForTest, !s.State.AllowLoopbackWebhooksForTest); vErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceRegisterHubSubscriptionProcedure, input.IdempotencyKey, input, func(ctx context.Context) (*v1.RegisterHubSubscriptionResponse, error) {
		createdSeq, seqErr := s.State.webhookStartSequence(ctx)
		if seqErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, seqErr)
		}
		sub := &v1.HubSubscription{
			Id:          id.NewV7(),
			TenantId:    tenantID,
			TmfApiCode:  tmfCode,
			CallbackUrl: strings.TrimSpace(input.CallbackUrl),
			QueryFilter: input.QueryFilter,
			Active:      true,
			CreatedAt:   timestamppb.Now(),
		}
		// Callback paths and query strings can contain receiver credentials.
		destination, err := url.Parse(sub.CallbackUrl)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid callback URL"))
		}
		auditFields := map[string]any{"tmf_api": tmfCode, "callback_host": destination.Host}
		if s.State.PGStore != nil {
			stored, uErr := s.State.PGStore.UpsertHubSubscription(ctx, sess, sub, signingRef, createdSeq)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "hub.subscribed", "openmsp://hub/"+stored.Id, auditFields)
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.RegisterHubSubscriptionResponse{Subscription: stored, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if s.State.hubSubscriptions == nil {
			s.State.hubSubscriptions = make(map[string]*v1.HubSubscription)
		}
		s.State.hubSubscriptions[sub.Id] = sub
		if s.State.hubSubCreatedSeq == nil {
			s.State.hubSubCreatedSeq = make(map[string]uint64)
		}
		if s.State.hubSubLastDispatchedSeq == nil {
			s.State.hubSubLastDispatchedSeq = make(map[string]uint64)
		}
		s.State.hubSubCreatedSeq[sub.Id] = createdSeq
		s.State.hubSubLastDispatchedSeq[sub.Id] = createdSeq
		if signingRef != "" {
			if s.State.hubSecretRefs == nil {
				s.State.hubSecretRefs = make(map[string]string)
			}
			s.State.hubSecretRefs[sub.Id] = signingRef
		}
		seal := s.State.appendAuditLocked(sub.TenantId, caller, "hub.subscribed", "openmsp://hub/"+sub.Id, auditFields)
		return &v1.RegisterHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetHubSubscription(ctx context.Context, req *connect.Request[v1.GetHubSubscriptionRequest]) (*connect.Response[v1.GetHubSubscriptionResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.tenantScope(ctx, req.Header(), m.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	key, err := requiredUUID(m.SubscriptionId, "subscription_id")
	if err != nil {
		return nil, err
	}
	var item *v1.HubSubscription
	if db := st.PGStore; db != nil {
		item, err = db.GetHubSubscription(ctx, scope.session, scope.tenant, key)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		st.mu.RLock()
		defer st.mu.RUnlock()
		current := st.hubSubscriptions[key]
		if current == nil || current.TenantId != scope.tenant {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		item = proto.CloneOf(current)
	}
	return connect.NewResponse(&v1.GetHubSubscriptionResponse{Subscription: item}), nil
}

func (s *ControlPlaneServer) UnregisterHubSubscription(ctx context.Context, req *connect.Request[v1.UnregisterHubSubscriptionRequest]) (*connect.Response[v1.UnregisterHubSubscriptionResponse], error) {
	scope, err := s.State.adminCommandScope(ctx, req.Header(), req.Msg.TenantId, req.Msg.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return s.unregisterHubSubscription(ctx, scope, req.Msg)
}

func (s *ControlPlaneServer) unregisterHubSubscription(ctx context.Context, scope tenantScope, input *v1.UnregisterHubSubscriptionRequest) (*connect.Response[v1.UnregisterHubSubscriptionResponse], error) {
	caller, tenantID, sess := scope.caller, scope.tenant, scope.session
	subscriptionID, err := requiredUUID(input.SubscriptionId, "subscription_id")
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceUnregisterHubSubscriptionProcedure, input.IdempotencyKey, input, func(ctx context.Context) (*v1.UnregisterHubSubscriptionResponse, error) {
		if s.State.PGStore != nil {
			api, err := s.State.PGStore.DeleteHubSubscription(ctx, sess, tenantID, subscriptionID)
			if err != nil {
				return nil, err
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "hub.unsubscribed", "openmsp://hub/"+subscriptionID, map[string]any{"id": subscriptionID, "tmf_api": api})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		sub, ok := s.State.hubSubscriptions[subscriptionID]
		if !ok || sub.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		delete(s.State.hubSubscriptions, subscriptionID)
		delete(s.State.hubSecretRefs, subscriptionID)
		delete(s.State.webhookDeliveries, subscriptionID)
		s.State.memWebhookQueue = slices.DeleteFunc(s.State.memWebhookQueue, func(p *memQueuedWebhook) bool { return p.Record.SubscriptionId == subscriptionID })
		delete(s.State.hubSubCreatedSeq, subscriptionID)
		delete(s.State.hubSubLastDispatchedSeq, subscriptionID)
		seal := s.State.appendAuditLocked(tenantID, caller, "hub.unsubscribed", "openmsp://hub/"+subscriptionID, map[string]any{"id": subscriptionID, "tmf_api": sub.TmfApiCode})
		return &v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListHubSubscriptions(ctx context.Context, req *connect.Request[v1.ListHubSubscriptionsRequest]) (*connect.Response[v1.ListHubSubscriptionsResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.tenantScope(ctx, req.Header(), m.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	code := strings.ToUpper(strings.TrimSpace(m.TmfApiCode))
	if code != "" && !isSupportedHubTMFAPICode(code) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported TMF API code"))
	}
	w, err := eventWindow(m.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var items []*v1.HubSubscription
	var total int64
	if db := st.PGStore; db != nil {
		items, total, err = db.ListHubSubscriptions(ctx, scope.session, scope.tenant, code, w)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		st.mu.RLock()
		for _, item := range st.hubSubscriptions {
			if item.TenantId == scope.tenant && (code == "" || item.TmfApiCode == code) {
				items = append(items, item)
			}
		}
		items, total = memoryEvents(items, w, (*v1.HubSubscription).GetCreatedAt)
		st.mu.RUnlock()
	}
	items, page := eventPage(items, w, total, (*v1.HubSubscription).GetCreatedAt)
	return connect.NewResponse(&v1.ListHubSubscriptionsResponse{Subscriptions: items, Page: page}), nil
}

func deliveryCursor(subscriptionID, status string, before int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(subscriptionID + ":" + status + ":" + strconv.FormatInt(before, 10)))
}

func deliveryWindow(req *v1.ListWebhookDeliveriesRequest, subscriptionID string) (postgres.DeliveryWindow, error) {
	page := req.Page
	limit := page.GetPageSize()
	if limit == 0 {
		limit = 50
	}
	window := postgres.DeliveryWindow{BeforeID: math.MaxInt64, Limit: int(min(limit, 500)) + 1, IncludeTotal: page.GetIncludeTotalCount()}
	if limit < 1 || page.GetOffset() != 0 {
		return window, errors.New("use a positive page size and the returned page token for delivery history")
	}
	switch req.Status {
	case "", "pending", "delivered", "dead_letter":
	default:
		return window, errors.New("status must be pending, delivered or dead_letter")
	}
	if token := page.GetPageToken(); token != "" {
		buf, err := base64.RawURLEncoding.DecodeString(token)
		tail, match := strings.CutPrefix(string(buf), subscriptionID+":"+req.Status+":")
		n, parseErr := strconv.ParseInt(tail, 10, 64)
		if err != nil || !match || parseErr != nil || n <= 0 {
			return window, errors.New("invalid page token for this subscription and status")
		}
		window.BeforeID = n
	}
	return window, nil
}

func (s *ControlPlaneServer) ListWebhookDeliveries(ctx context.Context, req *connect.Request[v1.ListWebhookDeliveriesRequest]) (*connect.Response[v1.ListWebhookDeliveriesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	tenantID, sess := scope.tenant, scope.session
	subscriptionID, err := requiredUUID(req.Msg.SubscriptionId, "subscription_id")
	if err != nil {
		return nil, err
	}
	window, err := deliveryWindow(req.Msg, subscriptionID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	page := &v1.PageResponse{}
	var recs []*v1.WebhookDeliveryRecord
	if db := s.State.PGStore; db != nil {
		if _, err := db.GetHubSubscription(ctx, sess, tenantID, subscriptionID); err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		recs, page.TotalCount, err = db.ListWebhookDeliveries(ctx, sess, tenantID, subscriptionID, req.Msg.Status, window)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		if sub := s.State.hubSubscriptions[subscriptionID]; sub == nil || sub.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		rows := s.State.webhookDeliveries[subscriptionID]
		for i := len(rows) - 1; i >= 0; i-- {
			r := rows[i]
			if r == nil || req.Msg.Status != "" && req.Msg.Status != r.Status {
				continue
			}
			if window.IncludeTotal {
				page.TotalCount++
			}
			if r.Id < window.BeforeID && len(recs) < window.Limit {
				recs = append(recs, proto.Clone(r).(*v1.WebhookDeliveryRecord))
			}
			if !window.IncludeTotal && len(recs) == window.Limit {
				break
			}
		}
	}
	if len(recs) == window.Limit {
		recs = recs[:window.Limit-1]
		page.NextPageToken = deliveryCursor(subscriptionID, req.Msg.Status, recs[len(recs)-1].Id)
	}
	return connect.NewResponse(&v1.ListWebhookDeliveriesResponse{Deliveries: recs, Page: page}), nil
}

func (s *ControlPlaneServer) ReplayDeadLetterDeliveries(ctx context.Context, req *connect.Request[v1.ReplayDeadLetterDeliveriesRequest]) (*connect.Response[v1.ReplayDeadLetterDeliveriesResponse], error) {
	scope, err := s.State.adminCommandScope(ctx, req.Header(), req.Msg.TenantId, req.Msg.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	caller, tenantID, sess := scope.caller, scope.tenant, scope.session
	subscriptionID, err := requiredUUID(req.Msg.SubscriptionId, "subscription_id")
	if err != nil {
		return nil, err
	}
	res, err := runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceReplayDeadLetterDeliveriesProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.ReplayDeadLetterDeliveriesResponse, error) {
		if s.State.PGStore != nil {
			if _, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, subscriptionID); gErr != nil {
				return nil, gErr
			}
			cnt, rErr := s.State.PGStore.ReplayDeadLetterDeliveries(ctx, sess, tenantID, subscriptionID)
			if rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, rErr)
			}
			return &v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: cnt}, nil
		}
		s.State.mu.Lock()
		sub, ok := s.State.hubSubscriptions[subscriptionID]
		if !ok || sub.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		count := int32(0)
		for _, rec := range s.State.webhookDeliveries[subscriptionID] {
			if strings.EqualFold(rec.Status, "dead_letter") {
				rec.Status = "pending"
				rec.AttemptCount = 0
				rec.LastHttpStatus = 0
				rec.NextAttemptAt = timestamppb.Now()
				count++
			}
		}
		s.State.mu.Unlock()
		return &v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: count}, nil
	})
	if err != nil || res.Msg.RequeuedCount == 0 {
		return res, err
	}
	// A replay commits its queue changes and response first. Parallel HTTP
	// completions must each acquire a separate database transaction.
	if _, _, err := s.State.processPendingWebhooksScopedAt(ctx, tenantID, subscriptionID, time.Now().UTC()); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("deliveries requeued, retry with the same key: %w", err))
	}
	return res, nil
}
