package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func isSupportedHubTMFAPICode(code string) bool {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "TMF621", "TMF632", "TMF633", "TMF635", "TMF638", "TMF639", "TMF641", "TMF642", "TMF655", "TMF656", "TMF669":
		return true
	default:
		return false
	}
}

func (s *ControlPlaneServer) RegisterHubSubscription(ctx context.Context, req *connect.Request[v1.RegisterHubSubscriptionRequest]) (*connect.Response[v1.RegisterHubSubscriptionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	return s.registerHubSubscription(ctx, caller, req.Msg)
}

func (s *ControlPlaneServer) registerHubSubscription(ctx context.Context, caller CallerPrincipal, input *v1.RegisterHubSubscriptionRequest) (*connect.Response[v1.RegisterHubSubscriptionResponse], error) {
	tenantID := s.State.ResolveTenantIDContext(ctx, input.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	tmfCode := strings.ToUpper(strings.TrimSpace(input.TmfApiCode))
	if !isSupportedHubTMFAPICode(tmfCode) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported tmf_api_code %q; supported TMF v5 APIs are TMF621, TMF632, TMF633, TMF635, TMF638, TMF639, TMF641, TMF642, TMF655, TMF656, TMF669", input.TmfApiCode))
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
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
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
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		sub, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId)
		if gErr != nil {
			return nil, mapStoreErrorToConnect(gErr)
		}
		return connect.NewResponse(&v1.GetHubSubscriptionResponse{Subscription: sub}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	return connect.NewResponse(&v1.GetHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription)}), nil
}

func (s *ControlPlaneServer) UnregisterHubSubscription(ctx context.Context, req *connect.Request[v1.UnregisterHubSubscriptionRequest]) (*connect.Response[v1.UnregisterHubSubscriptionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	return s.unregisterHubSubscription(ctx, caller, req.Msg)
}

func (s *ControlPlaneServer) unregisterHubSubscription(ctx context.Context, caller CallerPrincipal, input *v1.UnregisterHubSubscriptionRequest) (*connect.Response[v1.UnregisterHubSubscriptionResponse], error) {
	tenantID := s.State.ResolveTenantIDContext(ctx, input.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceUnregisterHubSubscriptionProcedure, input.IdempotencyKey, input, func(ctx context.Context) (*v1.UnregisterHubSubscriptionResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			api, err := s.State.PGStore.DeleteHubSubscription(ctx, sess, tenantID, input.SubscriptionId)
			if err != nil {
				return nil, err
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "hub.unsubscribed", "openmsp://hub/"+input.SubscriptionId, map[string]any{"id": input.SubscriptionId, "tmf_api": api})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		sub, ok := s.State.hubSubscriptions[input.SubscriptionId]
		if !ok || sub.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		delete(s.State.hubSubscriptions, input.SubscriptionId)
		delete(s.State.hubSecretRefs, input.SubscriptionId)
		delete(s.State.webhookDeliveries, input.SubscriptionId)
		s.State.memWebhookQueue = slices.DeleteFunc(s.State.memWebhookQueue, func(p *memQueuedWebhook) bool { return p.Record.SubscriptionId == input.SubscriptionId })
		delete(s.State.hubSubCreatedSeq, input.SubscriptionId)
		delete(s.State.hubSubLastDispatchedSeq, input.SubscriptionId)
		seal := s.State.appendAuditLocked(tenantID, caller, "hub.unsubscribed", "openmsp://hub/"+input.SubscriptionId, map[string]any{"id": input.SubscriptionId, "tmf_api": sub.TmfApiCode})
		return &v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListHubSubscriptions(ctx context.Context, req *connect.Request[v1.ListHubSubscriptionsRequest]) (*connect.Response[v1.ListHubSubscriptionsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var out []*v1.HubSubscription
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListHubSubscriptions(ctx, sess, tenantID, req.Msg.TmfApiCode)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, sub := range s.State.hubSubscriptions {
			if sub.TenantId == tenantID && (req.Msg.TmfApiCode == "" || strings.EqualFold(sub.TmfApiCode, req.Msg.TmfApiCode)) {
				out = append(out, proto.Clone(sub).(*v1.HubSubscription))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListHubSubscriptionsResponse{Subscriptions: paged, Page: pageResp}), nil
}

func deliveryCursor(subscriptionID, status string, before int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(subscriptionID + ":" + status + ":" + strconv.FormatInt(before, 10)))
}

func deliveryWindow(req *v1.ListWebhookDeliveriesRequest) (postgres.DeliveryWindow, error) {
	page := req.Page
	limit := page.GetPageSize()
	if limit == 0 {
		limit = 50
	}
	window := postgres.DeliveryWindow{BeforeID: math.MaxInt64, Limit: int(min(limit, 500)) + 1, IncludeTotal: page.GetIncludeTotalCount()}
	if limit < 1 || page.GetOffset() != 0 {
		return window, errors.New("use a positive page size and the returned page token for delivery history")
	}
	if !id.IsUUID(req.SubscriptionId) {
		return window, errors.New("a valid subscription_id is required")
	}
	switch req.Status {
	case "", "pending", "delivered", "dead_letter":
	default:
		return window, errors.New("status must be pending, delivered or dead_letter")
	}
	if token := page.GetPageToken(); token != "" {
		buf, err := base64.RawURLEncoding.DecodeString(token)
		tail, match := strings.CutPrefix(string(buf), req.SubscriptionId+":"+req.Status+":")
		n, parseErr := strconv.ParseInt(tail, 10, 64)
		if err != nil || !match || parseErr != nil || n <= 0 {
			return window, errors.New("invalid page token for this subscription and status")
		}
		window.BeforeID = n
	}
	return window, nil
}

func (s *ControlPlaneServer) ListWebhookDeliveries(ctx context.Context, req *connect.Request[v1.ListWebhookDeliveriesRequest]) (*connect.Response[v1.ListWebhookDeliveriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	window, err := deliveryWindow(req.Msg)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	page := &v1.PageResponse{}
	var recs []*v1.WebhookDeliveryRecord
	if db := s.State.PGStore; db != nil {
		sess, err := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if err != nil {
			return nil, err
		}
		if _, err := db.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		recs, page.TotalCount, err = db.ListWebhookDeliveries(ctx, sess, tenantID, req.Msg.SubscriptionId, req.Msg.Status, window)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		if sub := s.State.hubSubscriptions[req.Msg.SubscriptionId]; sub == nil || sub.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		rows := s.State.webhookDeliveries[req.Msg.SubscriptionId]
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
		page.NextPageToken = deliveryCursor(req.Msg.SubscriptionId, req.Msg.Status, recs[len(recs)-1].Id)
	}
	return connect.NewResponse(&v1.ListWebhookDeliveriesResponse{Deliveries: recs, Page: page}), nil
}

func (s *ControlPlaneServer) ReplayDeadLetterDeliveries(ctx context.Context, req *connect.Request[v1.ReplayDeadLetterDeliveriesRequest]) (*connect.Response[v1.ReplayDeadLetterDeliveriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if !id.IsUUID(req.Msg.SubscriptionId) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid subscription_id is required"))
	}
	res, err := runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceReplayDeadLetterDeliveriesProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.ReplayDeadLetterDeliveriesResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if _, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); gErr != nil {
				return nil, gErr
			}
			cnt, rErr := s.State.PGStore.ReplayDeadLetterDeliveries(ctx, sess, tenantID, req.Msg.SubscriptionId)
			if rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, rErr)
			}
			return &v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: cnt}, nil
		}
		s.State.mu.Lock()
		sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
		if !ok || sub.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		count := int32(0)
		for _, rec := range s.State.webhookDeliveries[req.Msg.SubscriptionId] {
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
	if _, _, err := s.State.processPendingWebhooksScopedAt(ctx, tenantID, req.Msg.SubscriptionId, time.Now().UTC()); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("deliveries requeued, retry with the same key: %w", err))
	}
	return res, nil
}
