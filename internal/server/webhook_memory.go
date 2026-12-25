package server

import (
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *State) emitAlarmLocked(al *v1.Alarm, eventType string) {
	seq := s.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, al.Version, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	if len(s.hubSubscriptions) > 0 {
		s.enqueueMemoryWebhookLocked(al.TenantId, hub.Alarm, eventType, seq, postgres.MarshalProtoWALPayload(al))
	}
}

func (s *State) enqueueWorkWebhookLocked(wi *v1.WorkItem, eventType string, seq uint64, raw []byte) {
	if wi.Visibility != v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
		s.enqueueMemoryWebhookLocked(wi.TenantId, hub.WorkAPI(wi.Kind), eventType, seq, raw)
	}
}

// Local commits publish under the state lock, in order. Inventory and usage
// have no browser delta and use the per-subscription delivery ID instead.
func (s *State) enqueueMemoryWebhookLocked(tenant, api, eventType string, seq uint64, raw []byte) {
	if api == "" || len(s.hubSubscriptions) == 0 {
		return
	}
	now := time.Now().UTC()
	for _, sub := range s.hubSubscriptions {
		if sub == nil || !sub.Active || sub.TenantId != tenant || sub.TmfApiCode != api {
			continue
		}
		if seq > 0 {
			if seq <= s.hubSubCreatedSeq[sub.Id] || seq <= s.hubSubLastDispatchedSeq[sub.Id] {
				continue
			}
			s.hubSubLastDispatchedSeq[sub.Id] = seq
		}
		filter, err := hub.ParseFilter(api, sub.QueryFilter)
		if err != nil || !filter.Matches(eventType, raw) {
			continue
		}
		rec := &v1.WebhookDeliveryRecord{
			Id: int64(len(s.webhookDeliveries[sub.Id])) + 1, SubscriptionId: sub.Id,
			JetstreamSeq: seq, Status: "pending", NextAttemptAt: timestamppb.New(now),
		}
		s.webhookDeliveries[sub.Id] = append(s.webhookDeliveries[sub.Id], rec)
		s.memWebhookQueue = append(s.memWebhookQueue, &memQueuedWebhook{
			Record: rec, TenantID: tenant, QueuedAt: now, CEType: eventType, EventPayloadJSON: raw,
		})
	}
}
