package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *State) retireAttachmentLocked(a *v1.Attachment) {
	delete(s.attachments, a.Id)
	// Mirror the final storage check scheduled by the PostgreSQL trigger.
	due := a.CreatedAt.AsTime().Add(time.Hour)
	if due.After(time.Now()) {
		s.retiredAttachments[attachment.Key(a.TenantId, a.Id)] = due
	}
}

func (s *State) removeHiddenAttachment(ctx context.Context, sess postgres.SessionContext, tenantID, id, key string) error {
	if s.ObjectStore == nil || !strings.HasPrefix(key, "tenants/"+tenantID+"/attachments/") {
		return errors.New("missing attachment storage or invalid key")
	}
	if err := s.ObjectStore.DeleteObject(ctx, s.ObjectStore.AttachmentsBucket(), key); err != nil {
		return err
	}
	if s.PGStore != nil {
		sess.WriteTenantID = tenantID
		return s.PGStore.FinalizePendingDeleteAttachment(ctx, sess, tenantID, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.attachments[id]; a != nil && a.TenantId == tenantID && (a.UploadStatus == attachment.Quarantined || a.UploadStatus == attachment.Deleting) {
		s.retireAttachmentLocked(a)
	}
	return nil
}

func (s *State) claimHiddenAttachments(ctx context.Context, sess *postgres.SessionContext, cutoff time.Time) ([]postgres.ExpiredPendingAttachment, error) {
	if s.PGStore != nil {
		tenants, err := s.PGStore.ListTenants(ctx, *sess)
		if err != nil {
			return nil, err
		}
		for _, tenant := range tenants {
			sess.AuthorizedTenantIDs = append(sess.AuthorizedTenantIDs, tenant.Id)
		}
		return s.PGStore.ClaimExpiredPendingAttachments(ctx, *sess, cutoff, 100)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var batch []postgres.ExpiredPendingAttachment
	for id, a := range s.attachments {
		if a.UploadStatus == attachment.Pending && !a.CreatedAt.AsTime().After(cutoff) {
			a.UploadStatus = attachment.Quarantined
		}
		if a.UploadStatus == attachment.Quarantined || a.UploadStatus == attachment.Deleting {
			batch = append(batch, postgres.ExpiredPendingAttachment{ID: id, TenantID: a.TenantId, ObjectStoreKey: attachment.Key(a.TenantId, id)})
		}
	}
	return batch, nil
}

func (s *State) retiredKeys(now time.Time) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var keys []string
	for key, due := range s.retiredAttachments {
		if !due.After(now) {
			keys = append(keys, key)
		}
	}
	return keys
}

func (s *State) purgeLateUploads(ctx context.Context, sess postgres.SessionContext, now time.Time) error {
	var keys []string
	if s.PGStore == nil {
		keys = s.retiredKeys(now)
	} else {
		var err error
		keys, err = s.PGStore.ClaimRetiredAttachments(ctx, sess, now)
		if err != nil {
			return err
		}
	}
	var first error
	var done []string
	for _, key := range keys {
		if err := s.ObjectStore.DeleteObject(ctx, s.ObjectStore.AttachmentsBucket(), key); err != nil {
			if first == nil {
				first = fmt.Errorf("remove late attachment upload: %w", err)
			}
		} else {
			done = append(done, key)
		}
	}
	if len(done) > 0 {
		if s.PGStore != nil {
			return errors.Join(first, s.PGStore.CompleteRetiredAttachments(ctx, sess, done))
		}
		s.mu.Lock()
		for _, key := range done {
			delete(s.retiredAttachments, key)
		}
		s.mu.Unlock()
	}
	return first
}

// ReapExpiredPendingAttachmentsAt removes unconfirmed files and retries
// interrupted storage deletes. The count includes retired ticket rows only.
func (s *State) ReapExpiredPendingAttachmentsAt(ctx context.Context, now time.Time, ttl time.Duration) (int, error) {
	if s == nil || !s.AcquireShortLeaderLease(ctx, "attachment_reaper_leader") {
		return 0, nil
	}
	if s.ObjectStore == nil {
		return 0, errors.New("attachment storage unavailable")
	}
	if ttl <= 0 {
		ttl = attachment.OrphanLifetime
	}
	sess := postgres.SessionContext{ScopeMode: "system_projector"}
	if s.PGStore != nil {
		sess.ProviderID, _ = s.ProviderIDs()
		if sess.ProviderID == "" {
			provider, err := s.ProviderMetadata(ctx)
			if err != nil {
				return 0, err
			}
			sess.ProviderID = provider.Id
		}
	}
	batch, first := s.claimHiddenAttachments(ctx, &sess, now.Add(-ttl))
	count := 0
	for _, item := range batch {
		if err := s.removeHiddenAttachment(ctx, sess, item.TenantID, item.ID, item.ObjectStoreKey); err != nil {
			if first == nil {
				first = fmt.Errorf("remove attachment %s: %w", item.ID, err)
			}
			continue
		}
		count++
	}
	return count, errors.Join(first, s.purgeLateUploads(ctx, sess, now))
}
