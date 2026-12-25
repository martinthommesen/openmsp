package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/subject"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) UpsertSubject(ctx context.Context, req *connect.Request[v1.UpsertSubjectRequest]) (*connect.Response[v1.UpsertSubjectResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.TenantId, PermManageTenantAdmin, true)
	if err != nil {
		return nil, err
	}
	r := subject.Registration{ExternalID: strings.TrimSpace(m.ExternalIdpSubject), DisplayName: strings.TrimSpace(m.DisplayName), Email: strings.TrimSpace(m.Email), Guest: m.IsExternalGuest}
	if strings.TrimSpace(m.IdempotencyKey) == "" || (r.Email == "" && r.DisplayName == "" && r.ExternalID == "") {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key and subject details are required"))
	}

	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.PartyServiceUpsertSubjectProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertSubjectResponse, error) {
		if m.IsPrivilegedNis2Role {
			expires := time.Now().UTC().Add(180 * 24 * time.Hour)
			r.HoldUntil = &expires
		}
		res, err := s.State.registerSubject(ctx, scope.session, scope.tenant, r)
		if err != nil {
			return nil, err
		}
		return &v1.UpsertSubjectResponse{SubjectPseudonymId: res.SubjectPseudonymId, ProfileVersion: res.ProfileVersion}, nil
	})
}

func (s *State) registerSubject(ctx context.Context, sess postgres.SessionContext, tenant string, r subject.Registration) (*v1.ResolvedSubject, error) {
	if r.Email != "" {
		r.EmailHMAC = crypto.BlindEmailHMAC(s.emailPepper, tenant, r.Email)
	}
	if s.PGStore != nil {
		return s.PGStore.RegisterSubject(ctx, sess, tenant, r)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, err := s.stageSubjectLocked(tenant, r, 0)
	if err != nil {
		return nil, err
	}
	s.subjects[tenant][entry.Resolved.SubjectPseudonymId] = entry
	return proto.Clone(entry.Resolved).(*v1.ResolvedSubject), nil
}

func (s *State) stageSubjectLocked(tenant string, r subject.Registration, expected int64) (*subjectVaultEntry, error) {
	if err := s.checkDirectoryLocked(tenant); err != nil {
		return nil, err
	}
	if s.subjects[tenant] == nil {
		s.subjects[tenant] = make(map[string]*subjectVaultEntry)
	}
	vault := s.subjects[tenant]
	var entry *subjectVaultEntry
	pid := r.CandidateID()
	for existingID, existing := range vault {
		if existingID == pid || r.ExternalID != "" && r.ExternalID == existing.ExternalID || r.EmailHMAC != "" && existing.EmailHMAC == r.EmailHMAC {
			if entry != nil {
				return nil, subject.ErrIdentityConflict
			}
			next := *existing
			entry = &next
		}
	}
	if expected > 0 && (entry == nil || expected != entry.Resolved.GetProfileVersion()) {
		return nil, postgres.ErrVersionConflict
	}
	if entry != nil {
		pid = entry.Resolved.SubjectPseudonymId
		if err := r.CheckMatch(pid, entry.ExternalID, entry.Resolved.IsShredded); err != nil {
			return nil, err
		}
	} else {
		entry = &subjectVaultEntry{DEK: make([]byte, 32)}
		if _, err := rand.Read(entry.DEK); err != nil {
			return nil, err
		}
		entry.keyHistory.record(time.Now().UTC(), true)
	}
	if r.HoldUntil != nil && (entry.NIS2HoldAt == nil || r.HoldUntil.After(*entry.NIS2HoldAt)) {
		entry.NIS2HoldAt = r.HoldUntil
	}
	if r.ExternalID != "" {
		entry.ExternalID = r.ExternalID
	}
	entry.EmailHMAC = r.EmailHMAC
	entry.Resolved = &v1.ResolvedSubject{
		SubjectPseudonymId: pid, DisplayName: r.DisplayName, Email: r.Email, IsExternalGuest: r.Guest,
		ProfileVersion: entry.Resolved.GetProfileVersion() + 1,
	}
	return entry, nil
}

func (s *ControlPlaneServer) BatchResolveSubjects(ctx context.Context, req *connect.Request[v1.BatchResolveSubjectsRequest]) (*connect.Response[v1.BatchResolveSubjectsResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	if !scope.caller.IsMSP() && scope.caller.Role != "client_admin" && scope.caller.Role != "client_it_staff" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("directory access required"))
	}
	var ids []string
	seen := make(map[string]bool)
	for _, raw := range m.SubjectPseudonymIds {
		if !id.IsUUID(raw) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid subject UUID"))
		}
		pid := strings.ToLower(raw)
		if !seen[pid] {
			ids = append(ids, pid)
			seen[pid] = true
		}
	}
	var blind string
	if email := strings.TrimSpace(m.LookupByEmail); email != "" {
		blind = crypto.BlindEmailHMAC(s.State.emailPepper, scope.tenant, email)
	}
	res := &v1.BatchResolveSubjectsResponse{}
	if blind == "" && len(ids) == 0 {
		return connect.NewResponse(res), nil
	}
	res.Subjects, err = s.State.resolveSubjects(ctx, scope.session, scope.tenant, ids, blind)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("subject directory unavailable"))
	}
	return connect.NewResponse(res), nil
}

func (s *State) resolveSubjects(ctx context.Context, sess postgres.SessionContext, tenant string, ids []string, blind string) ([]*v1.ResolvedSubject, error) {
	if s.PGStore != nil {
		return s.PGStore.ResolveSubjects(ctx, sess, tenant, ids, blind)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	vault := s.subjects[tenant]
	var result []*v1.ResolvedSubject

	for _, pid := range ids {
		if entry := vault[pid]; entry != nil {
			result = append(result, proto.Clone(entry.Resolved).(*v1.ResolvedSubject))
		}
	}
	if blind != "" {
		for pid, entry := range vault {
			if entry.EmailHMAC == blind && !slices.Contains(ids, pid) {
				result = append(result, proto.Clone(entry.Resolved).(*v1.ResolvedSubject))
			}
		}
	}
	return result, nil
}

func (s *ControlPlaneServer) EraseSubjectPii(ctx context.Context, req *connect.Request[v1.EraseSubjectPiiRequest]) (*connect.Response[v1.EraseSubjectPiiResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.TenantId, PermManageTenantAdmin, true)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(m.IdempotencyKey) == "" || strings.TrimSpace(m.GdprRequestReference) == "" || !id.IsUUID(m.SubjectPseudonymId) || m.ExpectedProfileVersion <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key, case reference, subject UUID and reviewed profile version are required"))
	}
	caller, tenantID, sess := scope.caller, scope.tenant, scope.session
	subID := strings.ToLower(m.SubjectPseudonymId)
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceEraseSubjectPiiProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.EraseSubjectPiiResponse, error) {
		now := time.Now().UTC()

		if s.State.PGStore != nil {
			eErr := s.State.PGStore.EraseSubjectPersonalData(ctx, sess, tenantID, subID, m.ExpectedProfileVersion, now)
			if eErr != nil {
				var holdErr *postgres.NIS2ForensicHoldError
				if errors.As(eErr, &holdErr) {
					seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "subject.pii_erasure_deferred_nis2", "openmsp://subject/"+subID, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
					if aErr != nil {
						return nil, connect.NewError(connect.CodeInternal, aErr)
					}
					return &v1.EraseSubjectPiiResponse{
						DekShredded:                false,
						DeferredByNis2ForensicHold: true,
						HoldExpiresAt:              timestamppb.New(holdErr.HoldExpiresAt),
						AuditSeal:                  seal,
					}, nil
				}
				return nil, eErr
			}
			provID, _ := s.State.ProviderIDs()
			purgeSess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			if err := s.State.withdrawDirectoryAccess(ctx, purgeSess, tenantID, subID, scim.Withdrawal{RemoveUser: true}); err != nil {
				return nil, err
			}
			if rErr := s.State.eraseKnowledgeReferences(ctx, purgeSess, tenantID, subID); rErr != nil {
				return nil, fmt.Errorf("erase knowledge references: %w", rErr)
			}
			keys, err := s.State.PGStore.DeleteSubjectAttachments(ctx, purgeSess, tenantID, subID)
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			for _, key := range keys {
				if err := s.State.submitDelivery(ctx, tenantID, commandDelivery{Action: "delete_attachment", ObjectKey: key}); err != nil {
					return nil, err
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "subject.pii_dek_shredded", "openmsp://subject/"+subID, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.EraseSubjectPiiResponse{
				DekShredded: true,
				AuditSeal:   seal,
			}, nil
		}

		var changed []articleRevision
		s.State.mu.Lock()
		defer func() {
			s.State.mu.Unlock()
			if len(changed) > 0 {
				s.State.reindexMemoryArticles(ctx, changed)
			}
		}()
		entry, ok := s.State.subjects[tenantID][subID]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("subject not found"))
		}
		if entry.Resolved.ProfileVersion != m.ExpectedProfileVersion {
			return nil, postgres.ErrVersionConflict
		}
		if entry.NIS2HoldAt != nil && now.Before(*entry.NIS2HoldAt) {
			seal := s.State.appendAuditLocked(tenantID, caller, "subject.pii_erasure_deferred_nis2", "openmsp://subject/"+subID, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
			return &v1.EraseSubjectPiiResponse{
				DekShredded:                false,
				DeferredByNis2ForensicHold: true,
				HoldExpiresAt:              timestamppb.New(*entry.NIS2HoldAt),
				AuditSeal:                  seal,
			}, nil
		}
		if err := s.State.withdrawDirectoryAccess(ctx, sess, tenantID, subID, scim.Withdrawal{RemoveUser: true}); err != nil {
			return nil, err
		}
		for attID, att := range s.State.attachments {
			if att != nil && att.TenantId == tenantID && id.CanonicalOrV5("actor", att.UploadedByPseudonymId) == subID {
				if k := attachment.Key(tenantID, attID); s.State.ObjectStore != nil {
					if dErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), k); dErr != nil {
						return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr delete subject S3 attachment %s failed: %w", attID, dErr))
					}
				}
				s.State.retireAttachmentLocked(att)
			}
		}
		for _, role := range s.State.partyRoles[tenantID] {
			if role.EngagedSubjectId == subID {
				role.RoleName = ""
			}
		}
		if !entry.Resolved.IsShredded {
			entry.keyHistory.record(now, false)
			entry.Resolved = &v1.ResolvedSubject{SubjectPseudonymId: subID, ProfileVersion: entry.Resolved.ProfileVersion + 1, IsShredded: true, DisplayName: "[GDPR-ERASED-SUBJECT]"}
			entry.ExternalID = ""
			entry.EmailHMAC = ""
			entry.DEK = nil
		}
		changed = s.State.eraseMemoryReferencesLocked(tenantID, subID)
		seal := s.State.appendAuditLocked(tenantID, caller, "subject.pii_dek_shredded", "openmsp://subject/"+subID, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
		return &v1.EraseSubjectPiiResponse{
			DekShredded: true,
			AuditSeal:   seal,
		}, nil
	})
}
