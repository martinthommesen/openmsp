package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/schemas/attachments"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *State) maxAttachmentBytes() int64 {
	if s.ObjectStore != nil && s.ObjectStore.MaxAttachmentBytes() > 0 {
		return s.ObjectStore.MaxAttachmentBytes()
	}
	return storage.DefaultMaxAttachmentBytes
}

func isUploader(a *v1.Attachment, caller CallerPrincipal) bool {
	return id.CanonicalOrV5("actor", a.UploadedByPseudonymId) == id.CanonicalOrV5("actor", caller.SubjectID)
}

func (s *State) getAttachment(ctx context.Context, sess postgres.SessionContext, tenantID, attachmentID string) (postgres.StoredAttachment, error) {
	if s.PGStore != nil {
		return s.PGStore.GetAttachment(ctx, sess, tenantID, attachmentID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := s.attachments[attachmentID]
	if a == nil || a.TenantId != tenantID {
		return postgres.StoredAttachment{}, pgx.ErrNoRows
	}
	return postgres.StoredAttachment{Attachment: proto.CloneOf(a), ObjectKey: attachment.Key(tenantID, a.Id)}, nil
}

type ticketFile struct {
	postgres.StoredAttachment
	session postgres.SessionContext
}

func (s *ControlPlaneServer) loadTicketFile(ctx context.Context, caller CallerPrincipal, tenantID, attachmentID string,
	perm Permission, minZed string) (ticketFile, error) {
	var file ticketFile
	write := perm != PermReadPortal
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, perm, write, minZed); err != nil {
		return file, err
	}
	missing := connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	if !id.IsUUID(attachmentID) {
		return file, missing
	}
	if s.State.PGStore != nil {
		writeTenant := ""
		if write {
			writeTenant = tenantID
		}
		sess, err := s.State.SessionForCallerContext(ctx, caller, perm, writeTenant, write, minZed)
		if err != nil {
			return file, err
		}
		file.session = sess
	}
	a, err := s.State.getAttachment(ctx, file.session, tenantID, attachmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return file, missing
	}
	if err != nil {
		return file, connect.NewError(connect.CodeInternal, err)
	}
	if !CanViewVisibility(caller, a.Visibility) {
		return file, missing
	}
	if _, _, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, a.WorkItemId, PermReadPortal, false, minZed); err != nil {
		return file, err
	}
	if s.State.ObjectStore == nil || !strings.HasPrefix(a.ObjectKey, "tenants/"+tenantID+"/attachments/") {
		return file, connect.NewError(connect.CodeUnavailable, errors.New("attachment storage unavailable"))
	}
	file.StoredAttachment = a
	return file, nil
}

func (s *State) checkUploadTenant(ctx context.Context, tenantID string) error {
	tenant, ok, err := s.LookupTenantInternal(ctx, tenantID)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, err)
	}
	if !ok || tenant.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("uploads require an active organization"))
	}
	return nil
}

func (s *State) reserveAttachment(ctx context.Context, sess postgres.SessionContext, caller CallerPrincipal, a *v1.Attachment) error {
	if s.PGStore != nil {
		return s.PGStore.ReserveAttachment(ctx, sess, a)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.CheckPermissionLocked(caller, a.TenantId, PermCreateTicketOrOrder); err != nil {
		return err
	}
	if s.tenants[a.TenantId].Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		return pgx.ErrNoRows
	}
	subject := s.subjects[a.TenantId][id.CanonicalOrV5("actor", caller.SubjectID)]
	if subject != nil && subject.Resolved.GetIsShredded() {
		return pgx.ErrNoRows
	}
	var byActor, total int
	for _, existing := range s.attachments {
		if existing != nil && existing.TenantId == a.TenantId && existing.UploadStatus == attachment.Pending {
			total++
			if isUploader(existing, caller) {
				byActor++
			}
		}
	}
	if err := attachment.CheckPending(byActor, total); err != nil {
		return err
	}
	s.attachments[a.Id] = a
	return nil
}

func (s *ControlPlaneServer) CreateAttachmentUploadUrl(ctx context.Context, req *connect.Request[v1.CreateAttachmentUploadUrlRequest]) (*connect.Response[v1.CreateAttachmentUploadUrlResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	vis := req.Msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	if _, known := v1.VisibilityTier_name[int32(vis)]; !known {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unknown attachment visibility"))
	}
	if !CanWriteVisibility(caller, vis) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot upload attachments at requested visibility tier"))
	}

	safeName := storage.SanitizeAttachmentFilename(req.Msg.Filename)
	if strings.TrimSpace(req.Msg.Filename) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("filename is required"))
	}
	maxBytes := s.State.maxAttachmentBytes()
	if req.Msg.ByteSize <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("byte_size must be > 0"))
	}
	if req.Msg.ByteSize > maxBytes {
		return nil, connect.NewError(connect.CodeOutOfRange, fmt.Errorf("byte_size %d exceeds maximum attachment limit (%d bytes)", req.Msg.ByteSize, maxBytes))
	}
	if !storage.IsValidSHA256Hex(req.Msg.Sha256Digest) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sha256_digest must be a 64-character hexadecimal SHA-256 hash"))
	}
	if attachments.MediaType(req.Msg.Filename, req.Msg.ContentType) == "" || attachments.MediaType(safeName, req.Msg.ContentType) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("file type and extension must match a supported format"))
	}
	normalizedSHA := strings.ToLower(strings.TrimSpace(req.Msg.Sha256Digest))
	declaredCT := strings.TrimSpace(req.Msg.ContentType)
	if declaredCT == "" {
		declaredCT = "application/octet-stream"
	}

	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if _, _, err := mime.ParseMediaType(declaredCT); err != nil || strings.ContainsAny(declaredCT, "\r\n\x00") || len(declaredCT) > 255 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid attachment content type"))
	}
	if s.State.ObjectStore == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("attachment storage unavailable"))
	}
	minZed := ExtractMinZedToken(req.Header())
	wi, sess, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermCreateTicketOrOrder, true, minZed)
	if err != nil {
		return nil, err
	}
	sess.WriteTenantID = wi.TenantId

	// Only the reservation ID is replayable. A retry must re-check access
	// and status before receiving a new time-limited storage capability.
	reserved, err := runIdempotent(ctx, s.State, caller, wi.TenantId, openmspv1connect.OperationsServiceCreateAttachmentUploadUrlProcedure, req.Msg.IdempotencyKey, req.Msg,
		func(ctx context.Context) (*v1.CreateAttachmentUploadUrlResponse, error) {
			a := &v1.Attachment{
				Id: id.NewV7(), TenantId: wi.TenantId, WorkItemId: wi.Id,
				Visibility: vis, UploadStatus: attachment.Pending, Filename: safeName,
				ContentType: declaredCT, ByteSize: req.Msg.ByteSize, Sha256Digest: normalizedSHA,
				UploadedByPseudonymId: caller.SubjectID, CreatedAt: timestamppb.Now(),
			}
			if err := s.State.reserveAttachment(ctx, sess, caller, a); err != nil {
				if errors.Is(err, attachment.ErrPendingLimit) {
					return nil, connect.NewError(connect.CodeResourceExhausted, err)
				}
				return nil, err
			}
			return &v1.CreateAttachmentUploadUrlResponse{AttachmentId: a.Id}, nil
		})
	if err != nil {
		return nil, err
	}
	file, err := s.loadTicketFile(ctx, caller, wi.TenantId, reserved.Msg.AttachmentId, PermCreateTicketOrOrder, minZed)
	if err != nil {
		return nil, err
	}
	if err := s.State.checkUploadTenant(ctx, wi.TenantId); err != nil {
		return nil, err
	}
	if !isUploader(file.Attachment, caller) || file.WorkItemId != wi.Id {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("upload reservation belongs to another ticket or uploader"))
	}
	result := &v1.CreateAttachmentUploadUrlResponse{AttachmentId: file.Id}
	if file.UploadStatus == attachment.Verified {
		result.AlreadyVerified = file.Attachment
		return connect.NewResponse(result), nil
	}
	ttl := min(attachment.UploadLifetime, time.Until(file.CreatedAt.AsTime().Add(attachment.OrphanLifetime)))
	if file.UploadStatus != attachment.Pending || ttl < time.Second {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this reservation has expired. Start a new upload"))
	}
	store := s.State.ObjectStore
	result.PresignedPutUrl, err = store.PresignPutURL(store.AttachmentsBucket(), file.ObjectKey, ttl, file.ByteSize, file.Sha256Digest, file.ContentType)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(result), nil
}

// A verifier may lose its claim while reading the object. Change the
// expected state and append its audit atomically before touching storage.
func (s *State) transitionAttachment(ctx context.Context, caller CallerPrincipal, file ticketFile, to v1.AttachmentUploadStatus,
	detail, action string, payload map[string]any) (postgres.StoredAttachment, *v1.AuditSeal, error) {
	target := "openmsp://attachment/" + file.Id
	if s.PGStore != nil {
		in := s.BuildAuditInput(file.TenantId, caller, action, target, payload)
		updated, entry, err := s.PGStore.TransitionAttachment(ctx, file.session, file.Attachment, to, detail, &in)
		if err != nil {
			return postgres.StoredAttachment{}, nil, err
		}
		return updated, auditEntryToProto(*entry), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.attachments[file.Id]
	if current == nil || current.TenantId != file.TenantId || current.UploadStatus != file.UploadStatus || !attachment.CanTransition(current.UploadStatus, to) {
		return postgres.StoredAttachment{}, nil, pgx.ErrNoRows
	}
	current.UploadStatus = to
	if to == attachment.Verified {
		current.ContentType = detail
	}
	seal := s.appendAuditLocked(current.TenantId, caller, action, target, payload)
	return postgres.StoredAttachment{Attachment: proto.CloneOf(current), ObjectKey: file.ObjectKey}, seal, nil
}

func (s *State) verifyAttachment(ctx context.Context, file ticketFile) (storage.VerifiedObjectResult, error) {
	store := s.ObjectStore
	body, meta, err := store.OpenObject(ctx, store.AttachmentsBucket(), file.ObjectKey)
	if err != nil {
		return storage.VerifiedObjectResult{}, err
	}
	defer body.Close()
	if meta.ContentLength > 0 && meta.ContentLength != file.ByteSize {
		return storage.VerifiedObjectResult{}, storage.ErrAttachmentSizeMismatch
	}
	return storage.VerifyUploadedAttachmentStream(body, file.ByteSize, s.maxAttachmentBytes(), file.Sha256Digest, file.ContentType, file.Filename)
}

func (s *ControlPlaneServer) ConfirmAttachmentUpload(ctx context.Context, req *connect.Request[v1.ConfirmAttachmentUploadRequest]) (*connect.Response[v1.ConfirmAttachmentUploadResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	file, err := s.loadTicketFile(ctx, caller, tenantID, req.Msg.AttachmentId, PermCreateTicketOrOrder, minZed)
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() && !isUploader(file.Attachment, caller) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only the uploader or an MSP operator can confirm a file"))
	}
	if file.UploadStatus == attachment.Verified {
		return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: file.Attachment}), nil
	}
	closed := connect.NewError(connect.CodeFailedPrecondition, errors.New("upload was rejected, expired or deleted"))
	if file.UploadStatus != attachment.Pending {
		return nil, closed
	}

	if err := s.State.checkUploadTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	verified, verifyErr := s.State.verifyAttachment(ctx, file)
	var updated postgres.StoredAttachment
	var seal *v1.AuditSeal
	switch {
	case verifyErr == nil:
		updated, seal, err = s.State.transitionAttachment(ctx, caller, file, attachment.Verified, verified.VerifiedContentType,
			"attachment.confirmed", map[string]any{"sha256": verified.SHA256Digest, "byte_size": verified.ByteSize, "content_type": verified.VerifiedContentType})
	case storage.IsInvalidAttachment(verifyErr):
		updated, _, err = s.State.transitionAttachment(ctx, caller, file, attachment.Quarantined, verifyErr.Error(),
			"attachment.quarantined", map[string]any{"reason": verifyErr.Error()})
	case errors.Is(verifyErr, storage.ErrObjectNotFound):
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the file has not reached storage yet"))
	default:
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("could not read the file from storage. Retry verification"))
	}
	if errors.Is(err, pgx.ErrNoRows) {
		current, readErr := s.loadTicketFile(ctx, caller, tenantID, file.Id, PermCreateTicketOrOrder, minZed)
		if readErr != nil {
			return nil, readErr
		}
		if current.UploadStatus != attachment.Verified {
			return nil, closed
		}
		return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: current.Attachment}), nil
	}
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	if verifyErr != nil {
		if err := s.State.removeHiddenAttachment(ctx, file.session, updated.TenantId, updated.Id, updated.ObjectKey); err != nil {
			slog.WarnContext(ctx, "reaper will retry quarantined attachment cleanup", "attachment", updated.Id)
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, verifyErr)
	}
	return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: updated.Attachment, AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) CreateAttachmentDownloadUrl(ctx context.Context, req *connect.Request[v1.CreateAttachmentDownloadUrlRequest]) (*connect.Response[v1.CreateAttachmentDownloadUrlResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	file, err := s.loadTicketFile(ctx, caller, tenantID, req.Msg.AttachmentId, PermReadPortal, ExtractMinZedToken(req.Header()))
	if err != nil {
		return nil, err
	}
	if file.UploadStatus != attachment.Verified {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("only verified files can be downloaded"))
	}
	store := s.State.ObjectStore
	expires := time.Now().Truncate(time.Second).Add(attachment.DownloadLifetime)
	url, err := store.PresignGetURL(store.AttachmentsBucket(), file.ObjectKey, attachment.DownloadLifetime, file.Filename, file.ContentType)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(&v1.CreateAttachmentDownloadUrlResponse{
		Attachment: file.Attachment, PresignedGetUrl: url, ExpiresAt: timestamppb.New(expires),
	}), nil
}

func (s *State) listAttachments(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem) ([]*v1.Attachment, error) {
	if s.PGStore != nil {
		return s.PGStore.ListAttachments(ctx, sess, wi.TenantId, wi.Id)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*v1.Attachment
	for _, a := range s.attachments {
		if a.TenantId == wi.TenantId && a.WorkItemId == wi.Id && a.UploadStatus == attachment.Verified {
			out = append(out, proto.CloneOf(a))
		}
	}
	slices.SortFunc(out, func(a, b *v1.Attachment) int {
		if order := a.CreatedAt.AsTime().Compare(b.CreatedAt.AsTime()); order != 0 {
			return order
		}
		return strings.Compare(a.Id, b.Id)
	})
	return out, nil
}

func (s *ControlPlaneServer) ListAttachments(ctx context.Context, req *connect.Request[v1.ListAttachmentsRequest]) (*connect.Response[v1.ListAttachmentsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, err := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	wi, sess, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermReadPortal, false, minZed)
	if err != nil {
		return nil, err
	}
	files, err := s.State.listAttachments(ctx, sess, wi)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	out := &v1.ListAttachmentsResponse{MaxUploadBytes: s.State.maxAttachmentBytes()}
	create := s.State.ObjectStore != nil && s.State.CheckPermissionContext(ctx, caller, wi.TenantId, PermCreateTicketOrOrder, true, minZed) == nil
	if create && s.State.checkUploadTenant(ctx, wi.TenantId) == nil {
		for _, tier := range []v1.VisibilityTier{
			v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
			v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		} {
			if CanWriteVisibility(caller, tier) {
				out.UploadVisibilities = append(out.UploadVisibilities, tier)
			}
		}
	}
	manage := len(files) > 0 && s.State.ObjectStore != nil && s.State.CheckPermissionContext(ctx, caller, wi.TenantId, PermManageWorkItemOps, true, minZed) == nil
	for _, a := range files {
		if !CanViewVisibility(caller, a.Visibility) {
			continue
		}
		out.Attachments = append(out.Attachments, a)
		if manage || (create && isUploader(a, caller)) {
			out.DeletableAttachmentIds = append(out.DeletableAttachmentIds, a.Id)
		}
	}
	return connect.NewResponse(out), nil
}

func (s *ControlPlaneServer) DeleteAttachment(ctx context.Context, req *connect.Request[v1.DeleteAttachmentRequest]) (*connect.Response[v1.DeleteAttachmentResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	perm := PermManageWorkItemOps
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, perm, true, minZed); err != nil {
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			return nil, err
		}
		perm = PermCreateTicketOrOrder
	}
	file, err := s.loadTicketFile(ctx, caller, tenantID, req.Msg.AttachmentId, perm, minZed)
	if err != nil {
		return nil, err
	}
	if perm == PermCreateTicketOrOrder && !isUploader(file.Attachment, caller) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only operators or the uploader can delete a file"))
	}
	removing, seal, err := s.State.transitionAttachment(ctx, caller, file, attachment.Deleting, "", "attachment.deleted", map[string]any{"id": file.Id})
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	err = s.State.removeHiddenAttachment(ctx, file.session, removing.TenantId, removing.Id, removing.ObjectKey)
	return connect.NewResponse(&v1.DeleteAttachmentResponse{AuditSeal: seal, CleanupPending: err != nil}), nil
}
