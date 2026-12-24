package server

import (
	"context"
	"errors"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *State) readKnowledge(ctx context.Context, scope tenantScope, key string) (*v1.KnowledgeEntry, error) {
	if !id.IsUUID(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("knowledge entry ID is required"))
	}
	var entry *v1.KnowledgeEntry
	if s.PGStore != nil {
		stored, err := s.PGStore.GetKnowledgeEntry(ctx, scope.session, key)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		entry = stored
	} else {
		s.mu.RLock()
		if e := s.knowledge[key]; e != nil {
			entry = proto.Clone(e).(*v1.KnowledgeEntry)
		}
		s.mu.RUnlock()
	}
	if entry == nil || entry.TenantId != "" && entry.TenantId != scope.tenant || !CanViewVisibility(scope.caller, entry.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
	}
	return entry, nil
}

// Shared runbooks are read-only in tenant workspaces. All mutations start
// from a version the caller can see and recheck it at commit.
func (s *State) reviewedArticle(ctx context.Context, scope tenantScope, key string, expected int64) (*v1.KnowledgeEntry, error) {
	if expected <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("supply the article version you reviewed"))
	}
	e, err := s.readKnowledge(ctx, scope, key)
	if err != nil {
		return nil, err
	}
	if e.TenantId == "" || !CanWriteVisibility(scope.caller, e.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this article is read-only"))
	}
	if e.Version != expected {
		return nil, postgres.ErrVersionConflict
	}
	return e, nil
}

func (s *ControlPlaneServer) GetKnowledgeEntry(ctx context.Context, req *connect.Request[v1.GetKnowledgeEntryRequest]) (*connect.Response[v1.GetKnowledgeEntryResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadPortal, false)
	if err != nil {
		return nil, err
	}
	e, err := s.State.readKnowledge(ctx, scope, req.Msg.KnowledgeEntryId)
	if err != nil {
		return nil, err
	}
	res := &v1.GetKnowledgeEntryResponse{Entry: e}
	if scope.caller.IsMSP() && canShareAsRunbook(e) {
		res.ProviderDraft = providerRunbookDraft(e.Title, e.BodyTokenizedMarkdown)
	}
	return connect.NewResponse(res), nil
}

func canShareAsRunbook(e *v1.KnowledgeEntry) bool {
	return e.TenantId != "" && (e.EntryKind == "runbook" || e.EntryKind == "postmortem")
}

func providerRunbookDraft(title, body string) *v1.ProviderRunbookDraft {
	return &v1.ProviderRunbookDraft{
		Title:        rag.RedactForSharing(strings.TrimSpace(title)),
		BodyMarkdown: rag.RedactForSharing(body),
	}
}

func (s *ControlPlaneServer) UpsertKnowledgeEntry(ctx context.Context, req *connect.Request[v1.UpsertKnowledgeEntryRequest]) (*connect.Response[v1.UpsertKnowledgeEntryResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.TenantId, PermManageWorkItemOps, true)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(m.IdempotencyKey) == "" || strings.TrimSpace(m.Title) == "" || strings.TrimSpace(m.BodyMarkdown) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key, title and article body are required"))
	}
	if (m.KnowledgeEntryId == nil) != (m.ExpectedVersion == nil) || m.SourceWorkItemId != "" && !id.IsUUID(m.SourceWorkItemId) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("supply the entry ID and version together and use a valid source ticket ID"))
	}
	kind := strings.ToLower(strings.TrimSpace(m.EntryKind))
	switch kind {
	case "runbook", "known_error", "faq", "postmortem":
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("choose runbook, known_error, faq or postmortem"))
	}
	vis := m.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	if !CanWriteVisibility(scope.caller, vis) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("cannot publish for this audience"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.CatalogServiceUpsertKnowledgeEntryProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertKnowledgeEntryResponse, error) {
		var source *v1.KnowledgeEntry
		key := id.NewV7()
		if m.KnowledgeEntryId != nil {
			prior, err := s.State.reviewedArticle(ctx, scope, *m.KnowledgeEntryId, m.GetExpectedVersion())
			if err != nil {
				return nil, err
			}
			source, key = prior, prior.Id
		}
		provider, _ := s.State.ProviderIDs()
		e := &v1.KnowledgeEntry{
			Id:                    key,
			ProviderId:            provider,
			TenantId:              scope.tenant,
			EntryKind:             kind,
			Visibility:            vis,
			Title:                 s.State.TokenizeTextContext(ctx, scope.session, scope.tenant, strings.TrimSpace(m.Title)),
			BodyTokenizedMarkdown: s.State.TokenizeTextContext(ctx, scope.session, scope.tenant, m.BodyMarkdown),
			SourceWorkItemId:      m.SourceWorkItemId,
			RelatedCfsUris:        slices.Clone(m.RelatedCfsUris),
		}
		seal, err := s.State.publishArticle(ctx, scope, e, source)
		if err != nil {
			return nil, err
		}
		return &v1.UpsertKnowledgeEntryResponse{KnowledgeEntryId: e.Id, Version: e.Version, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) PromoteKnowledgeEntry(ctx context.Context, req *connect.Request[v1.PromoteKnowledgeEntryRequest]) (*connect.Response[v1.PromoteKnowledgeEntryResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.SourceTenantId, PermManageWorkItemOps, true)
	if err != nil {
		return nil, err
	}
	if !scope.caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators can share a provider runbook"))
	}
	if strings.TrimSpace(m.IdempotencyKey) == "" || strings.TrimSpace(m.SanitizedTitle) == "" || strings.TrimSpace(m.SanitizedBodyMarkdown) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("an idempotency key and reviewed title and body are required"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.CatalogServicePromoteKnowledgeEntryProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.PromoteKnowledgeEntryResponse, error) {
		source, err := s.State.reviewedArticle(ctx, scope, m.KnowledgeEntryId, m.ExpectedSourceVersion)
		if err != nil {
			return nil, err
		}
		if !canShareAsRunbook(source) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("only tenant runbooks and postmortems can become provider runbooks"))
		}
		provider, _ := s.State.ProviderIDs()
		draft := providerRunbookDraft(m.SanitizedTitle, m.SanitizedBodyMarkdown)
		e := &v1.KnowledgeEntry{
			Id:                    id.NewV7(),
			ProviderId:            provider,
			EntryKind:             "provider_shared_runbook",
			Visibility:            v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
			Title:                 draft.Title,
			BodyTokenizedMarkdown: draft.BodyMarkdown,
		}
		seal, err := s.State.publishArticle(ctx, scope, e, source)
		if err != nil {
			return nil, err
		}
		return &v1.PromoteKnowledgeEntryResponse{KnowledgeEntryId: e.Id, Version: e.Version, AuditSeal: seal}, nil
	})
}

func (s *State) knowledgeEmbedding(ctx context.Context, title, body string) ([]float32, string) {
	if s.Embedder == nil || ctx.Err() != nil {
		return nil, ""
	}
	ctx, cancel := context.WithTimeout(ctx, embeddingBudget)
	defer cancel()
	vec, err := s.Embedder.Embed(ctx, title, body)
	if err != nil {
		return nil, ""
	}
	if s.PGStore == nil {
		return vec, ""
	}
	lit, err := rag.FormatPgVectorLiteral(vec)
	if err != nil {
		return nil, ""
	}
	return vec, lit
}

func (s *State) setMemoryEmbeddingLocked(key string, vec []float32) {
	if vec == nil {
		delete(s.knowledgeEmbeddings, key)
	} else {
		s.knowledgeEmbeddings[key] = vec
	}
}

func (s *State) publishArticle(ctx context.Context, scope tenantScope, e, source *v1.KnowledgeEntry) (*v1.AuditSeal, error) {
	action := "knowledge.upserted"
	payload := map[string]any{"kind": e.EntryKind, "visibility": e.Visibility.String()}
	if e.TenantId == "" {
		action = "knowledge.promoted"
		payload["from_id"], payload["source_version"] = source.Id, source.Version
		// Provider inserts require platform scope after the tenant and MSP checks.
		scope.session.ScopeMode = "platform_admin"
	}
	target := "openmsp://kb/" + e.Id
	vec, literal := s.knowledgeEmbedding(ctx, e.Title, e.BodyTokenizedMarkdown)
	if s.PGStore != nil {
		if err := s.PGStore.SaveKnowledgeEntry(ctx, scope.session, e, source, literal); err != nil {
			return nil, err
		}
		payload["version"] = e.Version
		return s.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, action, target, payload)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if source != nil && s.knowledge[source.Id].GetVersion() != source.Version {
		return nil, postgres.ErrVersionConflict
	}
	if key := e.SourceWorkItemId; key != "" && s.workItems[key].GetTenantId() != scope.tenant {
		return nil, pgx.ErrNoRows
	}
	for _, sub := range rag.ExtractReferencedSubjects(e.Title + "\n" + e.BodyTokenizedMarkdown) {
		record := s.subjects[e.TenantId][sub]
		if record == nil || record.Resolved.IsShredded {
			return nil, postgres.ErrKnowledgeReference
		}
	}
	e.Version = 1
	if source != nil && e.Id == source.Id {
		e.Version = source.Version + 1
	}
	e.UpdatedAt = timestamppb.Now()
	s.knowledge[e.Id] = proto.Clone(e).(*v1.KnowledgeEntry)
	s.setMemoryEmbeddingLocked(e.Id, vec)
	payload["version"] = e.Version
	return s.appendAuditLocked(scope.tenant, scope.caller, action, target, payload), nil
}

func (s *ControlPlaneServer) DeleteKnowledgeEntry(ctx context.Context, req *connect.Request[v1.DeleteKnowledgeEntryRequest]) (*connect.Response[v1.DeleteKnowledgeEntryResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.TenantId, PermManageTenantAdmin, true)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(m.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key is required"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.CatalogServiceDeleteKnowledgeEntryProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteKnowledgeEntryResponse, error) {
		e, err := s.State.reviewedArticle(ctx, scope, m.KnowledgeEntryId, m.ExpectedVersion)
		if err != nil {
			return nil, err
		}
		action, target := "knowledge.deleted", "openmsp://kb/"+e.Id
		payload := map[string]any{"id": e.Id, "version": e.Version}
		if db := s.State.PGStore; db != nil {
			if err := db.DeleteKnowledgeEntry(ctx, scope.session, e); err != nil {
				return nil, err
			}
			seal, err := s.State.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, action, target, payload)
			if err != nil {
				return nil, err
			}
			return &v1.DeleteKnowledgeEntryResponse{AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if s.State.knowledge[e.Id].GetVersion() != e.Version {
			return nil, postgres.ErrVersionConflict
		}
		delete(s.State.knowledge, e.Id)
		delete(s.State.knowledgeEmbeddings, e.Id)
		seal := s.State.appendAuditLocked(scope.tenant, scope.caller, action, target, payload)
		return &v1.DeleteKnowledgeEntryResponse{AuditSeal: seal}, nil
	})
}
