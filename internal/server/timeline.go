package server

import (
	"context"
	"errors"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// State-only changes can use the default audience. Never widen the audience
// of a comment when the requested scope is missing, invalid or disallowed.
func timelineAudience(caller CallerPrincipal, vis v1.VisibilityTier, body string) (v1.VisibilityTier, error) {
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED && body == "" {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	if _, known := v1.VisibilityTier_name[int32(vis)]; !known || vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		return 0, connect.NewError(connect.CodeInvalidArgument, errors.New("select an audience for the timeline comment"))
	}
	if !CanWriteVisibility(caller, vis) {
		return 0, connect.NewError(connect.CodePermissionDenied, errors.New("cannot post to that audience"))
	}
	return vis, nil
}

func (c CallerPrincipal) timelineAuthorKind() string {
	switch c.Role {
	case "agent_worker":
		return "ai_agent"
	case "system", "system_temporal_worker", "system_projector", "connector":
		return "system"
	default:
		return "human"
	}
}

func transitionEntry(caller CallerPrincipal, wi *v1.WorkItem, from string, visibility v1.VisibilityTier, body string) *v1.TimelineEntry {
	return &v1.TimelineEntry{
		Id: id.NewV7(), TenantId: wi.TenantId, WorkItemId: wi.Id, EntryType: "STATE_TRANSITION",
		Visibility: visibility, AuthorPseudonymId: caller.SubjectID, AuthorKind: caller.timelineAuthorKind(),
		FromLifecycleState: from, ToLifecycleState: wi.LifecycleState, StatusChangeReason: wi.StatusChangeReason,
		BodyTokenizedMd: body, CreatedAt: wi.UpdatedAt,
	}
}

func (s *ControlPlaneServer) AppendTimelineEntry(ctx context.Context, req *connect.Request[v1.AppendTimelineEntryRequest]) (*connect.Response[v1.AppendTimelineEntryResponse], error) {
	st, m := s.State, req.Msg
	caller, err := st.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(m.BodyMd)
	if body == "" || strings.TrimSpace(m.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a timeline comment and an idempotency key are required"))
	}
	vis, err := timelineAudience(caller, m.Visibility, body)
	if err != nil {
		return nil, err
	}
	tenant := st.ResolveTenantIDContext(ctx, m.TenantId)
	// Authorize the ticket before returning a receipt, even on a retry.
	wi, sess, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenant, m.WorkItemId, PermCreateTicketOrOrder, true, "")
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, st, caller, wi.TenantId, openmspv1connect.OperationsServiceAppendTimelineEntryProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.AppendTimelineEntryResponse, error) {
		entry := &v1.TimelineEntry{
			Id: id.NewV7(), TenantId: wi.TenantId, WorkItemId: wi.Id, EntryType: "COMMENT", Visibility: vis,
			AuthorPseudonymId: caller.SubjectID, AuthorKind: caller.timelineAuthorKind(),
			EmailMessageId: strings.TrimSpace(m.EmailMessageId), EmailInReplyTo: strings.TrimSpace(m.EmailInReplyTo),
			ExternalChatThreadId: strings.TrimSpace(m.ExternalChatThreadId), CreatedAt: timestamppb.Now(),
		}
		entry.BodyTokenizedMd = st.TokenizeTextContext(ctx, sess, wi.TenantId, body)
		if db := st.PGStore; db != nil {
			if err := db.AppendTimelineEntry(ctx, sess, entry); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.CheckPermissionLocked(caller, wi.TenantId, PermCreateTicketOrOrder); err != nil {
				return nil, err
			}
			current := st.workItems[wi.Id]
			if current == nil || current.TenantId != wi.TenantId || !st.CanCallerViewWorkItem(ctx, caller, current) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
			}
			if entry.EmailMessageId != "" {
				for _, rows := range st.timelines {
					for _, other := range rows {
						if other.TenantId == wi.TenantId && other.EmailMessageId == entry.EmailMessageId {
							return nil, postgres.ErrTimelineDuplicate
						}
					}
				}
			}
		}
		seal, err := st.AppendAuditContext(ctx, sess, wi.TenantId, caller, "timeline.appended", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"entry_id": entry.Id, "visibility": vis.String()})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.timelines[wi.Id] = append(st.timelines[wi.Id], entry)
		}
		return &v1.AppendTimelineEntryResponse{Entry: proto.CloneOf(entry), AuditSeal: seal, Consistency: st.nextConsistency()}, nil
	})
}

func (s *ControlPlaneServer) ListTimelineEntries(ctx context.Context, req *connect.Request[v1.ListTimelineEntriesRequest]) (*connect.Response[v1.ListTimelineEntriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermReadPortal, false, minZed)
	if lErr != nil {
		return nil, lErr
	}
	var out []*v1.TimelineEntry
	if db := s.State.PGStore; db != nil {
		out, err = db.ListTimelineEntries(ctx, sess, wi.TenantId, wi.Id)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		out = CloneSlice(s.State.timelines[wi.Id])
		s.State.mu.RUnlock()
		slices.SortFunc(out, func(a, b *v1.TimelineEntry) int {
			if byTime := a.CreatedAt.AsTime().Compare(b.CreatedAt.AsTime()); byTime != 0 {
				return byTime
			}
			return strings.Compare(a.Id, b.Id)
		})
	}
	out = slices.DeleteFunc(out, func(e *v1.TimelineEntry) bool {
		return e.TenantId != wi.TenantId || e.WorkItemId != wi.Id || !CanViewVisibility(caller, e.Visibility)
	})
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListTimelineEntriesResponse{
		Entries: paged,
		Page:    pageResp,
	}), nil
}
