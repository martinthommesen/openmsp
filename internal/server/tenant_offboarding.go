package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) InitiateTenantOffboarding(ctx context.Context, req *connect.Request[v1.InitiateTenantOffboardingRequest]) (*connect.Response[v1.InitiateTenantOffboardingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role != "msp_lead" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("msp_lead role required for tenant offboarding"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceInitiateTenantOffboardingProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.InitiateTenantOffboardingResponse, error) {
		if s.State.PGStore != nil {
			t, exists, err := s.State.LookupTenantInternal(ctx, tenantID)
			if err != nil {
				return nil, err
			}
			if !exists || t == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
			}
			if t.IsProviderRootInfra {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("provider root_infra tenant cannot be offboarded or shredded"))
			}
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, t.Id, true)
			if sErr != nil {
				return nil, sErr
			}
			if !slices.Contains(sess.AuthorizedTenantIDs, t.Id) {
				return nil, tenantAccessDenied(t.Id)
			}
			wfID := "wf-offboard-" + t.Id
			seal, aErr := s.State.AppendAuditContext(ctx, sess, t.Id, caller, "tenant.offboarding_initiated", "openmsp://tenant/"+t.Id, map[string]any{"shred_kek": req.Msg.ShredOpenbaoTransitKek, "workflow_id": wfID})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			finalStatus := v1.TenantStatus_TENANT_STATUS_OFFBOARDING
			if err := s.State.PGStore.BeginTenantOffboarding(ctx, sess, t.Id); err != nil {
				return nil, err
			}
			if req.Msg.ShredOpenbaoTransitKek {
				teams, err := s.State.PGStore.ListTeamsByTenant(ctx, sess, t.Id)
				if err != nil {
					return nil, err
				}
				if err := s.State.retireTenantAccess(ctx, t.Id, teams); err != nil {
					return nil, err
				}
				if err := s.State.submitDelivery(ctx, t.Id, commandDelivery{Action: "shred_tenant"}); err != nil {
					return nil, err
				}
				finalStatus = v1.TenantStatus_TENANT_STATUS_SHREDDED
			}
			return &v1.InitiateTenantOffboardingResponse{
				Status:                        finalStatus,
				TemporalOffboardingWorkflowId: wfID,
				AuditSeal:                     seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		t, ok := s.State.tenants[tenantID]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		if t.IsProviderRootInfra {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("provider root_infra tenant cannot be offboarded or shredded"))
		}
		wfID := "wf-offboard-" + t.Id
		seal := s.State.appendAuditLocked(t.Id, caller, "tenant.offboarding_initiated", "openmsp://tenant/"+t.Id, map[string]any{"shred_kek": req.Msg.ShredOpenbaoTransitKek, "workflow_id": wfID})

		if t.Status != v1.TenantStatus_TENANT_STATUS_OFFBOARDING {
			t.Status = v1.TenantStatus_TENANT_STATUS_OFFBOARDING
			t.Version++
			t.UpdatedAt = timestamppb.Now()
		}
		if req.Msg.ShredOpenbaoTransitKek {
			if err := s.State.shredTenantLocked(ctx, t.Id); err != nil {
				return nil, err
			}
			t.Status = v1.TenantStatus_TENANT_STATUS_SHREDDED
			t.Version++
			t.UpdatedAt = timestamppb.Now()
			s.State.emitDeltaLocked(t.Id, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
		}
		return &v1.InitiateTenantOffboardingResponse{
			Status:                        t.Status,
			TemporalOffboardingWorkflowId: wfID,
			AuditSeal:                     seal,
		}, nil
	})
}

func (s *State) retireTenantAccess(ctx context.Context, tenant string, teams []*v1.Team) error {
	if err := s.submitDelivery(ctx, tenant, commandDelivery{Action: "revoke_tenant_jit"}); err != nil {
		return err
	}
	for _, team := range teams {
		if team != nil && team.Id != "" {
			if err := s.submitDelivery(ctx, tenant, commandDelivery{Action: "purge_team", Team: team.Id}); err != nil {
				return err
			}
		}
	}
	return s.submitDelivery(ctx, tenant, commandDelivery{Action: "purge_tenant"})
}

// Include pending uploads and orphans. Validate every key before the first
// deletion, including keys from the database and the object store itself.
func (s *State) purgeTenantAttachments(ctx context.Context, tenant string, tracked []string) error {
	if s.ObjectStore == nil {
		return errors.New("attachment storage unavailable")
	}
	prefix := "tenants/" + tenant + "/attachments/"
	bucket := s.ObjectStore.AttachmentsBucket()
	listed, err := s.ObjectStore.ListObjects(ctx, bucket, prefix)
	if err != nil {
		return fmt.Errorf("list attachments for tenant %s: %w", tenant, err)
	}
	keys := make(map[string]bool, len(listed)+len(tracked))
	for _, object := range listed {
		keys[object.Key] = true
	}
	for _, key := range tracked {
		keys[key] = true
	}
	for k := range keys {
		if !strings.HasPrefix(k, prefix) {
			return errors.New("attachment outside tenant prefix")
		}
	}
	for k := range keys {
		if err := s.ObjectStore.DeleteObject(ctx, bucket, k); err != nil {
			return fmt.Errorf("delete attachment during tenant offboarding: %w", err)
		}
	}
	return nil
}

func (s *State) shredTenantLocked(ctx context.Context, tenant string) error {
	var tracked []string
	for attID, att := range s.attachments {
		if att != nil && att.TenantId == tenant {
			tracked = append(tracked, attachment.Key(tenant, attID))
		}
	}
	if err := s.purgeTenantAttachments(ctx, tenant, tracked); err != nil {
		return err
	}
	if err := s.retireTenantAccess(ctx, tenant, s.teams[tenant]); err != nil {
		return err
	}
	if s.KMS == nil {
		return errors.New("tenant key service unavailable")
	}
	if err := s.KMS.ShredTenantKEK(ctx, tenant); err != nil {
		return err
	}
	for _, att := range s.attachments {
		if att != nil && att.TenantId == tenant {
			s.retireAttachmentLocked(att)
		}
	}
	for _, entry := range s.subjects[tenant] {
		clear(entry.DEK)
	}
	delete(s.subjects, tenant)
	for key, grant := range s.jitGrants {
		if grant.TenantID == tenant {
			delete(s.jitGrants, key)
		}
	}
	for _, binding := range s.connectors {
		if binding.TenantId == tenant {
			binding.Enabled = false
		}
	}
	for _, sub := range s.hubSubscriptions {
		if sub.TenantId == tenant {
			sub.Active = false
		}
	}
	for _, task := range s.edgeTasks {
		if task.TenantID == tenant && !task.Completed && !task.Failed {
			task.Cancelled = true
		}
	}
	for _, apr := range s.approvals {
		if apr.TenantId == tenant && apr.Status == "PENDING" {
			apr.Status = "EXPIRED"
			apr.ResolvedAt = timestamppb.Now()
			apr.Version++
		}
	}
	return nil
}
