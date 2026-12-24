package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/tenancy"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) InitiateTenantOffboarding(ctx context.Context, req *connect.Request[v1.InitiateTenantOffboardingRequest]) (*connect.Response[v1.InitiateTenantOffboardingResponse], error) {
	m := req.Msg
	scope, err := s.State.tenantScope(ctx, req.Header(), m.TenantId, PermManageTenantAdmin, true)
	if err != nil {
		return nil, err
	}
	if scope.caller.Role != "msp_lead" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("msp_lead role required for tenant offboarding"))
	}
	if strings.TrimSpace(m.IdempotencyKey) == "" || m.ExpectedVersion < 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key and reviewed tenant version are required"))
	}
	tenant, caller, sess := scope.tenant, scope.caller, scope.session
	return runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.PartyServiceInitiateTenantOffboardingProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.InitiateTenantOffboardingResponse, error) {
		const action = "tenant.offboarding_initiated"
		target := "openmsp://tenant/" + tenant
		fields := map[string]any{"shred_kek": m.ShredOpenbaoTransitKek, "expected_version": m.ExpectedVersion}
		if db := s.State.PGStore; db != nil {
			if err := db.BeginTenantOffboarding(ctx, sess, tenant, m.ExpectedVersion, m.ShredOpenbaoTransitKek); err != nil {
				return nil, err
			}
			seal, err := s.State.AppendAuditContext(ctx, sess, tenant, caller, action, target, fields)
			if err != nil {
				return nil, err
			}
			status := v1.TenantStatus_TENANT_STATUS_OFFBOARDING
			if m.ShredOpenbaoTransitKek {
				teams, err := db.ListTeamsByTenant(ctx, sess, tenant)
				if err != nil {
					return nil, err
				}
				if err := s.State.retireTenantAccess(ctx, tenant, teams); err != nil {
					return nil, err
				}
				if err := s.State.submitDelivery(ctx, tenant, commandDelivery{Action: "shred_tenant"}); err != nil {
					return nil, err
				}
				status = v1.TenantStatus_TENANT_STATUS_SHREDDED
			}
			return &v1.InitiateTenantOffboardingResponse{Status: status, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		t := s.State.tenants[tenant]
		if t == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		if t.IsProviderRootInfra {
			return nil, tenancy.ErrProtectedTenant
		}
		if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
			return nil, tenancy.ErrDirectoryClosed
		}
		if t.Version != m.ExpectedVersion {
			return nil, postgres.ErrVersionConflict
		}
		if m.ShredOpenbaoTransitKek {
			now := time.Now().UTC()
			for _, entry := range s.State.subjects[tenant] {
				if !entry.Resolved.GetIsShredded() && entry.NIS2HoldAt != nil && now.Before(*entry.NIS2HoldAt) {
					return nil, tenancy.ErrForensicHold
				}
			}
		}
		seal := s.State.appendAuditLocked(tenant, caller, action, target, fields)
		if t.Status != v1.TenantStatus_TENANT_STATUS_OFFBOARDING {
			t.Status = v1.TenantStatus_TENANT_STATUS_OFFBOARDING
			t.Version++
			t.UpdatedAt = timestamppb.Now()
		}
		if m.ShredOpenbaoTransitKek {
			if err := s.State.shredTenantLocked(ctx, tenant); err != nil {
				return nil, err
			}
			t.Status = v1.TenantStatus_TENANT_STATUS_SHREDDED
			t.Version++
			t.UpdatedAt = timestamppb.Now()
			s.State.emitDeltaLocked(tenant, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
		}
		return &v1.InitiateTenantOffboardingResponse{Status: t.Status, AuditSeal: seal}, nil
	})
}

func (s *State) checkDirectoryLocked(tenant string) error {
	return tenancy.CheckDirectory(s.tenants[tenant].GetStatus())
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
	delete(s.scimExternalIds, tenant)
	delete(s.scimTokens, tenant)
	delete(s.scimGroupMappings, tenant)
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
		if task.TenantID == tenant {
			task.cancel(time.Now().UTC())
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
