package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func overrideKey(tenantID, bpKey string, major int32) string {
	return fmt.Sprintf("%s|%s|%d", tenantID, bpKey, major)
}

func (s *ControlPlaneServer) overrideTarget(ctx context.Context, caller CallerPrincipal, tenant, key string, major int32) (*v1.TenantBlueprintOverride, postgres.SessionContext, error) {
	var sess postgres.SessionContext
	key = strings.TrimSpace(key)
	if !blueprint.ValidKey(key) || major <= 0 {
		return nil, sess, connect.NewError(connect.CodeInvalidArgument, errors.New("a blueprint key and positive major version are required"))
	}
	tenant = s.State.ResolveTenantIDContext(ctx, tenant)
	if err := s.State.CheckPermissionContext(ctx, caller, tenant, PermManageTenantAdmin, true); err != nil {
		return nil, sess, err
	}
	if s.State.PGStore != nil {
		var err error
		sess, err = s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenant, true)
		if err != nil {
			return nil, sess, err
		}
	}
	provider, _ := s.State.ProviderIDs()
	return &v1.TenantBlueprintOverride{TenantId: tenant, ProviderId: provider, BlueprintKey: key, CompatibleMajorVersion: major}, sess, nil
}

func checkOverrideIdentity(expected string, version int32) error {
	if !id.IsUUID(expected) || version < 1 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("supply the override ID and positive version from the same read"))
	}
	return nil
}

func validateOverrideBase(versions []*v1.Blueprint, ov *v1.TenantBlueprintOverride) error {
	published := selectCatalog(versions, ov.ProviderId, ov.TenantId).byMajor
	bp := published[edition{ov.BlueprintKey, ov.CompatibleMajorVersion}]
	if bp == nil {
		return connect.NewError(connect.CodeNotFound, errors.New("no published blueprint matches this tenant, key and major version"))
	}
	if ov.AutonomyCap > bp.MaxAutonomyTier {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("the override cannot raise the blueprint's maximum autonomy"))
	}
	if _, err := blueprint.MergeLayer2SchemaJSON(bp.JsonSchema, ov.SchemaSubtypePatchJson); err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	return nil
}

func (s *ControlPlaneServer) ApplyTenantBlueprintOverride(ctx context.Context, req *connect.Request[v1.ApplyTenantBlueprintOverrideRequest]) (*connect.Response[v1.ApplyTenantBlueprintOverrideResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m := req.Msg
	ov, sess, err := s.overrideTarget(ctx, caller, m.TenantId, m.BlueprintKey, m.CompatibleMajorVersion)
	if err != nil {
		return nil, err
	}
	if m.ExpectedOverrideId != "" || m.ExpectedOverrideVersion != nil {
		if err := checkOverrideIdentity(m.ExpectedOverrideId, m.GetExpectedOverrideVersion()); err != nil {
			return nil, err
		}
		ov.Id = m.ExpectedOverrideId
		ov.OverrideVersion = m.GetExpectedOverrideVersion()
	}
	if err := s.validateBlueprintCEL(m.CelGuardExtensions); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if m.AutonomyCap != nil && (*m.AutonomyCap < v1.AutonomyTier_AUTONOMY_TIER_DISABLED || *m.AutonomyCap > v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("choose a valid autonomy cap or omit it"))
	}
	ov.AutonomyCap = m.GetAutonomyCap()
	ov.CelGuardExtensions = proto.Clone(m.CelGuardExtensions).(*v1.BlueprintCelRules)
	ov.SchemaSubtypePatchJson = firstNonEmptyString(strings.TrimSpace(m.SchemaSubtypePatchJson), "{}")
	ov.Enabled = m.Enabled
	return runIdempotent(ctx, s.State, caller, ov.TenantId, openmspv1connect.CatalogServiceApplyTenantBlueprintOverrideProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.ApplyTenantBlueprintOverrideResponse, error) {
		db := s.State.PGStore
		key := overrideKey(ov.TenantId, ov.BlueprintKey, ov.CompatibleMajorVersion)
		var versions []*v1.Blueprint
		if db != nil {
			versions, err = db.LockOverrideBase(ctx, sess, ov.TenantId, ov.BlueprintKey)
			if err != nil {
				return nil, err
			}
		} else {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			versions = slices.Collect(maps.Values(s.State.blueprints))
		}
		if err := validateOverrideBase(versions, ov); err != nil {
			return nil, err
		}
		if db != nil {
			ov, err = db.UpsertTenantBlueprintOverride(ctx, sess, ov)
			if err != nil {
				return nil, err
			}
		} else {
			prev := s.State.overrides[key]
			if prev.GetId() != ov.Id || prev.GetOverrideVersion() != ov.OverrideVersion {
				return nil, postgres.ErrVersionConflict
			}
			if prev == nil {
				ov.Id = id.NewV7()
			}
			ov.OverrideVersion++
			ov.UpdatedAt = timestamppb.Now()
		}
		seal, err := s.sealOverride(ctx, sess, caller, "blueprint.override_applied", ov)
		if err != nil {
			return nil, err
		}
		if db == nil {
			s.State.overrides[key] = proto.Clone(ov).(*v1.TenantBlueprintOverride)
		}
		return &v1.ApplyTenantBlueprintOverrideResponse{Override: ov, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) sealOverride(ctx context.Context, sess postgres.SessionContext, caller CallerPrincipal, action string, ov *v1.TenantBlueprintOverride) (*v1.AuditSeal, error) {
	return s.State.AppendAuditContext(ctx, sess, ov.TenantId, caller, action, "openmsp://blueprint_override/"+ov.Id, map[string]any{
		"blueprint_key": ov.BlueprintKey, "major": ov.CompatibleMajorVersion, "version": ov.OverrideVersion,
	})
}

func (s *ControlPlaneServer) DeleteTenantBlueprintOverride(ctx context.Context, req *connect.Request[v1.DeleteTenantBlueprintOverrideRequest]) (*connect.Response[v1.DeleteTenantBlueprintOverrideResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m := req.Msg
	ov, sess, err := s.overrideTarget(ctx, caller, m.TenantId, m.BlueprintKey, m.CompatibleMajorVersion)
	if err != nil {
		return nil, err
	}
	if err := checkOverrideIdentity(m.ExpectedOverrideId, m.ExpectedOverrideVersion); err != nil {
		return nil, err
	}
	ov.Id = m.ExpectedOverrideId
	ov.OverrideVersion = m.ExpectedOverrideVersion
	return runIdempotent(ctx, s.State, caller, ov.TenantId, openmspv1connect.CatalogServiceDeleteTenantBlueprintOverrideProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteTenantBlueprintOverrideResponse, error) {
		db := s.State.PGStore
		key := overrideKey(ov.TenantId, ov.BlueprintKey, ov.CompatibleMajorVersion)
		if db != nil {
			if err := db.DeleteTenantBlueprintOverride(ctx, sess, ov); err != nil {
				return nil, err
			}
		} else {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			prev := s.State.overrides[key]
			if prev.GetId() != ov.Id || prev.GetOverrideVersion() != ov.OverrideVersion {
				return nil, postgres.ErrVersionConflict
			}
		}
		seal, err := s.sealOverride(ctx, sess, caller, "blueprint.override_deleted", ov)
		if err != nil {
			return nil, err
		}
		if db == nil {
			delete(s.State.overrides, key)
		}
		return &v1.DeleteTenantBlueprintOverrideResponse{AuditSeal: seal}, nil
	})
}
