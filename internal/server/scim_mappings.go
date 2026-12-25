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
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) UpsertScimGroupRoleMapping(ctx context.Context, req *connect.Request[v1.UpsertScimGroupRoleMappingRequest]) (*connect.Response[v1.UpsertScimGroupRoleMappingResponse], error) {
	m := req.Msg
	scope, err := s.State.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	group := strings.ToLower(strings.TrimSpace(m.GroupId))
	rel := strings.TrimSpace(m.SpicedbRelation)
	if !id.IsUUID(group) || !slices.Contains(groupRelations, rel) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("select a provisioned SCIM group and a tenant role"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.PartyServiceUpsertScimGroupRoleMappingProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertScimGroupRoleMappingResponse, error) {
		now := timestamppb.Now()
		row := &v1.ScimGroupRoleMapping{Id: id.NewV7(), TenantId: scope.tenant, GroupId: group, SpicedbRelation: rel, CreatedAt: now, UpdatedAt: now}
		seal, err := s.State.assignScimRole(ctx, scope, row)
		if err != nil {
			return nil, err
		}
		return &v1.UpsertScimGroupRoleMappingResponse{Mapping: row, AuditSeal: seal}, nil
	})
}
func (s *State) assignScimRole(ctx context.Context, scope tenantScope, row *v1.ScimGroupRoleMapping) (*v1.AuditSeal, error) {
	if s.PGStore != nil {
		if err := s.PGStore.UpsertScimGroupRoleMapping(ctx, scope.session, row); err != nil {
			return nil, err
		}
		return s.applyScimRole(ctx, scope, row, false)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tenant := scope.tenant
	if err := s.checkDirectoryLocked(tenant); err != nil {
		return nil, err
	}
	found := false
	for _, rec := range s.scimExternalIds[tenant] {
		if rec.ResourceKind == "Group" && rec.Active && rec.InternalEntityID == row.GroupId {
			found = true
			break
		}
	}
	if !found {
		return nil, pgx.ErrNoRows
	}
	list := s.scimGroupMappings[tenant]
	idx := slices.IndexFunc(list, func(v *v1.ScimGroupRoleMapping) bool {
		return v.GroupId == row.GroupId && v.SpicedbRelation == row.SpicedbRelation
	})
	if idx >= 0 {
		row.Id = list[idx].Id
		row.CreatedAt = proto.Clone(list[idx].CreatedAt).(*timestamppb.Timestamp)
	}
	seal, err := s.applyScimRole(ctx, scope, row, false)
	if err != nil {
		return nil, err
	}
	saved := proto.Clone(row).(*v1.ScimGroupRoleMapping)
	if idx >= 0 {
		list[idx] = saved
	} else {
		s.scimGroupMappings[tenant] = append(list, saved)
	}
	return seal, nil
}

func (s *ControlPlaneServer) DeleteScimGroupRoleMapping(ctx context.Context, req *connect.Request[v1.DeleteScimGroupRoleMappingRequest]) (*connect.Response[v1.DeleteScimGroupRoleMappingResponse], error) {
	m := req.Msg
	scope, err := s.State.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(strings.TrimSpace(m.MappingId))
	if !id.IsUUID(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid SCIM mapping ID is required"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.PartyServiceDeleteScimGroupRoleMappingProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteScimGroupRoleMappingResponse, error) {
		seal, err := s.State.removeScimRole(ctx, scope, key)
		if err != nil {
			return nil, err
		}
		return &v1.DeleteScimGroupRoleMappingResponse{AuditSeal: seal}, nil
	})
}

func (s *State) removeScimRole(ctx context.Context, scope tenantScope, key string) (*v1.AuditSeal, error) {
	tenant := scope.tenant
	if s.PGStore != nil {
		row, err := s.PGStore.DeleteScimGroupRoleMapping(ctx, scope.session, tenant, key)
		if err != nil {
			return nil, err
		}
		return s.applyScimRole(ctx, scope, row, true)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkDirectoryLocked(tenant); err != nil {
		return nil, err
	}
	list := s.scimGroupMappings[tenant]
	idx := slices.IndexFunc(list, func(v *v1.ScimGroupRoleMapping) bool { return v.Id == key })
	if idx < 0 {
		return nil, pgx.ErrNoRows
	}
	seal, err := s.applyScimRole(ctx, scope, list[idx], true)
	if err != nil {
		return nil, err
	}
	s.scimGroupMappings[tenant] = slices.Delete(list, idx, idx+1)
	return seal, nil
}

// A mapping owns exactly one team relation. Direct grants to users and the
// same role granted through a different group have independent lifetimes.
func (s *State) applyScimRole(ctx context.Context, scope tenantScope, row *v1.ScimGroupRoleMapping, remove bool) (*v1.AuditSeal, error) {
	rel := authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: scope.tenant, Relation: row.SpicedbRelation, SubjectType: authz.TypeTeam, SubjectID: row.GroupId, SubjectRelation: "membership"}
	if err := s.updateRelationships(ctx, scope.tenant, []authz.Relationship{rel}, remove); err != nil {
		return nil, err
	}
	action := "scim.group_mapping_upserted"
	if remove {
		action = "scim.group_mapping_deleted"
	}
	return s.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, action, "openmsp://scim_mapping/"+row.Id, map[string]any{"group_id": row.GroupId, "spicedb_relation": row.SpicedbRelation})
}

func (s *ControlPlaneServer) ListScimGroupRoleMappings(ctx context.Context, req *connect.Request[v1.ListScimGroupRoleMappingsRequest]) (*connect.Response[v1.ListScimGroupRoleMappingsResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermManageTenantAdmin, false)
	if err != nil {
		return nil, err
	}
	if db := s.State.PGStore; db != nil {
		rows, err := db.ListScimGroupRoleMappings(ctx, scope.session, scope.tenant)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return connect.NewResponse(rows), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	out := &v1.ListScimGroupRoleMappingsResponse{}
	for _, r := range s.State.scimExternalIds[scope.tenant] {
		if r.ResourceKind == "Group" && r.Active {
			out.Groups = append(out.Groups, &v1.ScimGroupOption{Id: r.InternalEntityID, DisplayName: r.DisplayLabel, ExternalId: r.ScimExternalID})
		}
	}
	for _, m := range s.State.scimGroupMappings[scope.tenant] {
		out.Mappings = append(out.Mappings, proto.Clone(m).(*v1.ScimGroupRoleMapping))
	}
	return connect.NewResponse(out), nil
}
