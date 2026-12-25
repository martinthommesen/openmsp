package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Only client roles accept a group membership as their subject. The two
// additional user roles require an MSP caller and an individual subject.
var groupRelations = []string{"client_admin", "client_operator", "client_approver", "client_requester", "client_lockbox_approver"}
var userPartyRelations = append(slices.Clone(groupRelations), "eligible_jit_operator", "msp_jit_peer_approver")

func (s *State) partyCommandScope(ctx context.Context, h http.Header, tenant, key string) (tenantScope, error) {
	if strings.TrimSpace(key) == "" {
		return tenantScope{}, connect.NewError(connect.CodeInvalidArgument, errors.New("an idempotency key is required"))
	}
	return s.tenantScope(ctx, h, tenant, PermManageTenantAdmin, true)
}

func (s *State) managedTeamLocked(tenant, team string) bool {
	for _, g := range s.scimExternalIds[tenant] {
		if g.ResourceKind == "Group" && g.InternalEntityID == team {
			return true
		}
	}
	return false
}

func (s *State) manualTeamLocked(tenant, team string) error {
	if !slices.ContainsFunc(s.teams[tenant], func(t *v1.Team) bool { return t.Id == team }) {
		return pgx.ErrNoRows
	}
	if s.managedTeamLocked(tenant, team) {
		return postgres.ErrManagedTeam
	}
	return nil
}

func (s *ControlPlaneServer) UpsertTeam(ctx context.Context, req *connect.Request[v1.UpsertTeamRequest]) (*connect.Response[v1.UpsertTeamResponse], error) {
	m := req.Msg
	scope, err := s.State.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	slug := strings.TrimSpace(m.Slug)
	if slug == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("team slug is required"))
	}
	displayName := strings.TrimSpace(m.DisplayName)
	if displayName == "" {
		displayName = slug
	}
	webhookURL := strings.TrimSpace(m.PagingWebhook)
	if webhookURL != "" {
		requireHTTPS := s.State.Config.Profile == "production-ha"
		blockPrivate := !s.State.AllowLoopbackWebhooksForTest
		if vErr := ValidateHubCallbackURLAtRegistration(webhookURL, requireHTTPS, blockPrivate); vErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid paging_webhook: %w", vErr))
		}
	}
	secretRef := strings.TrimSpace(m.PagingWebhookSecretRefUri)
	if secretRef != "" {
		expectedPrefix := "openbao://tenants/" + scope.tenant + "/"
		if strings.Contains(secretRef, "..") || strings.Contains(secretRef, "\\") || strings.Contains(secretRef, "%") || !strings.HasPrefix(secretRef, expectedPrefix) || len(secretRef) <= len(expectedPrefix) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("paging_webhook_secret_ref_uri must begin with %q without path traversal", expectedPrefix))
		}
	}

	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.PartyServiceUpsertTeamProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertTeamResponse, error) {
		st, tenant := s.State, scope.tenant
		tm := &v1.Team{Id: id.NewV7(), TenantId: tenant, Slug: slug, DisplayName: displayName, PagingWebhook: webhookURL, PagingWebhookSecretRefUri: secretRef, CreatedAt: timestamppb.Now()}
		idx := -1
		if db := st.PGStore; db != nil {
			if err := db.UpsertTeam(ctx, scope.session, tm); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			idx = slices.IndexFunc(st.teams[tenant], func(t *v1.Team) bool { return t.Slug == slug })
			if idx >= 0 {
				prev := st.teams[tenant][idx]
				if st.managedTeamLocked(tenant, prev.Id) {
					return nil, postgres.ErrManagedTeam
				}
				tm.Id, tm.CreatedAt = prev.Id, prev.CreatedAt
			}
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "team.upserted", "openmsp://team/"+tm.Id, map[string]any{"slug": slug})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			saved := proto.Clone(tm).(*v1.Team)
			if idx < 0 {
				st.teams[tenant] = append(st.teams[tenant], saved)
			} else {
				st.teams[tenant][idx] = saved
			}
		}
		return &v1.UpsertTeamResponse{Team: tm, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListTeams(ctx context.Context, req *connect.Request[v1.ListTeamsRequest]) (*connect.Response[v1.ListTeamsResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	var rows []*v1.Team
	if db := s.State.PGStore; db != nil {
		rows, err = db.ListTeamsByTenant(ctx, scope.session, scope.tenant)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		rows = CloneSlice(s.State.teams[scope.tenant])
		s.State.mu.RUnlock()
	}
	result, page, err := paginateSlice(rows, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListTeamsResponse{Teams: result, Page: page}), nil
}

func (s *ControlPlaneServer) ListPartyRoles(ctx context.Context, req *connect.Request[v1.ListPartyRolesRequest]) (*connect.Response[v1.ListPartyRolesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	var rows []*v1.PartyRole
	if db := s.State.PGStore; db != nil {
		rows, err = db.ListPartyRoles(ctx, scope.session, scope.tenant)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		rows = CloneSlice(s.State.partyRoles[scope.tenant])
		s.State.mu.RUnlock()
	}
	result, page, err := paginateSlice(rows, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListPartyRolesResponse{PartyRoles: result, Page: page}), nil
}

func (s *ControlPlaneServer) DeleteTeam(ctx context.Context, req *connect.Request[v1.DeleteTeamRequest]) (*connect.Response[v1.DeleteTeamResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenant, team := scope.tenant, strings.ToLower(strings.TrimSpace(m.TeamId))
	if !id.IsUUID(team) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid team ID is required"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.PartyServiceDeleteTeamProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteTeamResponse, error) {
		if db := st.PGStore; db != nil {
			if err := db.DeleteTeam(ctx, scope.session, tenant, team); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			if err := st.manualTeamLocked(tenant, team); err != nil {
				return nil, err
			}
			if st.teamHasPagingLocked(tenant, team) {
				return nil, postgres.ErrTeamReferenced
			}
		}
		if err := st.submitDelivery(ctx, tenant, commandDelivery{Action: "purge_team", Team: team}); err != nil {
			return nil, err
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "team.deleted", "openmsp://team/"+team, map[string]any{"team_id": team})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.teams[tenant] = slices.DeleteFunc(st.teams[tenant], func(t *v1.Team) bool { return t.Id == team })
			st.clearAssignmentLocked(tenant, authz.TypeTeam, team)
		}
		return &v1.DeleteTeamResponse{AuditSeal: seal}, nil
	})
}

func (s *State) checkGrantLocked(tenant, user string) error {
	if entry := s.subjects[tenant][user]; entry != nil && (entry.Resolved.GetIsShredded() || entry.directoryDisabled) {
		return postgres.ErrInactiveSubject
	}
	return nil
}

func (s *ControlPlaneServer) SetTeamMember(ctx context.Context, req *connect.Request[v1.SetTeamMemberRequest]) (*connect.Response[v1.SetTeamMemberResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenant, team := scope.tenant, strings.ToLower(strings.TrimSpace(m.TeamId))
	member := strings.ToLower(strings.TrimSpace(m.SubjectPseudonymId))
	if !id.IsUUID(team) || !id.IsUUID(member) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid team and subject IDs are required"))
	}
	relation := "member"
	if m.IsLead {
		relation = "lead"
	}
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.PartyServiceSetTeamMemberProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.SetTeamMemberResponse, error) {
		if db := st.PGStore; db != nil {
			if err := db.LockTeamMemberChange(ctx, scope.session, tenant, team, member, m.Remove); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			if !m.Remove {
				if err := st.checkGrantLocked(tenant, member); err != nil {
					return nil, err
				}
			}
			if err := st.manualTeamLocked(tenant, team); err != nil {
				return nil, err
			}
		}
		tuple := authz.Relationship{ResourceType: authz.TypeTeam, ResourceID: team, Relation: relation, SubjectType: authz.TypeUser, SubjectID: member}
		if err := st.updateRelationships(ctx, tenant, []authz.Relationship{tuple}, m.Remove); err != nil {
			return nil, err
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "team.member_updated", "openmsp://team/"+team, map[string]any{"subject": member, "relation": relation, "remove": m.Remove})
		if err != nil {
			return nil, err
		}
		return &v1.SetTeamMemberResponse{AuditSeal: seal, Consistency: st.nextConsistency()}, nil
	})
}

func (s *State) applyPartyRole(ctx context.Context, scope tenantScope, role *v1.PartyRole, remove bool) (*v1.AuditSeal, error) {
	subType := authz.TypeUser
	if role.SpicedbRelation == "active_agent" {
		subType = authz.TypeAgentPrincipal
	} else if !slices.Contains(userPartyRelations, role.SpicedbRelation) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("unrecognized party role"))
	}
	tuple := authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: scope.tenant, Relation: role.SpicedbRelation, SubjectType: subType, SubjectID: role.EngagedSubjectId}
	if err := s.updateRelationships(ctx, scope.tenant, []authz.Relationship{tuple}, remove); err != nil {
		return nil, err
	}
	action := "party_role.upserted"
	if remove {
		action = "party_role.revoked"
	}
	return s.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, action, "openmsp://party_role/"+role.Id, map[string]any{"relation": role.SpicedbRelation, "subject": role.EngagedSubjectId})
}

func (s *ControlPlaneServer) UpsertPartyRole(ctx context.Context, req *connect.Request[v1.UpsertPartyRoleRequest]) (*connect.Response[v1.UpsertPartyRoleResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenant, user := scope.tenant, strings.ToLower(strings.TrimSpace(m.EngagedSubjectId))
	rel := strings.TrimSpace(m.SpicedbRelation)
	if !id.IsUUID(user) || (rel != "active_agent" && !slices.Contains(userPartyRelations, rel)) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid subject ID and an assignable tenant relation are required"))
	}
	if !scope.caller.IsMSP() && rel != "active_agent" && !slices.Contains(groupRelations, rel) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may grant JIT eligibility or peer approval"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.PartyServiceUpsertPartyRoleProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertPartyRoleResponse, error) {
		role := &v1.PartyRole{Id: id.NewV7(), TenantId: tenant, RoleName: strings.TrimSpace(m.RoleName), EngagedSubjectId: user, SpicedbRelation: rel, Status: "approved", CreatedAt: timestamppb.Now()}
		idx := -1
		if db := st.PGStore; db != nil {
			if err := db.UpsertPartyRole(ctx, scope.session, role); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			if err := st.checkGrantLocked(tenant, user); err != nil {
				return nil, err
			}
			idx = slices.IndexFunc(st.partyRoles[tenant], func(r *v1.PartyRole) bool {
				return r.EngagedSubjectId == user && r.SpicedbRelation == rel && r.Status == "approved"
			})
			if idx >= 0 {
				prev := st.partyRoles[tenant][idx]
				role.Id, role.CreatedAt = prev.Id, prev.CreatedAt
			}
		}
		seal, err := st.applyPartyRole(ctx, scope, role, false)
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			saved := proto.Clone(role).(*v1.PartyRole)
			if idx < 0 {
				st.partyRoles[tenant] = append(st.partyRoles[tenant], saved)
			} else {
				st.partyRoles[tenant][idx] = saved
			}
		}
		return &v1.UpsertPartyRoleResponse{PartyRole: role, AuditSeal: seal, Consistency: st.nextConsistency()}, nil
	})
}

func (s *ControlPlaneServer) RevokePartyRole(ctx context.Context, req *connect.Request[v1.RevokePartyRoleRequest]) (*connect.Response[v1.RevokePartyRoleResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenant, key := scope.tenant, strings.ToLower(strings.TrimSpace(m.PartyRoleId))
	if !id.IsUUID(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid party role ID is required"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.PartyServiceRevokePartyRoleProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.RevokePartyRoleResponse, error) {
		var role *v1.PartyRole
		if db := st.PGStore; db != nil {
			var err error
			role, err = db.RevokePartyRole(ctx, scope.session, tenant, key)
			if err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			idx := slices.IndexFunc(st.partyRoles[tenant], func(r *v1.PartyRole) bool { return r.Id == key && r.Status == "approved" })
			if idx < 0 {
				return nil, pgx.ErrNoRows
			}
			role = st.partyRoles[tenant][idx]
		}
		seal, err := st.applyPartyRole(ctx, scope, role, true)
		if err != nil {
			return nil, err
		}
		role.Status = "revoked"
		return &v1.RevokePartyRoleResponse{AuditSeal: seal, Consistency: st.nextConsistency()}, nil
	})
}

func (st *State) clearAssignmentLocked(tenant, kind, objectID string) {
	now := timestamppb.Now()
	for _, wi := range st.workItems {
		if wi.TenantId != tenant {
			continue
		}
		switch {
		case kind == authz.TypeTeam && wi.AssignedTeamId == objectID:
			wi.AssignedTeamId = ""
		case kind == authz.TypeSubUnit && wi.SubUnitId == objectID:
			wi.SubUnitId = ""
		default:
			continue
		}
		wi.Version++
		wi.UpdatedAt = now
		st.emitDeltaLocked(tenant, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
	}
}

func (s *ControlPlaneServer) UpsertSubUnit(ctx context.Context, req *connect.Request[v1.UpsertSubUnitRequest]) (*connect.Response[v1.UpsertSubUnitResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenant := scope.tenant
	unit := &v1.SubUnit{TenantId: tenant, Slug: strings.TrimSpace(m.Slug), Name: strings.TrimSpace(m.Name), UnitKind: firstNonEmptyString(m.UnitKind, "department")}
	if unit.Slug == "" || unit.Name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a sub-unit slug and name are required"))
	}
	switch unit.UnitKind {
	case "department", "site", "subsidiary", "environment":
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid sub-unit kind"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.PartyServiceUpsertSubUnitProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertSubUnitResponse, error) {
		idx := -1
		if db := st.PGStore; db != nil {
			if _, err := db.UpsertSubUnit(ctx, scope.session, unit); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			idx = slices.IndexFunc(st.subUnits[tenant], func(row *v1.SubUnit) bool { return row.Slug == unit.Slug })
			if idx < 0 {
				unit.Id, unit.CreatedAt = st.nextID("su"), timestamppb.Now()
			} else {
				row := st.subUnits[tenant][idx]
				unit.Id, unit.CreatedAt = row.Id, row.CreatedAt
			}
		}
		if err := st.updateRelationships(ctx, tenant, []authz.Relationship{{ResourceType: authz.TypeSubUnit, ResourceID: unit.Id, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenant}}, false); err != nil {
			return nil, err
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "subunit.upserted", "openmsp://subunit/"+unit.Id, map[string]any{"slug": unit.Slug})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			row := proto.Clone(unit).(*v1.SubUnit)
			if idx < 0 {
				st.subUnits[tenant] = append(st.subUnits[tenant], row)
			} else {
				st.subUnits[tenant][idx] = row
			}
		}
		return &v1.UpsertSubUnitResponse{SubUnit: unit, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListSubUnits(ctx context.Context, req *connect.Request[v1.ListSubUnitsRequest]) (*connect.Response[v1.ListSubUnitsResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	var rows []*v1.SubUnit
	if db := s.State.PGStore; db != nil {
		rows, err = db.ListSubUnits(ctx, scope.session, scope.tenant)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		rows = CloneSlice(s.State.subUnits[scope.tenant])
		s.State.mu.RUnlock()
		sort.Slice(rows, func(i, j int) bool { return rows[i].Slug < rows[j].Slug })
	}
	page, info, err := paginateSlice(rows, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListSubUnitsResponse{SubUnits: page, Page: info}), nil
}

func (s *ControlPlaneServer) DeleteSubUnit(ctx context.Context, req *connect.Request[v1.DeleteSubUnitRequest]) (*connect.Response[v1.DeleteSubUnitResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.partyCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenant, unit := scope.tenant, strings.ToLower(strings.TrimSpace(m.SubUnitId))
	if !id.IsUUID(unit) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid sub-unit ID is required"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.PartyServiceDeleteSubUnitProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteSubUnitResponse, error) {
		idx := -1
		if db := st.PGStore; db != nil {
			if err := db.DeleteSubUnit(ctx, scope.session, tenant, unit); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			idx = slices.IndexFunc(st.subUnits[tenant], func(row *v1.SubUnit) bool { return row.Id == unit })
			if idx < 0 {
				return nil, pgx.ErrNoRows
			}
		}
		if err := st.submitDelivery(ctx, tenant, commandDelivery{Action: "purge_sub_unit", Unit: unit}); err != nil {
			return nil, err
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "subunit.deleted", "openmsp://subunit/"+unit, map[string]any{"deleted": unit})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.subUnits[tenant] = slices.Delete(st.subUnits[tenant], idx, idx+1)
			st.clearAssignmentLocked(tenant, authz.TypeSubUnit, unit)
		}
		return &v1.DeleteSubUnitResponse{AuditSeal: seal}, nil
	})
}
