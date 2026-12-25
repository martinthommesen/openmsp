package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/subject"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func writeSCIMSaveError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scim.ErrUnknownMember):
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", scim.ErrUnknownMember.Error())
	case errors.Is(err, postgres.ErrVersionConflict):
		writeSCIMError(w, http.StatusConflict, "", "The resource changed. Read it again before retrying.")
	case errors.Is(err, subject.ErrIdentityConflict), errors.Is(err, subject.ErrErased), isPostgresUniqueViolation(err):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "The requested identity is unavailable.")
	default:
		writeSCIMError(w, http.StatusServiceUnavailable, "", "Directory unavailable")
	}
}

func (s *State) resolveSCIMProfiles(ctx context.Context, sess postgres.SessionContext, tenant string, records []scim.Identity, cache map[string]*v1.ResolvedSubject) error {
	var ids []string
	for _, rec := range records {
		if cache[rec.InternalEntityID] == nil {
			ids = append(ids, rec.InternalEntityID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	found, err := s.resolveSubjects(ctx, sess, tenant, ids, "")
	if err != nil {
		return err
	}
	if len(found) != len(ids) {
		return postgres.ErrVersionConflict
	}
	for _, profile := range found {
		if profile.IsShredded {
			return postgres.ErrVersionConflict
		}
		cache[profile.SubjectPseudonymId] = profile
	}
	return nil
}

func (s *State) readSCIMUser(ctx context.Context, sess postgres.SessionContext, rec scim.Identity) (*v1.ResolvedSubject, error) {
	cache := map[string]*v1.ResolvedSubject{}
	if err := s.resolveSCIMProfiles(ctx, sess, rec.TenantID, []scim.Identity{rec}, cache); err != nil {
		return nil, err
	}
	return cache[rec.InternalEntityID], nil
}

func (s *ControlPlaneServer) updateSCIMUser(ctx context.Context, w http.ResponseWriter, sess postgres.SessionContext, rec scim.Identity, display, email string, current *v1.ResolvedSubject) {
	saved, resolved, err := s.State.saveSCIMUser(ctx, sess, rec, display, email, current)
	if err != nil {
		writeSCIMSaveError(w, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, formatSCIMUserResource(saved, resolved))
}

// Validate immutable IDs and the directory snapshot before changing either
// the profile or the team. A retry of POST cannot overwrite an existing entry.
func (s *State) stageIdentityLocked(rec *scim.Identity) (int, error) {
	if err := s.checkDirectoryLocked(rec.TenantID); err != nil {
		return -1, err
	}
	index := -1
	for i, existing := range s.scimExternalIds[rec.TenantID] {
		if existing.ResourceKind != rec.ResourceKind {
			continue
		}
		if rec.ID != "" && rec.ID == existing.ID {
			if rec.InternalEntityID != existing.InternalEntityID || !rec.UpdatedAt.Equal(existing.UpdatedAt) {
				return -1, postgres.ErrVersionConflict
			}
			index = i
		} else if existing.InternalEntityID == rec.InternalEntityID || strings.EqualFold(existing.ScimExternalID, rec.ScimExternalID) {
			return -1, subject.ErrIdentityConflict
		}
	}
	now := time.Now().UTC()
	if rec.ID == "" {
		rec.ID = id.NewV7()
		rec.CreatedAt = now
	} else if index < 0 {
		return -1, postgres.ErrVersionConflict
	}
	if !rec.UpdatedAt.Before(now) {
		now = rec.UpdatedAt.Add(time.Nanosecond)
	}
	rec.UpdatedAt = now
	return index, nil
}

func (s *State) commitIdentityLocked(rec scim.Identity, index int) {
	list := s.scimExternalIds[rec.TenantID]
	rec.MemberIDs = slices.Clone(rec.MemberIDs)
	if index >= 0 {
		list[index] = rec
	} else {
		list = append(list, rec)
	}
	s.scimExternalIds[rec.TenantID] = list
}

// SCIM identities, access changes and the audit entry have one commit point.
// The memory implementation serializes those steps under the same directory lock.
func (s *State) writeSCIM(ctx context.Context, sess postgres.SessionContext, fn func(context.Context) error) error {
	if s.PGStore == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.checkDirectoryLocked(sess.WriteTenantID); err != nil {
			return err
		}
		return fn(ctx)
	}
	op, err := s.PGStore.WithDeliveries(ctx, sess, fn)
	if err != nil {
		return err
	}
	return s.completeCommand(ctx, op)
}

func (s *State) auditSCIM(ctx context.Context, sess postgres.SessionContext, action, target string, fields map[string]any) error {
	caller := CallerPrincipal{SubjectID: sess.ActorPseudonymID, Role: sess.ActorRole, BoundTenantID: sess.WriteTenantID}
	_, err := s.AppendAuditContext(ctx, sess, sess.WriteTenantID, caller, action, target, fields)
	return err
}

func (s *State) saveSCIMUser(ctx context.Context, sess postgres.SessionContext, rec scim.Identity, display, email string, current *v1.ResolvedSubject) (scim.Identity, *v1.ResolvedSubject, error) {
	r := subject.Registration{ID: rec.InternalEntityID, ExternalID: rec.ScimExternalID, DisplayName: display, Email: email, Guest: current.GetIsExternalGuest()}
	if email != "" {
		r.EmailHMAC = crypto.BlindEmailHMAC(s.emailPepper, rec.TenantID, email)
	}
	expected := current.GetProfileVersion()
	rec.DisplayLabel = ""
	var profile *v1.ResolvedSubject
	err := s.writeSCIM(ctx, sess, func(ctx context.Context) error {
		var err error
		var entry *subjectVaultEntry
		var idx int
		if db := s.PGStore; db != nil {
			rec, profile, err = db.SaveSCIMUser(ctx, sess, rec, r, expected)
		} else {
			idx, err = s.stageIdentityLocked(&rec)
			if err != nil {
				return err
			}
			entry, err = s.stageSubjectLocked(rec.TenantID, r, expected)
			if err == nil {
				profile = entry.Resolved
				rec.InternalEntityID = profile.SubjectPseudonymId
			}
		}
		if err != nil {
			return err
		}
		action := "scim.user_provisioned"
		if expected > 0 {
			action = "scim.user_updated"
		}
		if !rec.Active {
			action = "scim.user_deprovisioned"
			if err := s.withdrawDirectoryAccess(ctx, sess, rec.TenantID, rec.InternalEntityID, scim.Withdrawal{}); err != nil {
				return err
			}
		}
		if err := s.auditSCIM(ctx, sess, action, "openmsp://subject/"+rec.InternalEntityID, map[string]any{"subject_pseudonym_id": rec.InternalEntityID, "active": rec.Active}); err != nil {
			return err
		}
		if entry != nil {
			entry.directoryHistory.record(rec.UpdatedAt, rec.Active)
			entry.directoryDisabled = !rec.Active
			s.subjects[rec.TenantID][rec.InternalEntityID] = entry
			s.commitIdentityLocked(rec, idx)
		}
		return nil
	})
	return rec, profile, err
}

func (s *State) deleteSCIMUser(ctx context.Context, sess postgres.SessionContext, rec scim.Identity) error {
	return s.writeSCIM(ctx, sess, func(ctx context.Context) error {
		if err := s.withdrawDirectoryAccess(ctx, sess, rec.TenantID, rec.InternalEntityID, scim.Withdrawal{RemoveUser: true, Reviewed: &rec}); err != nil {
			return err
		}
		return s.auditSCIM(ctx, sess, "scim.user_deleted", "openmsp://subject/"+rec.InternalEntityID, map[string]any{"subject_pseudonym_id": rec.InternalEntityID})
	})
}

func (s *State) saveSCIMGroup(ctx context.Context, sess postgres.SessionContext, rec scim.Identity, previous []string) (scim.Identity, error) {
	members, err := scim.MemberIDs(rec.MemberIDs)
	if err != nil {
		return rec, err
	}
	rec.MemberIDs = members
	action := "scim.group_updated"
	if rec.ID == "" {
		action = "scim.group_provisioned"
	}
	err = s.writeSCIM(ctx, sess, func(ctx context.Context) error {
		if db := s.PGStore; db != nil {
			saved, err := db.SaveSCIMGroup(ctx, sess, rec)
			if err != nil {
				return err
			}
			rec = saved
			if err := s.syncTeamMembers(ctx, rec, previous); err != nil {
				return err
			}
		} else {
			saved, err := s.saveSCIMGroupLocked(ctx, rec, previous)
			if err != nil {
				return err
			}
			rec = saved
		}
		return s.auditSCIM(ctx, sess, action, "openmsp://team/"+rec.InternalEntityID, map[string]any{"member_count": len(rec.MemberIDs)})
	})
	return rec, err
}

func (s *State) syncTeamMembers(ctx context.Context, group scim.Identity, previous []string) error {
	// Apply only the changes to this team, with removals ahead of additions.
	rel := func(user string) authz.Relationship {
		return authz.Relationship{ResourceType: authz.TypeTeam, ResourceID: group.InternalEntityID, Relation: "member", SubjectType: authz.TypeUser, SubjectID: user}
	}
	before := make(map[string]bool, len(previous))
	for _, mid := range previous {
		before[mid] = true
	}
	var remove, add []authz.Relationship
	for _, mid := range group.MemberIDs {
		if !before[mid] {
			add = append(add, rel(mid))
		}
		delete(before, mid)
	}
	for mid := range before {
		remove = append(remove, rel(mid))
	}
	return s.writeRelationships(ctx, group.TenantID, authz.Changes{Delete: remove, Touch: add})
}

func (s *State) saveSCIMGroupLocked(ctx context.Context, rec scim.Identity, previous []string) (scim.Identity, error) {
	idx, err := s.stageIdentityLocked(&rec)
	if err != nil {
		return rec, err
	}
	tenant := rec.TenantID
	active := map[string]bool{}
	for _, user := range s.scimExternalIds[tenant] {
		if user.ResourceKind == "User" {
			entry := s.subjects[tenant][user.InternalEntityID]
			if entry != nil && !entry.Resolved.GetIsShredded() {
				active[user.InternalEntityID] = user.Active
			}
		}
	}
	rec.MemberIDs, err = scim.ActiveMembers(rec.MemberIDs, active)
	if err != nil {
		return rec, err
	}
	var team *v1.Team
	if idx < 0 {
		slug, alternative := rec.TeamSlugs()
		if s.findTeamLocked(tenant, slug) != nil {
			if s.findTeamLocked(tenant, alternative) != nil {
				return scim.Identity{}, subject.ErrIdentityConflict
			}
			slug = alternative
		}
		team = &v1.Team{Id: rec.InternalEntityID, TenantId: tenant, Slug: slug, CreatedAt: timestamppb.Now()}
	} else {
		team = s.findTeamLocked(tenant, rec.InternalEntityID)
		if team == nil {
			return scim.Identity{}, postgres.ErrVersionConflict
		}
	}
	if err := s.syncTeamMembers(ctx, rec, previous); err != nil {
		return rec, err
	}
	if idx < 0 {
		s.teams[tenant] = append(s.teams[tenant], team)
	}
	team.Version++
	team.DisplayName = rec.DisplayLabel
	s.commitIdentityLocked(rec, idx)
	return rec, nil
}

func (s *State) deleteSCIMGroup(ctx context.Context, sess postgres.SessionContext, rec scim.Identity) error {
	tenant, team := rec.TenantID, rec.InternalEntityID
	return s.writeSCIM(ctx, sess, func(ctx context.Context) error {
		var retained bool
		if db := s.PGStore; db != nil {
			var err error
			retained, err = db.DeleteSCIMGroup(ctx, sess, rec)
			if err != nil {
				return err
			}
		} else {
			if _, err := s.stageIdentityLocked(&rec); err != nil {
				return err
			}
			retained = s.teamInUseLocked(tenant, team)
		}
		if err := s.submitDelivery(ctx, tenant, commandDelivery{Action: "purge_team", Team: team}); err != nil {
			return err
		}
		if s.PGStore == nil {
			s.scimExternalIds[tenant] = slices.DeleteFunc(s.scimExternalIds[tenant], func(r scim.Identity) bool { return r.ID == rec.ID })
			s.scimGroupMappings[tenant] = slices.DeleteFunc(s.scimGroupMappings[tenant], func(m *v1.ScimGroupRoleMapping) bool { return m.GroupId == team })
			if retained {
				for _, row := range s.teams[tenant] {
					if row.Id == team {
						row.Version++
					}
				}
			} else {
				s.teams[tenant] = slices.DeleteFunc(s.teams[tenant], func(t *v1.Team) bool { return t.Id == team })
			}
		}
		return s.auditSCIM(ctx, sess, "scim.group_deleted", "openmsp://team/"+team, map[string]any{"team_retained": retained})
	})
}

func (s *State) teamInUseLocked(tenant, team string) bool {
	for _, item := range s.workItems {
		if item.TenantId == tenant && item.AssignedTeamId == team {
			return true
		}
	}
	return s.teamHasPagingLocked(tenant, team)
}

func (s *State) teamHasPagingLocked(tenant, team string) bool {
	return s.pagingReferencesLocked(tenant, "team_lead", team) || slices.ContainsFunc(s.oncallSchedules[tenant], func(row *v1.OnCallSchedule) bool { return row.TeamId == team }) ||
		slices.ContainsFunc(s.escalationPolicies[tenant], func(row *v1.EscalationPolicy) bool { return row.TeamId == team }) ||
		slices.ContainsFunc(s.incidentPages[tenant], func(row *v1.IncidentPage) bool { return row.TeamId == team })
}

// In memory the caller holds mu across the subject check and directory change.
// In PostgreSQL, erasure queues permission and cache revocation in its command.
func (s *State) withdrawDirectoryAccess(ctx context.Context, sess postgres.SessionContext, tenant, pid string, change scim.Withdrawal) error {
	var teams []*v1.Team
	if s.PGStore != nil {
		if err := s.PGStore.WithdrawDirectoryAccess(ctx, sess, tenant, pid, change); err != nil {
			return err
		}
		var err error
		teams, err = s.PGStore.ListTeamsByTenant(ctx, sess, tenant)
		if err != nil {
			return err
		}
	} else {
		if change.Reviewed != nil {
			checked := *change.Reviewed
			if _, err := s.stageIdentityLocked(&checked); err != nil {
				return err
			}
		}
		teams = s.teams[tenant]
	}
	var remove []authz.Relationship
	for _, rel := range userPartyRelations {
		remove = append(remove, authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: rel, SubjectType: authz.TypeUser, SubjectID: pid})
	}
	for _, team := range teams {
		for _, rel := range []string{"member", "lead"} {
			remove = append(remove, authz.Relationship{ResourceType: authz.TypeTeam, ResourceID: team.Id, Relation: rel, SubjectType: authz.TypeUser, SubjectID: pid})
		}
	}
	if err := s.updateRelationships(ctx, tenant, remove, true); err != nil {
		return err
	}
	if err := s.submitDelivery(ctx, tenant, commandDelivery{Action: "withdraw_directory_access", Actor: pid, EventID: id.NewV7()}); err != nil {
		return err
	}
	if s.PGStore != nil {
		return nil
	}

	now := time.Now().UTC()
	for _, pr := range s.partyRoles[tenant] {
		if pr.EngagedSubjectId == pid && pr.SpicedbRelation != "active_agent" {
			pr.Status = "revoked"
		}
	}
	delete(s.jitGrants, tenant+"|"+pid)
	s.scimExternalIds[tenant] = slices.DeleteFunc(s.scimExternalIds[tenant], func(rec scim.Identity) bool {
		return change.RemoveUser && rec.ResourceKind == "User" && rec.InternalEntityID == pid
	})
	for i := range s.scimExternalIds[tenant] {
		rec := &s.scimExternalIds[tenant][i]
		if rec.ResourceKind == "Group" && slices.Contains(rec.MemberIDs, pid) {
			rec.MemberIDs = slices.DeleteFunc(rec.MemberIDs, func(mid string) bool { return mid == pid })
			rec.UpdatedAt = now
		}
	}
	if entry := s.subjects[tenant][pid]; change.RemoveUser && entry != nil {
		entry.directoryDisabled = true
		entry.directoryHistory.record(now, false)
	}
	s.emitDeltaLocked(tenant, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
	return nil
}
