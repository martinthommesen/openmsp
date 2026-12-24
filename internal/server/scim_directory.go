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

func (s *ControlPlaneServer) updateSCIMUser(ctx context.Context, w http.ResponseWriter, sess postgres.SessionContext, tokenID string, rec scim.Identity, display, email string, current *v1.ResolvedSubject) {
	saved, resolved, err := s.State.saveSCIMUser(ctx, sess, rec, display, email, current)
	if err != nil {
		writeSCIMSaveError(w, err)
		return
	}
	if !saved.Active {
		if err = s.deprovisionSCIMSubject(ctx, saved.TenantID, tokenID, saved.InternalEntityID); err != nil {
			writeSCIMSaveError(w, err)
			return
		}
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

func (s *State) saveSCIMUser(ctx context.Context, sess postgres.SessionContext, rec scim.Identity, display, email string, current *v1.ResolvedSubject) (scim.Identity, *v1.ResolvedSubject, error) {
	r := subject.Registration{ID: rec.InternalEntityID, ExternalID: rec.ScimExternalID, DisplayName: display, Email: email, Guest: current.GetIsExternalGuest()}
	if email != "" {
		r.EmailHMAC = crypto.BlindEmailHMAC(s.emailPepper, rec.TenantID, email)
	}
	expected := current.GetProfileVersion()
	rec.DisplayLabel = ""
	if s.PGStore != nil {
		return s.PGStore.SaveSCIMUser(ctx, sess, rec, r, expected)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.stageIdentityLocked(&rec)
	if err != nil {
		return scim.Identity{}, nil, err
	}
	res, err := s.registerSubjectLocked(rec.TenantID, r, expected)
	if err != nil {
		return scim.Identity{}, nil, err
	}
	s.subjects[rec.TenantID][res.SubjectPseudonymId].directoryHistory.record(rec.UpdatedAt, rec.Active)
	s.commitIdentityLocked(rec, idx)
	return rec, res, nil
}

func (s *State) saveSCIMGroup(ctx context.Context, sess postgres.SessionContext, rec scim.Identity) (scim.Identity, error) {
	if s.PGStore != nil {
		return s.PGStore.SaveSCIMGroup(ctx, sess, rec)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.stageIdentityLocked(&rec)
	if err != nil {
		return scim.Identity{}, err
	}
	tenant := rec.TenantID
	for _, mid := range rec.MemberIDs {
		if entry := s.subjects[tenant][mid]; entry != nil && entry.Resolved.GetIsShredded() {
			return scim.Identity{}, postgres.ErrVersionConflict
		}
	}
	for _, user := range s.scimExternalIds[tenant] {
		if user.ResourceKind == "User" && !user.Active && slices.Contains(rec.MemberIDs, user.InternalEntityID) {
			return scim.Identity{}, postgres.ErrVersionConflict
		}
	}
	slug, alternative := rec.TeamSlugs()
	var team *v1.Team
	var taken, conflict bool
	for _, other := range s.teams[tenant] {
		switch {
		case other.Id == rec.InternalEntityID:
			team = other
		case other.Slug == slug:
			taken = true
		case other.Slug == alternative:
			conflict = true
		}
	}
	if taken {
		slug = alternative
	}
	if taken && conflict {
		return scim.Identity{}, subject.ErrIdentityConflict
	}
	if team == nil {
		team = &v1.Team{Id: rec.InternalEntityID, TenantId: tenant, CreatedAt: timestamppb.Now()}
		s.teams[tenant] = append(s.teams[tenant], team)
	}
	team.Slug, team.DisplayName = slug, rec.DisplayLabel
	s.commitIdentityLocked(rec, idx)
	return rec, nil
}

// In memory the caller holds mu across the subject check and directory change.
// In PostgreSQL, erasure queues permission and cache revocation in its command.
func (s *State) withdrawDirectoryAccess(ctx context.Context, sess postgres.SessionContext, tenant, pid string, erase bool) error {
	var teams []*v1.Team
	if s.PGStore != nil {
		linked, err := s.PGStore.WithdrawDirectoryAccess(ctx, sess, tenant, pid, erase)
		if err != nil || !linked {
			return err
		}
		teams, err = s.PGStore.ListTeamsByTenant(ctx, sess, tenant)
		if err != nil {
			return err
		}
	} else {
		linked := slices.ContainsFunc(s.scimExternalIds[tenant], func(rec scim.Identity) bool {
			return rec.ResourceKind == "User" && rec.InternalEntityID == pid || rec.ResourceKind == "Group" && slices.Contains(rec.MemberIDs, pid)
		})
		if !linked {
			return nil
		}
		teams = s.teams[tenant]
	}
	d := commandDelivery{Action: "withdraw_directory_access", Actor: pid, EventID: id.NewV7()}
	for rel := range allowedPartyRoleRelations {
		if rel == "active_agent" {
			continue
		}
		d.Relationships = append(d.Relationships, authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: rel, SubjectType: authz.TypeUser, SubjectID: pid})
	}
	for _, team := range teams {
		for _, rel := range []string{"member", "lead"} {
			d.Relationships = append(d.Relationships, authz.Relationship{ResourceType: authz.TypeTeam, ResourceID: team.Id, Relation: rel, SubjectType: authz.TypeUser, SubjectID: pid})
		}
	}
	if err := s.submitDelivery(ctx, tenant, d); err != nil {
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
		return erase && rec.ResourceKind == "User" && rec.InternalEntityID == pid
	})
	for i := range s.scimExternalIds[tenant] {
		rec := &s.scimExternalIds[tenant][i]
		if rec.ResourceKind == "User" && rec.InternalEntityID == pid {
			rec.Active = false
			rec.UpdatedAt = now
		}
		if rec.ResourceKind == "Group" && slices.Contains(rec.MemberIDs, pid) {
			rec.MemberIDs = slices.DeleteFunc(rec.MemberIDs, func(mid string) bool { return mid == pid })
			rec.UpdatedAt = now
		}
	}
	if entry := s.subjects[tenant][pid]; entry != nil {
		entry.directoryHistory.record(now, false)
	}
	s.emitDeltaLocked(tenant, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
	return nil
}
