package server

import (
	"context"
	"slices"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
)

// Assignment changes only own the relationships derived from the ticket.
// Watchers and other independent grants must survive a reassignment.
func workItemGrants(wi *v1.WorkItem) []authz.Relationship {
	if wi == nil {
		return nil
	}
	rels := []authz.Relationship{
		{ResourceType: authz.TypeWorkItem, ResourceID: wi.Id, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: wi.TenantId},
	}
	if reqID := strings.TrimSpace(wi.RequesterPseudonymId); reqID != "" {
		rels = append(rels, authz.Relationship{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Relation:     "requester",
			SubjectType:  authz.TypeUser,
			SubjectID:    id.CanonicalOrV5("actor", reqID),
		})
	}
	if suID := strings.TrimSpace(wi.SubUnitId); suID != "" && id.IsUUID(suID) {
		rels = append(rels, authz.Relationship{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Relation:     "sub_unit",
			SubjectType:  authz.TypeSubUnit,
			SubjectID:    suID,
		})
	}
	if teamID := strings.TrimSpace(wi.AssignedTeamId); teamID != "" && id.IsUUID(teamID) {
		rels = append(rels, authz.Relationship{
			ResourceType:    authz.TypeWorkItem,
			ResourceID:      wi.Id,
			Relation:        "assigned_team",
			SubjectType:     authz.TypeTeam,
			SubjectID:       teamID,
			SubjectRelation: "membership",
		})
	}
	if assigneeID := strings.TrimSpace(wi.AssigneePseudonymId); assigneeID != "" {
		rels = append(rels, authz.Relationship{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Relation:     "assignee",
			SubjectType:  authz.TypeUser,
			SubjectID:    id.CanonicalOrV5("actor", assigneeID),
		})
	}
	return rels
}

// A command writes a disjoint set of removals and additions in one batch.
// The PostgreSQL delivery queue orders the batch with other tenant changes.
func (s *State) syncWorkItemGrants(ctx context.Context, before []authz.Relationship, wi *v1.WorkItem) error {
	after := workItemGrants(wi)
	var changes authz.Changes
	for _, r := range before {
		if !slices.Contains(after, r) {
			changes.Delete = append(changes.Delete, r)
		}
	}
	for _, r := range after {
		if !slices.Contains(before, r) {
			changes.Touch = append(changes.Touch, r)
		}
	}
	if len(changes.Delete)+len(changes.Touch) == 0 {
		return nil
	}
	// These five single-valued relationships fit in one atomic provider write.
	// Include the ticket so readers can fence grants awaiting withdrawal.
	return s.submitDelivery(ctx, wi.TenantId, commandDelivery{
		Action: "write_relationships", Ticket: wi.Id, Changes: changes,
	})
}
