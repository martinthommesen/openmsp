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
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

type edition struct {
	key   string
	major int32
}

type creationCatalog struct {
	byMajor     map[edition]*v1.Blueprint
	byID, byKey map[string]*v1.Blueprint
	overrides   map[edition]*v1.TenantBlueprintOverride
}

// A requester can order an offering without permission to list connector
// configurations or overrides. Resolve these server-side for the one tenant
// already authorized for the order, without granting a write scope.
func catalogReader(sess postgres.SessionContext, tenant string) (postgres.SessionContext, error) {
	if tenant == "" || !slices.Contains(sess.AuthorizedTenantIDs, tenant) {
		return postgres.SessionContext{}, connect.NewError(connect.CodePermissionDenied, errors.New("catalog tenant is not authorized"))
	}
	return postgres.SessionContext{ProviderID: sess.ProviderID, AuthorizedTenantIDs: []string{tenant}, ScopeMode: "client_it", ActorRole: sess.ActorRole, ActorPseudonymID: sess.ActorPseudonymID}, nil
}

// In memory the caller holds the state lock while resolving and pinning revisions.
func (s *ControlPlaneServer) creationCatalog(ctx context.Context, sess postgres.SessionContext, tenantID string) (*creationCatalog, error) {
	var versions []*v1.Blueprint
	var overrides []*v1.TenantBlueprintOverride
	if db := s.State.PGStore; db != nil {
		reader, err := catalogReader(sess, tenantID)
		if err != nil {
			return nil, err
		}
		versions, err = db.ListBlueprints(ctx, reader)
		if err != nil {
			return nil, fmt.Errorf("list blueprint revisions: %w", err)
		}
		overrides, err = db.ListTenantBlueprintOverrides(ctx, reader, tenantID)
		if err != nil {
			return nil, fmt.Errorf("load tenant blueprint overrides: %w", err)
		}
	} else {
		versions = slices.Collect(maps.Values(s.State.blueprints))
		overrides = slices.Collect(maps.Values(s.State.overrides))
	}
	provider, _ := s.State.ProviderIDs()
	catalog := selectCatalog(versions, provider, tenantID)
	for _, ov := range overrides {
		if ov.GetEnabled() && ov.ProviderId == provider && ov.TenantId == tenantID {
			catalog.overrides[edition{ov.BlueprintKey, ov.CompatibleMajorVersion}] = ov
		}
	}
	return catalog, nil
}

// Pick the published tenant edition before a provider default. A new
// draft never hides a published revision. Key-only callers use the same
// precedence as the catalog preview and the order validator.
func selectCatalog(versions []*v1.Blueprint, provider, tenant string) *creationCatalog {
	catalog := &creationCatalog{
		byID:      make(map[string]*v1.Blueprint),
		byKey:     make(map[string]*v1.Blueprint),
		byMajor:   make(map[edition]*v1.Blueprint),
		overrides: make(map[edition]*v1.TenantBlueprintOverride),
	}
	for _, bp := range versions {
		if bp == nil || bp.ProviderId != provider || (bp.OwnerTenantId != "" && bp.OwnerTenantId != tenant) {
			continue
		}
		catalog.byID[bp.Id] = bp
		if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			continue
		}
		e := edition{bp.Key, bp.MajorVersion}
		if preferredEdition(bp, catalog.byMajor[e]) {
			catalog.byMajor[e] = bp
		}
		if preferredEdition(bp, catalog.byKey[bp.Key]) {
			catalog.byKey[bp.Key] = bp
		}
	}
	return catalog
}

func preferredEdition(candidate, current *v1.Blueprint) bool {
	if current == nil {
		return true
	}
	if candidate.OwnerTenantId != current.OwnerTenantId {
		return candidate.OwnerTenantId != ""
	}
	if candidate.MajorVersion != current.MajorVersion {
		return candidate.MajorVersion > current.MajorVersion
	}
	if candidate.MinorVersion != current.MinorVersion {
		return candidate.MinorVersion > current.MinorVersion
	}
	return candidate.Id > current.Id
}

func canReadRevision(bp *v1.Blueprint, caller CallerPrincipal, provider string) bool {
	return bp != nil && bp.ProviderId == provider && (bp.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED ||
		caller.IsMSP() || (caller.Role == "client_admin" && caller.BoundTenantID != "" && bp.OwnerTenantId == caller.BoundTenantID))
}

func (s *ControlPlaneServer) rawRevisions(ctx context.Context, caller CallerPrincipal, tenant, minZed string) ([]*v1.Blueprint, error) {
	var revisions []*v1.Blueprint
	if db := s.State.PGStore; db != nil {
		sess, err := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if err != nil {
			return nil, err
		}
		return db.ListBlueprints(ctx, sess)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for _, bp := range s.State.blueprints {
		if bp == nil || bp.OwnerTenantId != "" && ((tenant != "" && bp.OwnerTenantId != tenant) || !s.State.CanAccessTenantLocked(caller, bp.OwnerTenantId)) {
			continue
		}
		revisions = append(revisions, proto.Clone(bp).(*v1.Blueprint))
	}
	return revisions, nil
}

func (c *creationCatalog) effective(bp *v1.Blueprint) (*v1.Blueprint, error) {
	eff := proto.Clone(bp).(*v1.Blueprint)
	ov := c.overrides[edition{bp.Key, bp.MajorVersion}]
	if ov == nil {
		return eff, nil
	}
	merged, err := blueprint.MergeLayer2SchemaJSON(bp.JsonSchema, ov.SchemaSubtypePatchJson)
	if err != nil {
		return nil, err
	}
	if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && ov.AutonomyCap < eff.MaxAutonomyTier {
		eff.MaxAutonomyTier = ov.AutonomyCap
	}
	eff.JsonSchema = merged
	eff.CelRules = overlayEffectiveBlueprintCEL(bp.CelRules, ov.CelGuardExtensions)
	return eff, nil
}

func overlayEffectiveBlueprintCEL(base *v1.BlueprintCelRules, ext *v1.BlueprintCelRules) *v1.BlueprintCelRules {
	if ext == nil {
		return base
	}
	var out *v1.BlueprintCelRules
	if base != nil {
		out = proto.Clone(base).(*v1.BlueprintCelRules)
	} else {
		out = &v1.BlueprintCelRules{}
	}
	if p := strings.TrimSpace(ext.PriorityCalcExpr); p != "" {
		out.PriorityCalcExpr = p
	}
	if r := strings.TrimSpace(ext.TeamRoutingExpr); r != "" {
		out.TeamRoutingExpr = r
	}
	combine := func(base, extra string) string {
		if strings.TrimSpace(extra) == "" {
			return base
		}
		if strings.TrimSpace(base) == "" {
			return extra
		}
		return "(" + base + ") && (" + extra + ")"
	}
	out.UiVisibilityExpr = combine(out.UiVisibilityExpr, ext.UiVisibilityExpr)
	out.TransitionGuardExpr = combine(out.TransitionGuardExpr, ext.TransitionGuardExpr)
	return out
}
