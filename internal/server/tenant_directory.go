package server

import (
	"context"
	"sort"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/drivers"
)

// Page by tenant, including those where the operator has only the right
// to request access. Only active access exposes a tenant's configuration.
type directoryEntry struct {
	tenant *v1.Tenant
	target *v1.JitAccessTarget
}

func (s *ControlPlaneServer) ListAuthorizedTenants(ctx context.Context, req *connect.Request[v1.ListAuthorizedTenantsRequest]) (*connect.Response[v1.ListAuthorizedTenantsResponse], error) {
	state := s.State
	caller, err := state.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, err := EnforceReadConsistency(ctx, state, req.Header(), req.Msg.Consistency)
	if err != nil {
		return nil, err
	}
	tenants, err := state.tenantDirectory(ctx)
	if err != nil {
		return nil, err
	}
	entries, err := state.directoryEntries(ctx, caller, minZed, tenants)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i].tenant, entries[j].tenant
		if a.IsProviderRootInfra != b.IsProviderRootInfra {
			return !a.IsProviderRootInfra
		}
		if a.DisplayName != b.DisplayName {
			return a.DisplayName < b.DisplayName
		}
		return a.Id < b.Id
	})
	paged, page, err := paginateSlice(entries, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	res := &v1.ListAuthorizedTenantsResponse{Page: page, Consistency: state.currentConsistency()}
	for _, entry := range paged {
		if entry.target != nil {
			res.JitTargets = append(res.JitTargets, entry.target)
			if !entry.target.Active {
				continue
			}
		}
		res.Tenants = append(res.Tenants, entry.tenant)
	}
	return connect.NewResponse(res), nil
}

func (s *State) directoryEntries(ctx context.Context, caller CallerPrincipal, minZed string, tenants []*v1.Tenant) ([]directoryEntry, error) {
	var entries []directoryEntry
	spice := s.Drivers.Authz == drivers.AuthzSpiceDB
	if caller.Role == "compliance_auditor" {
		audit, err := s.auditTenantSet(ctx, caller, minZed, tenants)
		if err != nil {
			return nil, err
		}
		for _, t := range tenants {
			if audit[t.Id] {
				entries = append(entries, directoryEntry{tenant: &v1.Tenant{Id: t.Id, DisplayName: t.DisplayName}})
			}
		}
		return entries, nil
	}

	permission, err := caller.permissionName(PermReadPortal)
	if err != nil {
		return nil, err
	}
	allowed, err := s.authorizedTenantSet(ctx, caller, permission, true, minZed, tenants)
	if err != nil {
		return nil, err
	}
	var eligible, granted map[string]bool
	if spice && caller.IsMSP() {
		eligible, err = s.lookupTenantPermission(ctx, caller, "request_jit_elevation", true, minZed)
		if err != nil {
			return nil, err
		}
		// A permanent team assignment can also satisfy portal access.
		granted, err = s.lookupTenantPermission(ctx, caller, "jit_operator", true, minZed)
		if err != nil {
			return nil, err
		}
	}

	for _, t := range tenants {
		entry := directoryEntry{tenant: t}
		if caller.IsMSP() && t.Status == v1.TenantStatus_TENANT_STATUS_ACTIVE {
			restricted := t.GetAutonomyGovernance().GetRequireJitForMsp()
			canRequest := !allowed[t.Id] && ((spice && eligible[t.Id]) || (!spice && restricted))
			active := allowed[t.Id] && ((spice && granted[t.Id]) || (!spice && restricted))
			if canRequest || active {
				entry.target = &v1.JitAccessTarget{Id: t.Id, DisplayName: t.DisplayName, MaxJitDurationSecs: jitDurationLimit(t.AutonomyGovernance), Active: active}
			}
		}
		if allowed[t.Id] || entry.target != nil {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

// Audit metadata access is independent of portal access. Intersect grants
// with the live provider directory before exposing tenant names or usage.
func (s *State) auditTenantSet(ctx context.Context, caller CallerPrincipal, minZed string, tenants []*v1.Tenant) (map[string]bool, error) {
	spice := s.Drivers.Authz == drivers.AuthzSpiceDB
	var granted map[string]bool
	if spice {
		var err error
		granted, err = s.lookupTenantPermission(ctx, caller, "read_audit_chain_metadata", true, minZed)
		if err != nil {
			return nil, err
		}
	}
	allowed := make(map[string]bool, len(tenants))
	for _, t := range tenants {
		if !spice || granted[t.Id] {
			allowed[t.Id] = true
		}
	}
	return allowed, nil
}
