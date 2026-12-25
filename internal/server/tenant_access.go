package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

// An identity's role and tenant binding are upper bounds, including when
// another role on the same subject would pass the underlying relation check.
func (caller CallerPrincipal) permissionName(perm Permission) (string, error) {
	denied := func(reason string) (string, error) {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q %s", caller.Role, reason))
	}
	if !caller.IsClientRole() && !caller.IsWorker() && !caller.IsMSP() {
		return denied("cannot access tenant operations")
	}
	if caller.IsClientRole() && (perm == PermReadAgentExecution || perm == PermCancelAgentExecution) {
		return denied("cannot access internal agent executions")
	}
	switch perm {
	case PermReadPortal, PermCreateTicketOrOrder:
		return "access_client_portal", nil
	case PermReadOperational, PermReadAgentExecution:
		if caller.Role == "client_requester" {
			return denied("cannot access operational telemetry, topology, alarms, or delta streams")
		}
		return "read_operational", nil
	case PermManageWorkItemOps, PermCancelAgentExecution:
		if caller.Role == "client_requester" || caller.Role == "client_approver" {
			return denied("cannot execute operator state transitions, topology assertions, or alarm mutations")
		}
		return "triage_operations", nil
	case PermManageTenantAdmin, PermManageConnectors:
		if !caller.IsMSP() && caller.Role != "client_admin" {
			return denied("is not authorized for tenant administration")
		}
		if perm == PermManageConnectors {
			return "manage_connectors", nil
		}
		return "manage_layer2_blueprint_overrides", nil
	case PermAgentExecution:
		if caller.IsWorker() {
			return "execute_as_tenant_agent", nil
		}
		if caller.IsMSP() {
			return "msp_operator", nil
		}
		return denied("cannot drive agent execution workflows")
	default:
		return "", connect.NewError(connect.CodePermissionDenied, errors.New("unknown permission"))
	}
}

func (caller CallerPrincipal) inTenantScope(tid string) bool {
	switch {
	case caller.IsClientRole(), caller.Role == "agent_worker":
		return caller.BoundTenantID != "" && caller.BoundTenantID == tid
	case caller.Role == "system_temporal_worker":
		return caller.BoundTenantID == "" || caller.BoundTenantID == tid
	default:
		return caller.IsMSP()
	}
}

func callerSubjectType(caller CallerPrincipal) string {
	if caller.IsWorker() {
		return authz.TypeAgentPrincipal
	}
	return authz.TypeUser
}

type tenantRequirement uint8

const (
	denyTenant tenantRequirement = iota
	allowTenant
	requireJIT
	requireActiveAgent
)

func (s *State) tenantRequirement(caller CallerPrincipal, t *v1.Tenant) tenantRequirement {
	if t == nil || t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED || !caller.inTenantScope(t.Id) {
		return denyTenant
	}
	restricted := t.GetAutonomyGovernance().GetRequireJitForMsp()
	if caller.IsWorker() {
		if t.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
			return denyTenant
		}
		// In SpiceDB only the built-in worker receives automatic access.
		// Development tokens can stand in for workers on unrestricted tenants.
		if restricted || s.Drivers.Authz == drivers.AuthzSpiceDB && caller.SubjectID != id.TemporalWorkerID {
			return requireActiveAgent
		}
	}
	if restricted && caller.IsMSP() {
		return requireJIT
	}
	return allowTenant
}

// A token can outlive deprovisioning or a removed grant. Intersect it with
// the client's current assignments, including while delivery is pending.
func (s *State) clientGrantLocked(caller CallerPrincipal, tenant, permission string) bool {
	if !caller.IsClientRole() {
		return true
	}
	user := id.CanonicalOrV5("actor", caller.SubjectID)
	if s.checkGrantLocked(tenant, user) != nil {
		return false
	}
	var roles []string
	managed := false
	for _, row := range s.partyRoles[tenant] {
		if row.EngagedSubjectId == user {
			managed = true
			if row.Status == "approved" {
				roles = append(roles, row.SpicedbRelation)
			}
		}
	}
	directory := s.scimExternalIds[tenant]
	if slices.ContainsFunc(directory, func(r scim.Identity) bool { return r.ResourceKind == "User" && r.InternalEntityID == user }) {
		managed = true
		for _, g := range directory {
			if g.ResourceKind == "Group" && g.Active && slices.Contains(g.MemberIDs, user) {
				for _, m := range s.scimGroupMappings[tenant] {
					if m.GroupId == g.InternalEntityID {
						roles = append(roles, m.SpicedbRelation)
					}
				}
			}
		}
	}
	return !managed || authz.ClientAllows(permission, func(r string) bool { return slices.Contains(roles, r) })
}

func (s *State) clientGrant(ctx context.Context, caller CallerPrincipal, permission string) (bool, error) {
	if !caller.IsClientRole() {
		return true, nil
	}
	tenant := caller.BoundTenantID
	if !id.IsUUID(tenant) {
		return false, nil
	}
	if s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.clientGrantLocked(caller, tenant, permission), nil
	}
	provider, _ := s.ProviderIDs()
	sess := postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provider, AuthorizedTenantIDs: []string{tenant}}
	roles, managed, err := s.PGStore.ClientGrants(ctx, sess, tenant, id.CanonicalOrV5("actor", caller.SubjectID))
	if err != nil {
		return false, connect.NewError(connect.CodeUnavailable, fmt.Errorf("read current directory access: %w", err))
	}
	return !managed || authz.ClientAllows(permission, func(r string) bool { return slices.Contains(roles, r) }), nil
}

func (s *State) CanAccessTenantLocked(caller CallerPrincipal, tenantID string) bool {
	return s.tenantPermissionLocked(caller, tenantID, "access_client_portal")
}

func (s *State) tenantPermissionLocked(caller CallerPrincipal, tenantID, permission string) bool {
	switch s.tenantRequirement(caller, s.tenants[tenantID]) {
	case allowTenant:
		return s.clientGrantLocked(caller, tenantID, permission)
	case requireJIT:
		g := s.jitGrants[tenantID+"|"+caller.SubjectID]
		return g != nil && g.State == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE && time.Now().Before(g.ExpiresAt)
	case requireActiveAgent:
		for _, pr := range s.partyRoles[tenantID] {
			if pr != nil && pr.Status == "approved" && pr.SpicedbRelation == "active_agent" && id.CanonicalOrV5("actor", pr.EngagedSubjectId) == id.CanonicalOrV5("actor", caller.SubjectID) {
				return true
			}
		}
	}
	return false
}

func (s *State) CheckPermissionLocked(caller CallerPrincipal, tenantID string, perm Permission) error {
	if strings.TrimSpace(tenantID) == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	permission, err := caller.permissionName(perm)
	if err != nil {
		return err
	}
	if _, ok := s.tenants[tenantID]; !ok {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("tenant %q not found", tenantID))
	}
	if !s.tenantPermissionLocked(caller, tenantID, permission) {
		return tenantAccessDenied(tenantID)
	}
	return nil
}

func tenantAccessDenied(tenant string) error {
	return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("access denied for tenant %q (check tenant scope or active JIT break-glass elevation)", tenant))
}

func (s *State) authzConsistency(fullyConsistent bool, tokens ...string) (authz.ConsistencyMode, string) {
	token := firstZedToken(tokens)
	if token == "" {
		token = s.CurrentZedToken()
	}
	if fullyConsistent || token == "" || s.forceConsistentAuthzUntilNano.Load() > time.Now().UnixNano() {
		return authz.ConsistencyFullyConsistent, token
	}
	return authz.ConsistencyAtLeastAsFresh, token
}

func firstZedToken(tokens []string) string {
	for _, value := range tokens {
		if tok := strings.TrimSpace(value); tok != "" {
			return tok
		}
	}
	return ""
}

func (s *State) lookupTenantPermission(ctx context.Context, caller CallerPrincipal, permission string, consistent bool, token string) (map[string]bool, error) {
	if s.Authz == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
	}
	mode, minZed := s.authzConsistency(consistent, token)
	ids, zed, err := s.Authz.LookupAuthorizedTenants(ctx, callerSubjectType(caller), caller.SubjectID, permission, mode, minZed, time.Now().UTC())
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("lookup authorized tenants: %w", err))
	}
	s.RecordZedToken(zed)
	allowed := make(map[string]bool, len(ids))
	for _, tid := range ids {
		allowed[tid] = true
	}
	return allowed, nil
}

// Read current configuration from the configured provider. PostgreSQL pods
// never populate the in-memory tenant map.
func (s *State) tenantDirectory(ctx context.Context) ([]*v1.Tenant, error) {
	if s.PGStore != nil {
		provider, _ := s.ProviderIDs()
		tenants, err := s.PGStore.ListTenants(ctx, postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provider})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("read provider tenants: %w", err))
		}
		return tenants, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tenants := make([]*v1.Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		if t != nil && t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
			tenants = append(tenants, proto.Clone(t).(*v1.Tenant))
		}
	}
	return tenants, nil
}

// Resolve just the missing evidence for restricted tenants in one batch.
// A caller can require a JIT grant or an agent assignment, never both.
func (s *State) storedTenantAccess(ctx context.Context, caller CallerPrincipal, permission string, tenants []*v1.Tenant) (map[string]bool, error) {
	if s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.authorizedTenantMapLocked(caller, permission), nil
	}
	allowed := make(map[string]bool)
	var restricted []string
	for _, t := range tenants {
		switch s.tenantRequirement(caller, t) {
		case allowTenant:
			allowed[t.Id] = true
		case requireJIT, requireActiveAgent:
			restricted = append(restricted, t.Id)
		}
	}
	if len(restricted) == 0 {
		return allowed, nil
	}
	if caller.IsMSP() {
		grants, err := s.lookupTenantPermission(ctx, caller, "jit_operator", true, "")
		if err != nil {
			return nil, err
		}
		for _, tid := range restricted {
			if grants[tid] {
				allowed[tid] = true
			}
		}
	} else {
		provider, _ := s.ProviderIDs()
		assignments, err := s.PGStore.ActiveAgentTenants(ctx, postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provider}, restricted, caller.SubjectID)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("read active agent assignments: %w", err))
		}
		for _, tid := range assignments {
			allowed[tid] = true
		}
	}
	return allowed, nil
}

func (s *State) CheckPermissionContext(ctx context.Context, caller CallerPrincipal, tenantID string, perm Permission, fullyConsistent bool, minZedTokens ...string) error {
	useSpice := s.Drivers.Authz == drivers.AuthzSpiceDB
	if !useSpice && s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.CheckPermissionLocked(caller, tenantID, perm)
	}
	if strings.TrimSpace(tenantID) == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	spicePerm, err := caller.permissionName(perm)
	if err != nil {
		return err
	}
	if !caller.inTenantScope(tenantID) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("JWT tenant binding mismatch"))
	}
	t, exists, err := s.LookupTenantInternal(ctx, tenantID)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("load tenant: %w", err))
	}
	if !exists || t == nil {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("tenant %q not found", tenantID))
	}
	if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("tenant %q has been cryptographically shredded", tenantID))
	}

	return s.checkTenantGrant(ctx, caller, t, spicePerm, fullyConsistent, minZedTokens...)
}

// Call after resolving a live tenant and checking the caller's role and tenant binding.
func (s *State) checkTenantGrant(ctx context.Context, caller CallerPrincipal, t *v1.Tenant, spicePerm string, fullyConsistent bool, minZedTokens ...string) error {
	useSpice := s.Drivers.Authz == drivers.AuthzSpiceDB
	if !useSpice && s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if !s.tenantPermissionLocked(caller, t.Id, spicePerm) {
			return tenantAccessDenied(t.Id)
		}
		return nil
	}
	if ok, err := s.clientGrant(ctx, caller, spicePerm); err != nil {
		return err
	} else if !ok {
		return tenantAccessDenied(t.Id)
	}
	// A changed policy or assignment takes effect in storage before its
	// relationship delivery. A stale graph grant cannot extend worker access.
	if !useSpice || caller.IsWorker() {
		allowed, err := s.storedTenantAccess(ctx, caller, spicePerm, []*v1.Tenant{t})
		if err != nil {
			return err
		}
		if !allowed[t.Id] {
			return tenantAccessDenied(t.Id)
		}
		if !useSpice {
			return nil
		}
	}
	if s.Authz == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
	}
	mode, minZed := s.authzConsistency(fullyConsistent, minZedTokens...)
	allowed, checkedZed, cErr := s.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   t.Id,
		Permission:   spicePerm,
		SubjectType:  callerSubjectType(caller),
		SubjectID:    caller.SubjectID,
		Consistency:  mode,
		MinZedToken:  minZed,
		Now:          time.Now().UTC(),
	})
	if cErr != nil {
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("SpiceDB authorization check failed closed: %w", cErr))
	}
	s.RecordZedToken(checkedZed)
	if !allowed {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("SpiceDB denied %s on tenant %q", spicePerm, t.Id))
	}
	return nil
}

// AuthorizedTenantMapContext is the common scope for list reads and SQL RLS.
func (s *State) AuthorizedTenantMapContext(ctx context.Context, caller CallerPrincipal, perm Permission, fullyConsistent bool, minZedToken string) (map[string]bool, error) {
	name, err := caller.permissionName(perm)
	if err != nil {
		return map[string]bool{}, nil
	}
	if s.PGStore == nil && s.Drivers.Authz != drivers.AuthzSpiceDB {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.authorizedTenantMapLocked(caller, name), nil
	}
	tenants, err := s.tenantDirectory(ctx)
	if err != nil {
		return nil, err
	}
	return s.authorizedTenantSet(ctx, caller, name, fullyConsistent, minZedToken, tenants)
}

func (s *State) authorizedTenantSet(ctx context.Context, caller CallerPrincipal, permission string, fullyConsistent bool, minZed string, tenants []*v1.Tenant) (map[string]bool, error) {
	if ok, err := s.clientGrant(ctx, caller, permission); err != nil {
		return nil, err
	} else if !ok {
		return map[string]bool{}, nil
	}

	if s.Drivers.Authz != drivers.AuthzSpiceDB {
		return s.storedTenantAccess(ctx, caller, permission, tenants)
	}
	granted, err := s.lookupTenantPermission(ctx, caller, permission, fullyConsistent, minZed)
	if err != nil {
		return nil, err
	}
	var current map[string]bool
	if caller.IsWorker() {
		current, err = s.storedTenantAccess(ctx, caller, permission, tenants)
		if err != nil {
			return nil, err
		}
	}
	allowed := make(map[string]bool, len(granted))
	for _, t := range tenants {
		if caller.inTenantScope(t.Id) && granted[t.Id] && (current == nil || current[t.Id]) {
			allowed[t.Id] = true
		}
	}
	return allowed, nil
}

func (s *State) authorizedTenantMapLocked(caller CallerPrincipal, permission string) map[string]bool {
	m := make(map[string]bool)
	for id := range s.tenants {
		if s.tenantPermissionLocked(caller, id, permission) {
			m[id] = true
		}
	}
	return m
}

// Cache policy and authorization must refer to the same tenant settings.
// Never assume a missing storage policy permits writing to disk.
func (s *State) workItemAccess(ctx context.Context, caller CallerPrincipal, tenantIDs []string, consistent bool, minZed string) (allowed, ephemeral map[string]bool, err error) {
	perm := PermReadOperational
	if caller.Role == "client_requester" {
		perm = PermReadPortal
	}
	name, err := caller.permissionName(perm)
	if err != nil {
		return nil, nil, err
	}
	requested := make(map[string]bool, len(tenantIDs))
	for _, value := range tenantIDs {
		if name := strings.ToLower(strings.TrimSpace(value)); name != "" {
			requested[name] = true
		}
	}
	allowed = make(map[string]bool)
	ephemeral = make(map[string]bool)
	include := func(t *v1.Tenant) {
		slug := strings.ToLower(t.Slug)
		if len(tenantIDs) > 0 && !requested[t.Id] && (id.IsUUID(slug) || !requested[slug]) {
			return
		}
		allowed[t.Id] = true
		ephemeral[t.Id] = t.GetAutonomyGovernance().GetRequireJitForMsp()
	}
	if s.PGStore == nil && s.Drivers.Authz != drivers.AuthzSpiceDB {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for tid, t := range s.tenants {
			if s.tenantPermissionLocked(caller, tid, name) {
				include(t)
			}
		}
		return allowed, ephemeral, nil
	}
	tenants, err := s.tenantDirectory(ctx)
	if err != nil {
		return nil, nil, err
	}
	granted, err := s.authorizedTenantSet(ctx, caller, name, consistent, minZed, tenants)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range tenants {
		if granted[t.Id] {
			include(t)
		}
	}
	return allowed, ephemeral, nil
}

type tenantScope struct {
	tenant  string
	caller  CallerPrincipal
	session postgres.SessionContext
}

func requiredUUID(raw, field string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if !id.IsUUID(key) {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New(field+" must be a UUID"))
	}
	return key, nil
}

func (s *State) adminCommandScope(ctx context.Context, h http.Header, tenant, key string) (tenantScope, error) {
	return s.commandScope(ctx, h, tenant, key, PermManageTenantAdmin)
}

func (s *State) operatorCommandScope(ctx context.Context, h http.Header, tenant, key string) (tenantScope, error) {
	return s.commandScope(ctx, h, tenant, key, PermManageWorkItemOps)
}

// PostgreSQL seals the audit within the command transaction. Memory callers
// hold the state lock and apply their change only after the audit succeeds.
func (s *State) commandAudit(ctx context.Context, scope tenantScope, action, uri string, payload map[string]any) (*v1.AuditSeal, error) {
	return s.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, action, uri, payload)
}

func (s *State) commandScope(ctx context.Context, h http.Header, tenant, key string, permission Permission) (tenantScope, error) {
	if strings.TrimSpace(key) == "" {
		return tenantScope{}, connect.NewError(connect.CodeInvalidArgument, errors.New("an idempotency key is required"))
	}
	return s.tenantScope(ctx, h, tenant, permission, true)
}

func (s *State) tenantScope(ctx context.Context, h http.Header, tenant string, permission Permission, write bool) (tenantScope, error) {
	caller, err := s.AuthenticateRequest(ctx, h)
	if err != nil {
		return tenantScope{}, err
	}
	return s.tenantScopeForCaller(ctx, caller, h, tenant, permission, write)
}

func (s *State) tenantScopeForCaller(ctx context.Context, caller CallerPrincipal, h http.Header, tenant string, permission Permission, write bool) (tenantScope, error) {
	var err error
	tenant = s.ResolveTenantIDContext(ctx, tenant)
	scope := tenantScope{tenant: tenant, caller: caller}
	target := ""
	if write {
		target = tenant
	}
	token := ExtractMinZedToken(h)
	consistent := write || permission == PermReadAgentExecution
	if err := s.CheckPermissionContext(ctx, caller, tenant, permission, consistent, token); err != nil {
		return tenantScope{}, err
	}
	if s.PGStore != nil {
		// A single-tenant operation never needs grants on other tenants.
		scope.session, err = s.sessionFromTenants(ctx, caller, map[string]bool{tenant: true}, target, consistent, token)
	}
	return scope, err
}

func allowedSQLVisibilities(caller CallerPrincipal) []string {
	var out []string
	for _, tier := range []v1.VisibilityTier{
		v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
	} {
		if CanViewVisibility(caller, tier) {
			out = append(out, postgres.ToSQLVisibility(tier))
		}
	}
	return out
}
