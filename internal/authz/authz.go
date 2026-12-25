package authz

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

type ConsistencyMode int

const (
	ConsistencyAtLeastAsFresh ConsistencyMode = iota
	ConsistencyFullyConsistent
)

const (
	TypeUser                  = "user"
	TypeAgentPrincipal        = "agent_principal"
	TypeTeam                  = "team"
	TypeProviderOrg           = "provider_org"
	TypeTenantOrg             = "tenant_org"
	TypeSubUnit               = "sub_unit"
	TypeCustomerFacingService = "customer_facing_service"
	TypeWorkItem              = "work_item"
	TypeConnectorBinding      = "connector_binding"
)

type Relationship struct {
	ResourceType    string
	ResourceID      string
	Relation        string
	SubjectType     string
	SubjectID       string
	SubjectRelation string // optional, e.g. "membership" for `team:<id>#membership`

	// Optional `jit_window_active` caveat fields
	CaveatName          string
	JITExpiresAt        time.Time
	JITMaxAllowedAt     time.Time
	JITVerifiedWorkItem string
}

// ProviderWorker is managed by the global tenant access policy. Tenant
// administrators may also assign the same principal explicitly as an
// active_agent. Each writer must remove only its own relationship.
func ProviderWorker(tenant string) Relationship {
	return Relationship{ResourceType: TypeTenantOrg, ResourceID: tenant, Relation: "provider_agent", SubjectType: TypeAgentPrincipal, SubjectID: id.TemporalWorkerID}
}

// Changes contains disjoint sets of relationships to apply in one write.
type Changes struct {
	Delete []Relationship `json:"delete,omitempty"`
	Touch  []Relationship `json:"touch,omitempty"`
}

type CheckRequest struct {
	ResourceType string
	ResourceID   string
	Permission   string
	SubjectType  string
	SubjectID    string
	Consistency  ConsistencyMode
	MinZedToken  string
	Now          time.Time
}

// Engine abstracts SpiceDB Zanzibar ReBAC (`SpiceDBEngine`) and the fast in-memory
// `EmbeddedEngine` used for `<2s` unit tests and bare single-binary dev.
type Engine interface {
	// WriteSchema applies `schemas/spicedb/schema.zed` idempotently.
	WriteSchema(ctx context.Context, schemaZed string) error

	// WriteRelationships commits a batch atomically and returns its ZedToken.
	WriteRelationships(ctx context.Context, changes Changes) (string, error)

	// GrantJITElevation writes a `tenant_org:<tenantID>#jit_operator@user:<actorID>` tuple
	// guarded by the `jit_window_active` caveat and returns the resulting ZedToken.
	GrantJITElevation(ctx context.Context, tenantID, actorID, verifiedWorkItemID string, expiresAt, maxAllowedAt time.Time) (zedToken string, err error)

	// RevokeJITElevation deletes any `tenant_org:<tenantID>#jit_operator@user:<actorID>` tuple
	// and returns a fresh ZedToken so subsequent `at_least_as_fresh` or `fully_consistent` checks revoke access immediately.
	RevokeJITElevation(ctx context.Context, tenantID, actorID string) (zedToken string, err error)

	// RevokeAllTenantJITElevations revokes every `tenant_org:<tenantID>#jit_operator` tuple across all users
	// (used when a `client_admin` revokes all active break-glass sessions on their tenant).
	RevokeAllTenantJITElevations(ctx context.Context, tenantID string) (zedToken string, err error)

	// PurgeTenantRelationships deletes all SpiceDB relationships targeting or referencing `tenant_org:<tenantID>`
	// during cryptographic tenant offboarding/shredding.
	PurgeTenantRelationships(ctx context.Context, tenantID string) (zedToken string, err error)

	// PurgeDirectoryObject removes an individual team or sub-unit as a resource and as a subject.
	PurgeDirectoryObject(ctx context.Context, kind, objectID string) (zedToken string, err error)

	// CheckPermission evaluates a Zanzibar permission check at the requested ConsistencyMode
	// (`at_least_as_fresh` or `fully_consistent`), passing `now` into `jit_window_active` caveats.
	CheckPermission(ctx context.Context, req CheckRequest) (allowed bool, evaluatedZedToken string, err error)

	// LookupAuthorizedResources returns all `resourceType` object IDs on which the subject holds `permission`.
	LookupAuthorizedResources(ctx context.Context, resourceType, subjectType, subjectID, permission string, mode ConsistencyMode, minZedToken string, now time.Time) (resourceIDs []string, evaluatedZedToken string, err error)

	// LookupAuthorizedTenants returns all `tenant_org` UUIDs on which the subject holds `permission`
	// (e.g. `"access_client_portal"`, `"read_operational"`, `"execute_as_tenant_agent"`, or `"read_audit_chain_metadata"`),
	// used to populate Postgres RLS `SET LOCAL app.authorized_tenant_ids`.
	LookupAuthorizedTenants(ctx context.Context, subjectType, subjectID, permission string, mode ConsistencyMode, minZedToken string, now time.Time) (tenantIDs []string, evaluatedZedToken string, err error)

	// LookupRelationSubjects returns direct subject IDs holding `resourceType:resourceID#relation@subjectType:*`.
	LookupRelationSubjects(ctx context.Context, resourceType, resourceID, relation, subjectType string) ([]string, error)

	// LatestZedToken returns the most recent ZedToken observed by this node.
	LatestZedToken() string

	Close() error
}

// SafeObjectID maps arbitrary identifiers (such as SID URIs containing `:`) into
// SpiceDB-valid object IDs (`^[a-zA-Z0-9/_|\-=+]{1,1024}$`). Valid UUIDs pass through unchanged.
func SafeObjectID(namespace, raw string) string {
	return id.CanonicalOrV5(namespace, raw)
}

// =============================================================================
// EmbeddedEngine (1:1 In-Memory Reference Implementation of schema.zed)
// =============================================================================

type EmbeddedEngine struct {
	mu     sync.RWMutex
	zedSeq atomic.Uint64
	tuples map[string]Relationship
}

func NewEmbeddedEngine() *EmbeddedEngine {
	e := &EmbeddedEngine{
		tuples: make(map[string]Relationship),
	}
	e.zedSeq.Store(100)
	return e
}

func tupleKey(r Relationship) string {
	return strings.Join([]string{
		r.ResourceType,
		r.ResourceID,
		r.Relation,
		r.SubjectType,
		r.SubjectID,
		r.SubjectRelation,
	}, "|")
}

func (e *EmbeddedEngine) nextZed() string {
	return fmt.Sprintf("zed-%d", e.zedSeq.Add(1))
}

func (e *EmbeddedEngine) LatestZedToken() string {
	return fmt.Sprintf("zed-%d", e.zedSeq.Load())
}

func (e *EmbeddedEngine) Close() error { return nil }

func (e *EmbeddedEngine) WriteSchema(_ context.Context, schemaZed string) error {
	if !strings.Contains(schemaZed, "definition tenant_org") {
		return errors.New("authz: invalid SpiceDB schema (missing definition tenant_org)")
	}
	return nil
}

func (e *EmbeddedEngine) WriteRelationships(_ context.Context, changes Changes) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range changes.Delete {
		delete(e.tuples, tupleKey(r))
	}
	for _, r := range changes.Touch {
		e.tuples[tupleKey(r)] = r
	}
	return e.nextZed(), nil
}

func (e *EmbeddedEngine) GrantJITElevation(ctx context.Context, tenantID, actorID, verifiedWorkItemID string, expiresAt, maxAllowedAt time.Time) (string, error) {
	return e.WriteRelationships(ctx, Changes{Touch: []Relationship{
		{
			ResourceType:        TypeTenantOrg,
			ResourceID:          tenantID,
			Relation:            "jit_operator",
			SubjectType:         TypeUser,
			SubjectID:           actorID,
			CaveatName:          "jit_window_active",
			JITExpiresAt:        expiresAt.UTC(),
			JITMaxAllowedAt:     maxAllowedAt.UTC(),
			JITVerifiedWorkItem: strings.TrimSpace(verifiedWorkItemID),
		},
	}})
}

func (e *EmbeddedEngine) RevokeJITElevation(ctx context.Context, tenantID, actorID string) (string, error) {
	return e.WriteRelationships(ctx, Changes{Delete: []Relationship{
		{
			ResourceType: TypeTenantOrg,
			ResourceID:   tenantID,
			Relation:     "jit_operator",
			SubjectType:  TypeUser,
			SubjectID:    actorID,
		},
	}})
}

func (e *EmbeddedEngine) RevokeAllTenantJITElevations(_ context.Context, tenantID string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, t := range e.tuples {
		if t.ResourceType == TypeTenantOrg && t.ResourceID == tenantID && t.Relation == "jit_operator" {
			delete(e.tuples, k)
		}
	}
	return e.nextZed(), nil
}

func (e *EmbeddedEngine) PurgeTenantRelationships(_ context.Context, tenantID string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, t := range e.tuples {
		if (t.ResourceType == TypeTenantOrg && t.ResourceID == tenantID) ||
			(t.SubjectType == TypeTenantOrg && t.SubjectID == tenantID) {
			delete(e.tuples, k)
		}
	}
	return e.nextZed(), nil
}

func caveatSatisfied(r Relationship, now time.Time) bool {
	if r.CaveatName == "" {
		return true
	}
	if r.CaveatName == "jit_window_active" {
		return now.Before(r.JITExpiresAt) &&
			!r.JITExpiresAt.After(r.JITMaxAllowedAt) &&
			len(strings.TrimSpace(r.JITVerifiedWorkItem)) > 0
	}
	return false
}

func (e *EmbeddedEngine) hasDirectOrTeamLocked(resType, resID, rel, subType, subID string, now time.Time) bool {
	for _, t := range e.tuples {
		if t.ResourceType != resType || t.ResourceID != resID || t.Relation != rel {
			continue
		}
		if !caveatSatisfied(t, now) {
			continue
		}
		if t.SubjectType == subType && t.SubjectID == subID && t.SubjectRelation == "" {
			return true
		}
		if subType == TypeUser && t.SubjectType == TypeTeam && t.SubjectRelation == "membership" {
			if e.hasTeamMembershipLocked(t.SubjectID, subID, now, 0) {
				return true
			}
		}
	}
	return false
}

func (e *EmbeddedEngine) hasTeamMembershipLocked(teamID, userID string, now time.Time, depth int) bool {
	if depth > 5 {
		return false
	}
	for _, t := range e.tuples {
		if t.ResourceType != TypeTeam || t.ResourceID != teamID || (t.Relation != "lead" && t.Relation != "member") {
			continue
		}
		if t.SubjectType == TypeUser && t.SubjectID == userID {
			return true
		}
		if t.SubjectType == TypeTeam && t.SubjectRelation == "membership" {
			if e.hasTeamMembershipLocked(t.SubjectID, userID, now, depth+1) {
				return true
			}
		}
	}
	return false
}

func (e *EmbeddedEngine) linkedObjectsLocked(resType, resID, rel, targetType string) []string {
	var out []string
	for _, t := range e.tuples {
		if t.ResourceType == resType && t.ResourceID == resID && t.Relation == rel && t.SubjectType == targetType {
			out = append(out, t.SubjectID)
		}
	}
	return out
}

func (e *EmbeddedEngine) checkProviderPermLocked(provID, perm, subType, subID string, now time.Time) bool {
	if subType != TypeUser {
		return false
	}
	isAdmin := e.hasDirectOrTeamLocked(TypeProviderOrg, provID, "platform_admin", subType, subID, now)
	switch perm {
	case "administer_platform", "publish_provider_blueprints":
		return isAdmin
	case "approve_shared_infra_escalation":
		return isAdmin || e.hasDirectOrTeamLocked(TypeProviderOrg, provID, "shared_infra_approver", subType, subID, now)
	case "global_triage":
		return isAdmin || e.hasDirectOrTeamLocked(TypeProviderOrg, provID, "global_triage_operator", subType, subID, now)
	case "audit_hash_chain_metadata":
		return isAdmin || e.hasDirectOrTeamLocked(TypeProviderOrg, provID, "compliance_auditor", subType, subID, now)
	default:
		return false
	}
}

// ClientAllows covers the client terms of the tenant permissions in the
// SpiceDB schema. The embedded engine and stored directory grants share it.
func ClientAllows(permission string, has func(string) bool) bool {
	switch permission {
	case "client_it_staff", "triage_operations":
		return has("client_admin") || has("client_operator")
	case "read_operational", "read_audit_chain_metadata":
		return ClientAllows("client_it_staff", has) || has("client_approver")
	case "access_client_portal", "view_tenant_directory_entry":
		return has("client_requester") || ClientAllows("read_operational", has)
	case "approve_tier2_remediation", "approve_client_only_remediation":
		return has("client_admin") || has("client_approver")
	case "client_admin", "manage_layer2_blueprint_overrides", "manage_connectors", "read_audit_ledger_full":
		return has("client_admin")
	case "approve_jit_msp_peer", "approve_jit_customer_lockbox":
		return has("client_admin") || has("client_lockbox_approver")
	}
	return false
}

func (e *EmbeddedEngine) checkTenantPermLocked(tenantID, perm, subType, subID string, now time.Time) bool {
	activeAgent := func() bool {
		return subType == TypeAgentPrincipal && (e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "active_agent", subType, subID, now) ||
			e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "provider_agent", subType, subID, now))
	}
	mspOp := func() bool {
		if subType != TypeUser {
			return false
		}
		if e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "assigned_msp_pod", subType, subID, now) {
			return true
		}
		if e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "jit_operator", subType, subID, now) {
			return true
		}
		for _, provID := range e.linkedObjectsLocked(TypeTenantOrg, tenantID, "provider_global_access_enabled", TypeProviderOrg) {
			if e.checkProviderPermLocked(provID, "global_triage", subType, subID, now) {
				return true
			}
		}
		return false
	}
	if subType == TypeUser && ClientAllows(perm, func(rel string) bool {
		return e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, rel, subType, subID, now)
	}) {
		return true
	}

	switch perm {
	case "jit_operator":
		return subType == TypeUser && e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "jit_operator", subType, subID, now)
	case "execute_as_tenant_agent":
		return activeAgent()
	case "msp_operator":
		return mspOp()
	case "read_operational", "access_client_portal", "triage_operations":
		return mspOp() || activeAgent()
	case "view_tenant_directory_entry":
		if mspOp() || activeAgent() || e.checkTenantPermLocked(tenantID, "request_jit_elevation", subType, subID, now) {
			return true
		}
		for _, provID := range e.linkedObjectsLocked(TypeTenantOrg, tenantID, "provider", TypeProviderOrg) {
			if e.checkProviderPermLocked(provID, "global_triage", subType, subID, now) ||
				e.checkProviderPermLocked(provID, "audit_hash_chain_metadata", subType, subID, now) {
				return true
			}
		}
		return false
	case "approve_tier2_remediation", "manage_layer2_blueprint_overrides", "manage_connectors", "read_audit_ledger_full":
		return mspOp()
	case "read_audit_chain_metadata":
		if mspOp() {
			return true
		}
		for _, provID := range e.linkedObjectsLocked(TypeTenantOrg, tenantID, "provider", TypeProviderOrg) {
			if e.checkProviderPermLocked(provID, "audit_hash_chain_metadata", subType, subID, now) {
				return true
			}
		}
		return false
	case "request_jit_elevation":
		if e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "eligible_jit_operator", subType, subID, now) ||
			e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "assigned_msp_pod", subType, subID, now) {
			return true
		}
		for _, provID := range e.linkedObjectsLocked(TypeTenantOrg, tenantID, "provider", TypeProviderOrg) {
			if e.checkProviderPermLocked(provID, "administer_platform", subType, subID, now) {
				return true
			}
		}
		return false
	case "approve_jit_msp_peer":
		return e.hasDirectOrTeamLocked(TypeTenantOrg, tenantID, "msp_jit_peer_approver", subType, subID, now)
	default:
		return false
	}
}

func (e *EmbeddedEngine) checkSubUnitPermLocked(suID, perm, subType, subID string, now time.Time) bool {
	tenants := e.linkedObjectsLocked(TypeSubUnit, suID, "tenant", TypeTenantOrg)
	if len(tenants) == 0 {
		return false
	}
	tenantID := tenants[0]
	if !e.checkTenantPermLocked(tenantID, "access_client_portal", subType, subID, now) {
		return false
	}
	isMgr := e.hasDirectOrTeamLocked(TypeSubUnit, suID, "unit_manager", subType, subID, now)
	isMember := e.hasDirectOrTeamLocked(TypeSubUnit, suID, "unit_member", subType, subID, now)
	switch perm {
	case "unit_manager":
		return isMgr
	case "view":
		return isMember || isMgr || e.checkTenantPermLocked(tenantID, "read_operational", subType, subID, now)
	case "manage_unit":
		return isMgr || e.checkTenantPermLocked(tenantID, "client_it_staff", subType, subID, now) || e.checkTenantPermLocked(tenantID, "msp_operator", subType, subID, now)
	case "approve_unit_orders":
		return isMgr || e.checkTenantPermLocked(tenantID, "approve_tier2_remediation", subType, subID, now)
	default:
		return false
	}
}

func (e *EmbeddedEngine) checkCFSPermLocked(cfsID, perm, subType, subID string, now time.Time) bool {
	tenants := e.linkedObjectsLocked(TypeCustomerFacingService, cfsID, "tenant", TypeTenantOrg)
	if len(tenants) == 0 {
		return false
	}
	tenantID := tenants[0]
	if !e.checkTenantPermLocked(tenantID, "access_client_portal", subType, subID, now) {
		return false
	}
	isOwnerOrRel := e.hasDirectOrTeamLocked(TypeCustomerFacingService, cfsID, "service_owner", subType, subID, now) ||
		e.hasDirectOrTeamLocked(TypeCustomerFacingService, cfsID, "release_approver", subType, subID, now)
	switch perm {
	case "view_status":
		return true
	case "approve_production_mutation":
		return isOwnerOrRel || e.checkTenantPermLocked(tenantID, "approve_tier2_remediation", subType, subID, now)
	case "approve_client_production_signoff":
		return isOwnerOrRel || e.checkTenantPermLocked(tenantID, "approve_client_only_remediation", subType, subID, now)
	default:
		return false
	}
}

func (e *EmbeddedEngine) checkWorkItemPermLocked(wiID, perm, subType, subID string, now time.Time) bool {
	tenants := e.linkedObjectsLocked(TypeWorkItem, wiID, "tenant", TypeTenantOrg)
	if len(tenants) == 0 {
		return false
	}
	tenantID := tenants[0]
	hasPortal := e.checkTenantPermLocked(tenantID, "access_client_portal", subType, subID, now)

	canView := func() bool {
		if !hasPortal {
			return false
		}
		if e.checkTenantPermLocked(tenantID, "read_operational", subType, subID, now) {
			return true
		}
		if e.hasDirectOrTeamLocked(TypeWorkItem, wiID, "requester", subType, subID, now) ||
			e.hasDirectOrTeamLocked(TypeWorkItem, wiID, "assignee", subType, subID, now) ||
			e.hasDirectOrTeamLocked(TypeWorkItem, wiID, "assigned_team", subType, subID, now) ||
			e.hasDirectOrTeamLocked(TypeWorkItem, wiID, "watcher", subType, subID, now) {
			return true
		}
		for _, suID := range e.linkedObjectsLocked(TypeWorkItem, wiID, "sub_unit", TypeSubUnit) {
			if e.hasDirectOrTeamLocked(TypeSubUnit, suID, "unit_manager", subType, subID, now) {
				return true
			}
		}
		return false
	}

	switch perm {
	case "view", "comment_public", "view_public_timeline":
		return canView()
	case "view_tenant_internal_timeline":
		return e.checkTenantPermLocked(tenantID, "read_operational", subType, subID, now)
	case "view_msp_internal_timeline":
		return e.checkTenantPermLocked(tenantID, "msp_operator", subType, subID, now)
	case "transition_lifecycle":
		return hasPortal && (e.hasDirectOrTeamLocked(TypeWorkItem, wiID, "assignee", subType, subID, now) ||
			e.hasDirectOrTeamLocked(TypeWorkItem, wiID, "assigned_team", subType, subID, now) ||
			e.checkTenantPermLocked(tenantID, "triage_operations", subType, subID, now))
	default:
		return false
	}
}

func (e *EmbeddedEngine) CheckPermission(_ context.Context, req CheckRequest) (bool, string, error) {
	now := req.Now.UTC()
	if req.Now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	tok := e.LatestZedToken()

	switch req.ResourceType {
	case TypeProviderOrg:
		return e.checkProviderPermLocked(req.ResourceID, req.Permission, req.SubjectType, req.SubjectID, now), tok, nil
	case TypeTenantOrg:
		return e.checkTenantPermLocked(req.ResourceID, req.Permission, req.SubjectType, req.SubjectID, now), tok, nil
	case TypeSubUnit:
		return e.checkSubUnitPermLocked(req.ResourceID, req.Permission, req.SubjectType, req.SubjectID, now), tok, nil
	case TypeCustomerFacingService:
		return e.checkCFSPermLocked(req.ResourceID, req.Permission, req.SubjectType, req.SubjectID, now), tok, nil
	case TypeWorkItem:
		return e.checkWorkItemPermLocked(req.ResourceID, req.Permission, req.SubjectType, req.SubjectID, now), tok, nil
	default:
		return false, tok, fmt.Errorf("authz: unsupported resource type %q in EmbeddedEngine", req.ResourceType)
	}
}

func (e *EmbeddedEngine) LookupAuthorizedResources(_ context.Context, resourceType, subjectType, subjectID, permission string, _ ConsistencyMode, _ string, now time.Time) ([]string, string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	e.mu.RLock()
	defer e.mu.RUnlock()

	candidates := make(map[string]struct{})
	for _, t := range e.tuples {
		if t.ResourceType == resourceType {
			candidates[t.ResourceID] = struct{}{}
		}
	}
	var out []string
	for id := range candidates {
		var ok bool
		switch resourceType {
		case TypeTenantOrg:
			ok = e.checkTenantPermLocked(id, permission, subjectType, subjectID, now)
		case TypeWorkItem:
			ok = e.checkWorkItemPermLocked(id, permission, subjectType, subjectID, now)
		case TypeSubUnit:
			ok = e.checkSubUnitPermLocked(id, permission, subjectType, subjectID, now)
		case TypeCustomerFacingService:
			ok = e.checkCFSPermLocked(id, permission, subjectType, subjectID, now)
		}
		if ok {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, e.LatestZedToken(), nil
}

func (e *EmbeddedEngine) LookupAuthorizedTenants(ctx context.Context, subjectType, subjectID, permission string, mode ConsistencyMode, minZedToken string, now time.Time) ([]string, string, error) {
	return e.LookupAuthorizedResources(ctx, TypeTenantOrg, subjectType, subjectID, permission, mode, minZedToken, now)
}

func validateDirectoryObject(kind, objectID string) error {
	if (kind != TypeTeam && kind != TypeSubUnit) || !id.IsUUID(objectID) {
		return errors.New("expected a team or sub-unit ID")
	}
	return nil
}

func (e *EmbeddedEngine) PurgeDirectoryObject(_ context.Context, kind, objectID string) (string, error) {
	if err := validateDirectoryObject(kind, objectID); err != nil {
		return "", err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, t := range e.tuples {
		if (t.ResourceType == kind && t.ResourceID == objectID) || (t.SubjectType == kind && t.SubjectID == objectID) {
			delete(e.tuples, k)
		}
	}
	return e.nextZed(), nil
}

func (e *EmbeddedEngine) LookupRelationSubjects(_ context.Context, resourceType, resourceID, relation, subjectType string) ([]string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	seen := make(map[string]struct{})
	for _, t := range e.tuples {
		if t.CaveatName == "" &&
			t.ResourceType == resourceType &&
			t.ResourceID == resourceID &&
			t.Relation == relation &&
			(subjectType == "" || t.SubjectType == subjectType) &&
			t.SubjectRelation == "" {
			seen[t.SubjectID] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for sid := range seen {
		out = append(out, sid)
	}
	sort.Strings(out)
	return out, nil
}
