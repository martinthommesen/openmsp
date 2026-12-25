package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

type auditAccess uint8

const (
	auditDenied auditAccess = iota
	auditMetadata
	auditFull
)

func (s *State) tenantAuditAccess(ctx context.Context, caller CallerPrincipal, tenantID, minZed string) (*v1.Tenant, auditAccess, error) {
	t, exists, err := s.LookupTenantInternal(ctx, tenantID)
	if err != nil {
		return nil, auditDenied, mapStoreErrorToConnect(err)
	}
	if !exists || t == nil {
		return nil, auditDenied, nil
	}
	spice := s.Drivers.Authz == drivers.AuthzSpiceDB
	if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		// Offboarding deletes the tenant relationships. Retained metadata
		// is governed by the provider that owns this ledger.
		if caller.Role != "compliance_auditor" || t.ProviderId == "" {
			return t, auditDenied, nil
		}
		if !spice {
			return t, auditMetadata, nil
		}
		if s.Authz == nil {
			return t, auditDenied, connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
		}
		ok, zed, err := s.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg, ResourceID: t.ProviderId, Permission: "audit_hash_chain_metadata",
			SubjectType: authz.TypeUser, SubjectID: caller.SubjectID, Consistency: authz.ConsistencyFullyConsistent, Now: time.Now().UTC(),
		})
		if err != nil {
			return t, auditDenied, connect.NewError(connect.CodeUnavailable, err)
		}
		s.RecordZedToken(zed)
		if ok {
			return t, auditMetadata, nil
		}
		return t, auditDenied, nil
	}
	if caller.Role == "compliance_auditor" {
		if !spice {
			return t, auditMetadata, nil
		}
	} else if caller.Role == "client_requester" || caller.IsWorker() || !caller.inTenantScope(t.Id) {
		return t, auditDenied, nil
	}
	if caller.IsMSP() || caller.Role == "client_admin" {
		err = s.checkTenantGrant(ctx, caller, t, "read_audit_ledger_full", true, minZed)
		if err == nil {
			return t, auditFull, nil
		}
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			return t, auditDenied, err
		}
		if caller.IsMSP() && !spice {
			return t, auditDenied, nil
		}
	}
	// The directory may have changed since the client received its token.
	// A former administrator may still hold a metadata-only grant.
	err = s.checkTenantGrant(ctx, caller, t, "read_audit_chain_metadata", true, minZed)
	if connect.CodeOf(err) == connect.CodePermissionDenied {
		return t, auditDenied, nil
	}
	if err != nil {
		return t, auditDenied, err
	}
	return t, auditMetadata, nil
}

func (s *ControlPlaneServer) resolveAuditTargetTenantFenced(ctx context.Context, caller CallerPrincipal, requestedTenantID string) (string, error) {
	if caller.Role == "client_requester" || caller.Role == "agent_worker" {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not authorized to access AuditService", caller.Role))
	}
	raw := strings.TrimSpace(requestedTenantID)
	if caller.IsClientRole() {
		bound := strings.TrimSpace(caller.BoundTenantID)
		if bound == "" {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("client JWT missing bound tenant_id"))
		}
		if raw == "" {
			return bound, nil
		}
		resolved := s.State.ResolveTenantIDContext(ctx, raw)
		if resolved != bound {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("cross-tenant audit access denied"))
		}
		return bound, nil
	}
	return s.State.ResolveTenantIDContext(ctx, raw), nil
}

type auditReadScope struct {
	tenantID string
	full     bool
	session  postgres.SessionContext
}

func (s *ControlPlaneServer) auditReader(ctx context.Context, caller CallerPrincipal, requested, minZed string) (auditReadScope, error) {
	var scope auditReadScope
	tid, err := s.resolveAuditTargetTenantFenced(ctx, caller, requested)
	if err != nil {
		return scope, err
	}
	t, access, err := s.State.tenantAuditAccess(ctx, caller, tid, minZed)
	if err != nil {
		return scope, err
	}
	if t == nil {
		return scope, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if access == auditDenied {
		return scope, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to inspect tenant audit ledger"))
	}

	scope.tenantID, scope.full = t.Id, access == auditFull
	if s.State.PGStore != nil {
		provider, _ := s.State.ProviderIDs()
		scope.session = sessionFromAuthMap(caller, map[string]bool{t.Id: true}, provider, "")
		if scope.session.ScopeMode == "client_approver" {
			scope.session.ScopeMode = "compliance_auditor"
		}
	}
	return scope, nil
}
