package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func defaultConnectorMaxSourcePriority(connectorType string) int32 {
	ct := strings.ToLower(strings.TrimSpace(connectorType))
	switch {
	case strings.Contains(ct, "argocd") || strings.Contains(ct, "terraform") || strings.Contains(ct, "gitops"):
		return 95
	case strings.Contains(ct, "otel") || strings.Contains(ct, "trace") || strings.Contains(ct, "discovery"):
		return 40
	case strings.Contains(ct, "prometheus") || strings.Contains(ct, "cloudevents") || strings.Contains(ct, "observability"):
		return 80
	default:
		return 85
	}
}

var connectorKeyPattern = regexp.MustCompile(`^[a-z0-9_]+$`)

var singleSegmentEdgeSecretPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func validateScopedEdgeSecretURI(tenantID, secretURI, scheme string) error {
	prefix := scheme + "://"
	rest := strings.TrimPrefix(secretURI, prefix)
	if rest == "" || strings.Contains(rest, "//") {
		return fmt.Errorf("malformed %s secret_ref_uri", prefix)
	}
	segments := strings.Split(rest, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || !singleSegmentEdgeSecretPattern.MatchString(seg) {
			return fmt.Errorf("invalid path segment in %s secret_ref_uri", prefix)
		}
	}
	hasNsPrefix := scheme == "edge-openbao" && (segments[0] == "kv" || segments[0] == "tenants")
	minSegs := 2
	tenantIdx := 0
	if hasNsPrefix {
		minSegs = 3
		tenantIdx = 1
	}
	if len(segments) < minSegs {
		return fmt.Errorf("%s secret_ref_uri must include tenant scope and secret key", prefix)
	}
	shortSlug := strings.TrimPrefix(tenantID, "tenant-")
	if segments[tenantIdx] != tenantID && segments[tenantIdx] != shortSlug {
		return fmt.Errorf("cross-tenant secret_ref_uri denied: segment %q does not match tenant %q", segments[tenantIdx], tenantID)
	}
	return nil
}

func validTenantSecretRef(tenantID, ref string) bool {
	path, err := kms.ParseTenantOpenBaoSecretRef(tenantID, ref)
	return err == nil && "openbao://"+path == ref && !strings.ContainsAny(ref, " ?#\t\r\n")
}

func validateConnectorBindingConfig(tenantID string, cb *v1.ConnectorBinding) error {
	if cb.ConnectorType == "" || cb.Name == "" {
		return errors.New("connector type and name are required")
	}
	plane := cb.ExecutionPlane
	if plane != "CONTROL_PLANE" && plane != "EDGE_MTLS" {
		return fmt.Errorf("execution_plane must be CONTROL_PLANE or EDGE_MTLS, got %q", cb.ExecutionPlane)
	}
	if plane == "EDGE_MTLS" && strings.TrimSpace(cb.EdgeZone) == "" {
		return errors.New("edge_zone is mandatory for EDGE_MTLS connector bindings")
	}

	if cb.ConnectorType == "catalog.webhook" && strings.TrimSpace(cb.ConfigPayloadJson) == "" {
		return errors.New("catalog.webhook requires catalog_keys and endpoint_url")
	}
	var parsedCfg map[string]any
	if cfgRaw := strings.TrimSpace(cb.ConfigPayloadJson); cfgRaw != "" {
		if err := json.Unmarshal([]byte(cfgRaw), &parsedCfg); err != nil || parsedCfg == nil {
			return errors.New("config_payload_json must be a single JSON object")
		}
		// Go struct decoding folds case. The TypeScript worker reads literal
		// keys, so accepting a shadow key would validate a different value.
		if cb.ConnectorType == "cloud.kubernetes" || cb.ConnectorType == "catalog.webhook" {
			for key := range parsedCfg {
				if !connectorKeyPattern.MatchString(key) {
					return errors.New("use lowercase configuration keys with underscores")
				}
			}
		}
		if _, declared := parsedCfg["catalog_keys"]; declared || cb.ConnectorType == "catalog.webhook" {
			var config orderConfig
			if err := json.Unmarshal([]byte(cfgRaw), &config); err != nil || config.CatalogKeys == nil {
				return errors.New("catalog_keys must be an array of blueprint keys")
			}
			if err := config.validate(cb); err != nil {
				return err
			}
		}
		if _, hasTokFile := parsedCfg["service_account_token_file"]; hasTokFile {
			return errors.New("service_account_token_file is forbidden in ConnectorBinding config_payload_json")
		}
		if _, hasCaFile := parsedCfg["service_account_ca_file"]; hasCaFile {
			return errors.New("service_account_ca_file is forbidden in ConnectorBinding config_payload_json")
		}
		for _, urlKey := range []string{"api_server_url", "endpoint_url", "server", "url", "otlp_endpoint"} {
			if rawVal, exists := parsedCfg[urlKey]; exists && rawVal != nil {
				strVal, isStr := rawVal.(string)
				if !isStr {
					return fmt.Errorf("config_payload_json.%s must be a string", urlKey)
				}
				trimmedURL := strings.TrimSpace(strVal)
				if trimmedURL != "" {
					u, uErr := url.Parse(trimmedURL)
					if uErr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
						return fmt.Errorf("config_payload_json.%s must be a valid http(s) URL", urlKey)
					}
					if u.RawQuery != "" || u.Fragment != "" || strings.Contains(trimmedURL, "?") || strings.Contains(trimmedURL, "#") || u.User != nil {
						return fmt.Errorf("config_payload_json.%s must not contain query parameters, URL fragments, or userinfo", urlKey)
					}
				}
			}
		}
	}

	authMode := ""
	apiServerURL := ""
	if parsedCfg != nil {
		if value, exists := parsedCfg["auth_mode"]; exists {
			m, ok := value.(string)
			if !ok || m == "" {
				return errors.New("auth_mode must be a nonempty string")
			}
			authMode = m
		}
		if u, ok := parsedCfg["api_server_url"].(string); ok {
			apiServerURL = strings.TrimSpace(u)
		}
	}
	isK8sConnector := strings.TrimSpace(cb.ConnectorType) == "cloud.kubernetes"
	if _, err := kubernetesScope(cb); err != nil {
		return err
	}
	if authMode != "" && authMode != "in_cluster_service_account" && authMode != "kubeconfig_bearer_secret" {
		return fmt.Errorf("unsupported auth_mode %q", authMode)
	}
	if isK8sConnector && plane == "CONTROL_PLANE" && authMode == "in_cluster_service_account" {
		return errors.New("in_cluster_service_account auth_mode is restricted strictly to EDGE_MTLS connector bindings")
	}

	openbaoPrefix := "openbao://tenants/" + tenantID + "/"
	sec := strings.TrimSpace(cb.SecretRefUri)
	if sec != "" {
		if strings.Contains(sec, "..") || strings.Contains(sec, "\\") || strings.Contains(sec, "%") {
			return errors.New("secret_ref_uri contains forbidden path traversal or escape characters")
		}
		if plane == "CONTROL_PLANE" {
			if !validTenantSecretRef(tenantID, sec) {
				return fmt.Errorf("CONTROL_PLANE secret_ref_uri must begin with %q", openbaoPrefix)
			}
		} else {
			switch {
			case strings.HasPrefix(sec, "edge-secret://"):
				rest := strings.TrimPrefix(sec, "edge-secret://")
				if rest == "." || !singleSegmentEdgeSecretPattern.MatchString(rest) {
					return errors.New("edge-secret:// URI must be a single-segment local secret name")
				}
			case strings.HasPrefix(sec, "k8s-secret://"):
				if err := validateScopedEdgeSecretURI(tenantID, sec, "k8s-secret"); err != nil {
					return err
				}
			case strings.HasPrefix(sec, "edge-openbao://"):
				if err := validateScopedEdgeSecretURI(tenantID, sec, "edge-openbao"); err != nil {
					return err
				}
			case validTenantSecretRef(tenantID, sec):
				// Valid tenant-scoped OpenBao KV v2 path
			default:
				return fmt.Errorf("EDGE_MTLS secret_ref_uri must begin with \"edge-secret://\", \"k8s-secret://\", \"edge-openbao://\", or %q", openbaoPrefix)
			}
		}
	} else if plane == "CONTROL_PLANE" {
		return fmt.Errorf("CONTROL_PLANE bindings require a secret_ref_uri under %q", openbaoPrefix)
	} else if !isK8sConnector || authMode != "in_cluster_service_account" {
		return errors.New("EDGE_MTLS bindings require a secret unless using a Kubernetes in-cluster service account")
	}
	if isK8sConnector && authMode == "in_cluster_service_account" && (apiServerURL != "" || sec != "") {
		return errors.New("in_cluster_service_account bindings are locked to the local cluster API server and cannot set an external api_server_url or secret_ref_uri")
	}

	if cb.InboundHmacRef != "" && !validTenantSecretRef(tenantID, cb.InboundHmacRef) {
		return fmt.Errorf("inbound_hmac_ref must reference a key under %q", openbaoPrefix)
	}
	return nil
}

func (s *ControlPlaneServer) RegisterConnectorBinding(ctx context.Context, req *connect.Request[v1.RegisterConnectorBindingRequest]) (*connect.Response[v1.RegisterConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
	if strings.EqualFold(strings.TrimSpace(req.Msg.ConnectorType), "cloud.kubernetes") && !s.State.Drivers.K8sConnectorEnabled {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.ConnectorServiceRegisterConnectorBindingProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.RegisterConnectorBindingResponse, error) {
		now := timestamppb.Now()
		cb := &v1.ConnectorBinding{
			Id:                id.NewV7(),
			TenantId:          tenantID,
			ConnectorType:     strings.TrimSpace(req.Msg.ConnectorType),
			Name:              strings.TrimSpace(req.Msg.Name),
			MaxSourcePrio:     defaultConnectorMaxSourcePriority(req.Msg.ConnectorType),
			ExecutionPlane:    strings.TrimSpace(req.Msg.ExecutionPlane),
			EdgeZone:          strings.TrimSpace(req.Msg.EdgeZone),
			SecretRefUri:      strings.TrimSpace(req.Msg.SecretRefUri),
			InboundHmacRef:    strings.TrimSpace(req.Msg.InboundHmacRef),
			ConfigPayloadJson: strings.TrimSpace(req.Msg.ConfigPayloadJson),
			Enabled:           true,
			Version:           1,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if cb.ExecutionPlane == "CONTROL_PLANE" {
			cb.EdgeZone = ""
		}
		if vErr := validateConnectorBindingConfig(tenantID, cb); vErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageConnectors, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if uErr := s.State.PGStore.CreateConnectorBinding(ctx, sess, cb); uErr != nil {
				return nil, uErr
			}
			if s.State.Authz != nil {
				if err := s.State.updateRelationships(ctx, tenantID, []authz.Relationship{
					{ResourceType: authz.TypeConnectorBinding, ResourceID: cb.Id, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenantID},
					{ResourceType: authz.TypeConnectorBinding, ResourceID: cb.Id, Relation: "authorized_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID},
				}, false); err != nil {
					return nil, err
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "connector.registered", "openmsp://connector/"+cb.Id, map[string]any{"type": cb.ConnectorType, "plane": cb.ExecutionPlane})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			if err := s.scheduleDiscovery(ctx, sess, cb); err != nil {
				return nil, err
			}
			return &v1.RegisterConnectorBindingResponse{Binding: cb, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		for _, existing := range s.State.connectors {
			if existing.TenantId == cb.TenantId && existing.ConnectorType == cb.ConnectorType && existing.Name == cb.Name {
				s.State.mu.Unlock()
				return nil, postgres.ErrBindingExists
			}
		}
		s.State.connectors[cb.Id] = cb
		seal := s.State.appendAuditLocked(cb.TenantId, caller, "connector.registered", "openmsp://connector/"+cb.Id, map[string]any{"type": cb.ConnectorType, "plane": cb.ExecutionPlane})
		clonedCB := proto.Clone(cb).(*v1.ConnectorBinding)
		s.State.mu.Unlock()
		if err := s.scheduleDiscovery(ctx, postgres.SessionContext{}, clonedCB); err != nil {
			return nil, err
		}
		return &v1.RegisterConnectorBindingResponse{Binding: clonedCB, AuditSeal: seal}, nil
	})
}

func validateBindingChange(binding string, version int64, key string) error {
	if version < 1 || strings.TrimSpace(key) == "" || !id.IsUUID(binding) {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("connector_binding_id, a positive expected_version and an idempotency_key are required"))
	}
	return nil
}

func (s *ControlPlaneServer) editConnectorBinding(cb *v1.ConnectorBinding, edit *v1.UpdateConnectorBindingRequest) error {
	if cb.Version != edit.ExpectedVersion {
		return postgres.ErrVersionConflict
	}
	if edit.SecretRefUri == nil && edit.InboundHmacRef == nil && edit.ConfigPayloadJson == nil {
		if edit.Enabled == nil {
			return connect.NewError(connect.CodeInvalidArgument, errors.New("specify at least one connector change"))
		}
		// Pausing must remain possible even when a saved configuration is invalid.
		if !*edit.Enabled {
			cb.Enabled = false
			return nil
		}
	}
	if edit.SecretRefUri != nil {
		cb.SecretRefUri = strings.TrimSpace(*edit.SecretRefUri)
	}
	if edit.InboundHmacRef != nil {
		cb.InboundHmacRef = strings.TrimSpace(*edit.InboundHmacRef)
	}
	if edit.ConfigPayloadJson != nil {
		cb.ConfigPayloadJson = strings.TrimSpace(*edit.ConfigPayloadJson)
	}
	if edit.Enabled != nil {
		cb.Enabled = *edit.Enabled
	}
	if cb.ConnectorType == "cloud.kubernetes" && cb.Enabled && !s.State.Drivers.K8sConnectorEnabled {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
	}
	if err := validateConnectorBindingConfig(cb.TenantId, cb); err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	return nil
}

func (s *ControlPlaneServer) UpdateConnectorBinding(ctx context.Context, req *connect.Request[v1.UpdateConnectorBindingRequest]) (*connect.Response[v1.UpdateConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
	if err := validateBindingChange(req.Msg.ConnectorBindingId, req.Msg.ExpectedVersion, req.Msg.IdempotencyKey); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.ConnectorServiceUpdateConnectorBindingProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpdateConnectorBindingResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageConnectors, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			cb, gErr := s.State.PGStore.GetConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId)
			if gErr != nil {
				return nil, gErr
			}
			if err := s.editConnectorBinding(cb, req.Msg); err != nil {
				return nil, err
			}
			if err := s.State.PGStore.UpdateConnectorBinding(ctx, sess, cb, req.Msg.ExpectedVersion); err != nil {
				return nil, err
			}
			if s.State.Authz != nil {
				agentRel := []authz.Relationship{
					{ResourceType: authz.TypeConnectorBinding, ResourceID: cb.Id, Relation: "authorized_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID},
				}
				if err := s.State.updateRelationships(ctx, tenantID, agentRel, !cb.Enabled); err != nil {
					return nil, err
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "connector.updated", "openmsp://connector/"+cb.Id, map[string]any{"version": cb.Version, "enabled": cb.Enabled})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			if err := s.scheduleDiscovery(ctx, sess, cb); err != nil {
				return nil, err
			}
			return &v1.UpdateConnectorBindingResponse{Binding: cb, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
		if !ok || cb.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
		}
		candidate := proto.Clone(cb).(*v1.ConnectorBinding)
		if err := s.editConnectorBinding(candidate, req.Msg); err != nil {
			s.State.mu.Unlock()
			return nil, err
		}
		candidate.Version++
		candidate.UpdatedAt = timestamppb.Now()
		s.State.connectors[candidate.Id] = candidate
		seal := s.State.appendAuditLocked(candidate.TenantId, caller, "connector.updated", "openmsp://connector/"+candidate.Id, map[string]any{"version": candidate.Version, "enabled": candidate.Enabled})
		saved := proto.Clone(candidate).(*v1.ConnectorBinding)
		s.State.mu.Unlock()
		if err := s.scheduleDiscovery(ctx, postgres.SessionContext{}, saved); err != nil {
			return nil, err
		}
		return &v1.UpdateConnectorBindingResponse{Binding: saved, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetConnectorBinding(ctx context.Context, req *connect.Request[v1.GetConnectorBindingRequest]) (*connect.Response[v1.GetConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		cb, gErr := s.State.PGStore.GetConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId)
		if gErr != nil {
			return nil, mapStoreErrorToConnect(gErr)
		}
		if cb == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
		}
		return connect.NewResponse(&v1.GetConnectorBindingResponse{Binding: cb}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
	if !ok || cb.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
	}
	return connect.NewResponse(&v1.GetConnectorBindingResponse{Binding: proto.Clone(cb).(*v1.ConnectorBinding)}), nil
}

func (s *ControlPlaneServer) ListConnectorBindings(ctx context.Context, req *connect.Request[v1.ListConnectorBindingsRequest]) (*connect.Response[v1.ListConnectorBindingsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var out []*v1.ConnectorBinding
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListConnectorBindings(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, cb := range s.State.connectors {
			if cb.TenantId == tenantID {
				out = append(out, proto.Clone(cb).(*v1.ConnectorBinding))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListConnectorBindingsResponse{Bindings: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteConnectorBinding(ctx context.Context, req *connect.Request[v1.DeleteConnectorBindingRequest]) (*connect.Response[v1.DeleteConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
	if err := validateBindingChange(req.Msg.ConnectorBindingId, req.Msg.ExpectedVersion, req.Msg.IdempotencyKey); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.ConnectorServiceDeleteConnectorBindingProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.DeleteConnectorBindingResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageConnectors, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			records, dErr := s.State.PGStore.DeleteConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId, req.Msg.ExpectedVersion)
			if dErr != nil {
				return nil, dErr
			}
			if err := s.State.syncServiceAnchors(ctx, tenantID, records); err != nil {
				return nil, err
			}
			if s.State.Authz != nil {
				if err := s.State.updateRelationships(ctx, tenantID, []authz.Relationship{
					{ResourceType: authz.TypeConnectorBinding, ResourceID: req.Msg.ConnectorBindingId, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenantID},
					{ResourceType: authz.TypeConnectorBinding, ResourceID: req.Msg.ConnectorBindingId, Relation: "authorized_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID},
				}, true); err != nil {
					return nil, err
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "connector.deleted", "openmsp://connector/"+req.Msg.ConnectorBindingId, map[string]any{"id": req.Msg.ConnectorBindingId, "version": req.Msg.ExpectedVersion, "withdrawn_assertions": len(records)})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.DeleteConnectorBindingResponse{AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
		if !ok || cb.TenantId != tenantID || cb.Version != req.Msg.ExpectedVersion {
			return nil, postgres.ErrVersionConflict
		}
		records := s.State.Graph.WithdrawBinding(tenantID, cb.Id)
		s.State.recordMemoryAssertionsLocked(records)
		if err := s.State.syncServiceAnchors(ctx, tenantID, records); err != nil {
			return nil, err
		}
		delete(s.State.connectors, req.Msg.ConnectorBindingId)
		seal := s.State.appendAuditLocked(tenantID, caller, "connector.deleted", "openmsp://connector/"+req.Msg.ConnectorBindingId, map[string]any{"id": req.Msg.ConnectorBindingId, "version": req.Msg.ExpectedVersion, "withdrawn_assertions": len(records)})
		return &v1.DeleteConnectorBindingResponse{AuditSeal: seal}, nil
	})
}
