package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

var (
	clusterName    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	namespaceName  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	workloadTarget = regexp.MustCompile(`^sid:resource:k8s:([a-z0-9.-]{1,64}):([a-z0-9-]{1,63})/(deploy|sts|ds|pod)/[a-z0-9.-]{1,64}$`)
)

func kubernetesScope(cb *v1.ConnectorBinding) (*v1.KubernetesScope, error) {
	if cb.GetConnectorType() != "cloud.kubernetes" {
		return nil, nil
	}
	var cfg struct {
		Cluster    string          `json:"cluster_name"`
		Namespaces json.RawMessage `json:"namespaces"`
	}
	if err := json.Unmarshal([]byte(cb.ConfigPayloadJson), &cfg); err != nil || !clusterName.MatchString(cfg.Cluster) {
		return nil, errors.New("Kubernetes requires a valid cluster_name")
	}
	scope := &v1.KubernetesScope{ClusterName: cfg.Cluster}
	if cfg.Namespaces != nil {
		if err := json.Unmarshal(cfg.Namespaces, &scope.Namespaces); err != nil || scope.Namespaces == nil {
			return nil, errors.New("Kubernetes namespaces must be an array of namespace names")
		}
		for _, ns := range scope.Namespaces {
			if !namespaceName.MatchString(ns) {
				return nil, fmt.Errorf("invalid Kubernetes namespace %q", ns)
			}
		}
	}
	return scope, nil
}

// Cluster names are DNS subdomains. Match the connector SDK's bounded SID
// segment for names longer than 64 bytes.
func clusterSegment(cluster string) string {
	if len(cluster) <= 64 {
		return cluster
	}
	sum := sha256.Sum256([]byte(cluster))
	return fmt.Sprintf("%s-%x", strings.TrimRight(cluster[:53], "-"), sum[:5])
}

func matchesKubernetesScope(scope *v1.KubernetesScope, payload string) bool {
	var input struct {
		SID       string `json:"target_sid_uri"`
		Namespace string `json:"namespace"`
	}
	if scope == nil || json.Unmarshal([]byte(payload), &input) != nil {
		return false
	}
	target := workloadTarget.FindStringSubmatch(input.SID)
	return target != nil && target[1] == clusterSegment(scope.ClusterName) && namespaceName.MatchString(input.Namespace) && target[2] == input.Namespace && (len(scope.Namespaces) == 0 || slices.Contains(scope.Namespaces, input.Namespace))
}

func validateToolBinding(cb *v1.ConnectorBinding, toolName, payload string) error {
	if cb == nil || !toolMatchesConnectorType(cb.ConnectorType, toolName) {
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("tool_connector_type_mismatch: connector binding %q (%s) is incompatible with MCP tool %q", cb.GetId(), cb.GetConnectorType(), toolName))
	}
	if strings.HasPrefix(toolName, "k8s.") {
		scope, err := kubernetesScope(cb)
		if err != nil || !matchesKubernetesScope(scope, payload) {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("target is outside the Kubernetes binding's cluster or namespaces"))
		}
	}
	return nil
}

func findToolBinding(candidates []*v1.ConnectorBinding, tenantID, toolName, payload string) (*v1.ConnectorBinding, error) {
	var match *v1.ConnectorBinding
	for _, cb := range candidates {
		if cb == nil || cb.TenantId != tenantID || !cb.Enabled || validateToolBinding(cb, toolName, payload) != nil {
			continue
		}
		if match != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("ambiguous connector bindings for MCP tool %q for tenant %q; specify explicit connector_binding_id", toolName, tenantID))
		}
		match = cb
	}
	if match == nil && strings.HasPrefix(toolName, "k8s.") {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no enabled Kubernetes binding for the target cluster and namespace"))
	}
	return match, nil
}

func (s *ControlPlaneServer) findConnectorForToolLocked(tenantID, toolName, payload string) (*v1.ConnectorBinding, error) {
	candidates := make([]*v1.ConnectorBinding, 0, len(s.State.connectors))
	for _, cb := range s.State.connectors {
		candidates = append(candidates, cb)
	}
	return findToolBinding(candidates, tenantID, toolName, payload)
}

func (s *ControlPlaneServer) findConnectorForToolPostgres(ctx context.Context, sess postgres.SessionContext, tenantID, toolName, payload string) (*v1.ConnectorBinding, error) {
	cbs, err := s.State.PGStore.EnabledConnectorBindings(ctx, sess, tenantID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return findToolBinding(cbs, tenantID, toolName, payload)
}

// The task only carries routing fields from the persisted binding.
func bindEdgeTask(env *v1.EdgeTaskEnvelope, cb *v1.ConnectorBinding) error {
	if env.McpToolName == "openmsp.discoverTopology" {
		if cb.Version < 1 || env.ConnectorBindingVersion != cb.Version {
			return execution.ErrStaleOperation
		}
		raw, err := json.Marshal(map[string]string{"connector_type": cb.ConnectorType, "config_payload_json": cb.ConfigPayloadJson})
		if err != nil {
			return err
		}
		env.ToolInputJson = string(raw)
	} else if err := validateToolBinding(cb, env.McpToolName, env.ToolInputJson); err != nil {
		return err
	}
	scope, err := kubernetesScope(cb)
	if err != nil {
		return err
	}
	env.ConnectorBindingId = cb.Id
	env.ConnectorBindingVersion = cb.Version
	env.SecretRefUri = cb.SecretRefUri
	env.KubernetesScope = scope
	env.ConfiguredEndpointUrl, env.AuthMode = ExtractConnectorBindingEndpointAndAuthMode(cb.ConfigPayloadJson)
	return nil
}

func toolMatchesConnectorType(connectorType, toolName string) bool {
	prefix := strings.ToLower(strings.TrimSpace(strings.Split(toolName, ".")[0]))
	ct := strings.ToLower(strings.TrimSpace(connectorType))
	if prefix == "" || ct == "" {
		return false
	}
	switch prefix {
	case "k8s":
		return ct == "cloud.kubernetes"
	case "catalog":
		return strings.HasPrefix(ct, "gitops.")
	default:
		return strings.Contains(ct, prefix)
	}
}

// operationalBinding is an internal read after tenant authorization. The
// public connector RPC uses the caller's own row-level permissions.
func (s *State) operationalBinding(ctx context.Context, tenantID, connectorID string) (*v1.ConnectorBinding, error) {
	cid := strings.TrimSpace(connectorID)
	if !id.IsUUID(cid) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a connector binding UUID is required"))
	}
	if s.PGStore != nil {
		prov, _ := s.ProviderIDs()
		sess := postgres.SessionContext{ProviderID: prov, ScopeMode: "system_projector", AuthorizedTenantIDs: []string{tenantID}}
		return s.PGStore.GetConnectorBinding(ctx, sess, tenantID, cid)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cb := s.connectors[cid]
	if cb == nil || cb.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
	}
	return proto.Clone(cb).(*v1.ConnectorBinding), nil
}
