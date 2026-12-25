package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Catalog keys are an administrator's opt-in to order traffic. In particular,
// an ordinary discovery binding is never a namespace provisioner.
type orderConfig struct {
	CatalogKeys   []string `json:"catalog_keys"`
	EndpointURL   string   `json:"endpoint_url"`
	APIServerURL  string   `json:"api_server_url"`
	SecretStore   string   `json:"cluster_secret_store"`
	ArgoNamespace string   `json:"argo_namespace"`
	Project       string   `json:"argo_project"`
	Repo          string   `json:"argo_repo_url"`
	Revision      string   `json:"argo_revision"`
	Path          string   `json:"argo_path"`
}

func catalogEndpoint(raw string, allowLocal bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#") || strings.TrimSpace(raw) != raw {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	addr, err := netip.ParseAddr(u.Hostname())
	return allowLocal && u.Scheme == "http" && err == nil && addr.IsLoopback()
}

func reservedNamespace(name string) bool {
	return name == "openmsp" || name == "default" || strings.HasPrefix(name, "kube-")
}

func (config orderConfig) validate(cb *v1.ConnectorBinding) error {
	if len(config.CatalogKeys) == 0 {
		return errors.New("catalog_keys must contain at least one blueprint key")
	}
	if cb.ExecutionPlane != "CONTROL_PLANE" || strings.TrimSpace(cb.SecretRefUri) == "" {
		return errors.New("catalog_keys require a credentialed control-plane binding")
	}
	keys := map[string]bool{}
	for _, key := range config.CatalogKeys {
		if strings.TrimSpace(key) != key || key == "" || keys[key] {
			return errors.New("catalog_keys must be distinct nonempty blueprint keys")
		}
		keys[key] = true
	}
	switch cb.ConnectorType {
	case "catalog.webhook":
		if !catalogEndpoint(config.EndpointURL, true) {
			return errors.New("catalog.webhook requires an HTTPS endpoint_url")
		}
	case "cloud.kubernetes":
		if (config.SecretStore != "" || keys["k8s.namespace.provision"]) && !clusterName.MatchString(config.SecretStore) {
			return errors.New("namespace orders require a valid cluster_secret_store")
		}
		if !catalogEndpoint(config.APIServerURL, true) || !namespaceName.MatchString(config.ArgoNamespace) || reservedNamespace(config.ArgoNamespace) ||
			!clusterName.MatchString(config.Project) || !catalogEndpoint(config.Repo, false) || strings.TrimSpace(config.Revision) == "" || config.Revision != strings.TrimSpace(config.Revision) ||
			config.Path == "" || path.IsAbs(config.Path) || path.Clean(config.Path) != config.Path || config.Path == ".." || strings.HasPrefix(config.Path, "../") || strings.TrimSpace(config.Path) != config.Path {
			return errors.New("Kubernetes catalog orders require api_server_url, argo_namespace, argo_project, argo_repo_url, argo_revision and argo_path")
		}
		scope, err := kubernetesScope(cb)
		if err != nil {
			return err
		}
		if len(scope.Namespaces) > 0 {
			if !slices.Contains(scope.Namespaces, config.ArgoNamespace) {
				return errors.New("argo_namespace must be in the binding's namespace scope")
			}
			if !slices.ContainsFunc(scope.Namespaces, func(ns string) bool { return ns != config.ArgoNamespace && !reservedNamespace(ns) }) {
				return errors.New("include at least one allowed target namespace alongside argo_namespace")
			}
		}
	default:
		return errors.New("catalog_keys are supported on catalog.webhook and cloud.kubernetes bindings")
	}
	return nil
}

func (s *ControlPlaneServer) orderBindings(ctx context.Context, sess postgres.SessionContext, tenant string) ([]*v1.ConnectorBinding, error) {
	if db := s.State.PGStore; db != nil {
		reader, err := catalogReader(sess, tenant)
		if err != nil {
			return nil, err
		}
		return db.EnabledConnectorBindings(ctx, reader, tenant)
	}
	// The caller holds the state lock while resolving the entire catalog.
	return slices.Collect(maps.Values(s.State.connectors)), nil
}

func planOrder(tenant string, bp *v1.Blueprint, bindings []*v1.ConnectorBinding, k8sEnabled bool) (serviceorder.Plan, error) {
	var plan serviceorder.Plan
	if bp.Kind != v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC || bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED || (bp.OwnerTenantId != "" && bp.OwnerTenantId != tenant) {
		return plan, errors.New("orders require a published catalog offering for this organization")
	}
	var connector string
	switch bp.FulfillmentWorkflowName {
	case "recordInventoryWorkflow":
		return serviceorder.Plan{Provisioner: serviceorder.Inventory}, nil
	case "provisionWebhookWorkflow":
		plan.Provisioner, connector = serviceorder.Webhook, "catalog.webhook"
	case "grantTimeBoxedRoleWorkflow":
		plan.Provisioner, connector = serviceorder.RoleGrant, "catalog.webhook"
	case "provisionK8sNamespaceWorkflow":
		plan.Provisioner, connector = serviceorder.Kubernetes, "cloud.kubernetes"
	case "provisionArgoApplicationWorkflow":
		plan.Provisioner, connector = serviceorder.GitOps, "cloud.kubernetes"
	default:
		return plan, errors.New("the catalog offering has no registered fulfillment workflow")
	}
	if connector == "cloud.kubernetes" && !k8sEnabled {
		return plan, errors.New("the Kubernetes connector is disabled")
	}
	for _, cb := range bindings {
		if cb == nil || cb.TenantId != tenant || cb.ConnectorType != connector || !cb.Enabled {
			continue
		}
		var cfg orderConfig
		if err := json.Unmarshal([]byte(cb.ConfigPayloadJson), &cfg); err != nil || !slices.Contains(cfg.CatalogKeys, bp.Key) {
			continue
		}
		if plan.BindingID != "" {
			return plan, errors.New("more than one enabled connector serves this offering")
		}
		if err := validateConnectorBindingConfig(tenant, cb); err != nil {
			return plan, errors.New("the catalog connector configuration is invalid")
		}
		if plan.Provisioner == serviceorder.Kubernetes && !clusterName.MatchString(cfg.SecretStore) {
			return plan, errors.New("the namespace offering requires a cluster_secret_store")
		}
		plan.BindingID, plan.BindingVersion = cb.Id, cb.Version
	}
	if !plan.Valid() {
		return plan, errors.New("no enabled connector serves this offering")
	}
	return plan, nil
}

func validateOrderFields(plan serviceorder.Plan, item *v1.ServiceOrderItem, fields map[string]any, bindings []*v1.ConnectorBinding) error {
	for _, key := range []string{"provisioner", "connector_binding_id", "connectorBindingId", "api_server_url", "endpoint_url", "webhook_url", "provider_reference", "temporal_child_wf_id", "provider_state", "order_provider_receipt", "order_operation_id", "order_binding_id", "order_binding_version", "order_blueprint_id", "item_code", "order_action", "requester_pseudonym_id", "expires_at", "operation_id", "reverses"} {
		if _, ok := fields[key]; ok {
			return fmt.Errorf("order field %q is controlled by the catalog", key)
		}
	}
	if plan.Provisioner == serviceorder.RoleGrant {
		_, err := serviceorder.RoleDuration(item)
		return err
	}
	if plan.Provisioner != serviceorder.Kubernetes && plan.Provisioner != serviceorder.GitOps {
		return nil
	}
	if item.OrderAction == v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE {
		return errors.New("deleting a managed namespace or application cannot be reversed by a service order")
	}
	slug, _ := fields["namespace_slug"].(string)
	if !namespaceName.MatchString(slug) {
		return errors.New("namespace_slug must be a Kubernetes namespace name")
	}
	if plan.Provisioner == serviceorder.GitOps {
		if item.OrderAction == v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY {
			return errors.New("an application cannot be modified by a service order")
		}
		app, _ := fields["application"].(string)
		if !namespaceName.MatchString(app) {
			return errors.New("application must be a valid Kubernetes name")
		}
	} else {
		cpu, _ := fields["cpu_quota_cores"].(float64)
		if n, ok := fields["cpu_quota_cores"].(int64); ok {
			cpu = float64(n)
		}
		env, _ := fields["environment"].(string)
		cost, _ := fields["cost_center"].(string)
		if cpu < 2 || cpu > 64 || math.Trunc(cpu) != cpu || !slices.Contains([]string{"dev", "staging", "production"}, env) || cost == "" || strings.TrimSpace(cost) != cost {
			return errors.New("namespace orders require 2 to 64 whole CPU cores, environment and cost center")
		}
	}
	for _, cb := range bindings {
		if cb.GetId() != plan.BindingID {
			continue
		}
		var cfg orderConfig
		if err := json.Unmarshal([]byte(cb.ConfigPayloadJson), &cfg); err != nil || slug == cfg.ArgoNamespace || reservedNamespace(slug) {
			return errors.New("the target namespace is reserved")
		}
		scope, err := kubernetesScope(cb)
		if err != nil || len(scope.Namespaces) > 0 && !slices.Contains(scope.Namespaces, slug) {
			return errors.New("the namespace is outside the catalog connector scope")
		}
		return nil
	}
	return errors.New("missing Kubernetes binding")
}

func prepareOrderItems(msg *v1.CreateWorkItemRequest, wiID string, now *timestamppb.Timestamp) []*v1.ServiceOrderItem {
	for _, item := range msg.OrderItems {
		item.CreatedAt, item.UpdatedAt = now, now
		if item.TargetCfsUri == "" {
			item.TargetCfsUri = "sid:cfs:" + msg.TenantId + ":order-" + item.Id
		}
		item.TemporalChildWfId = serviceorder.WorkflowID(msg.TenantId, wiID) + "-item-" + item.ItemCode
	}
	return msg.OrderItems
}

func orderPlanError(bp *v1.Blueprint, err error) error {
	return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("cannot order %s: %w", bp.Key, err))
}
