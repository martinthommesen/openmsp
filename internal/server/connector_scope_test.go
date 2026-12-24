package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

func TestKubernetesScopeBindsSelectionApprovalAndEdgeDispatch(t *testing.T) {
	const payload = `{"target_sid_uri":"sid:resource:k8s:blue:payments/deploy/api","namespace":"payments"}`
	const tool = "k8s.rolloutRestart"
	binding := func(id, cfg string) *v1.ConnectorBinding {
		return &v1.ConnectorBinding{Id: id, TenantId: "tenant", Enabled: true, ConnectorType: "cloud.kubernetes", ConfigPayloadJson: cfg}
	}
	good := binding("east", `{"cluster_name":"blue","namespaces":["payments"]}`)
	for _, bad := range []*v1.ConnectorBinding{
		binding("wrong-cluster", `{"cluster_name":"green"}`),
		binding("wrong-namespace", `{"cluster_name":"blue","namespaces":["inventory"]}`),
		binding("unscoped", "{}"),
		binding("invalid-list", `{"cluster_name":"blue","namespaces":null}`),
	} {
		if got, err := findToolBinding([]*v1.ConnectorBinding{bad}, "tenant", tool, payload); got != nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("selected %v, error %v", got, err)
		}
		if got, err := findToolBinding([]*v1.ConnectorBinding{bad, good}, "tenant", tool, payload); err != nil || got != good {
			t.Fatalf("routing failed %v, %v", got, err)
		}
		if err := bindEdgeTask(&v1.EdgeTaskEnvelope{McpToolName: tool, ToolInputJson: payload}, bad); err == nil {
			t.Errorf("dispatched to %s", bad.Id)
		}
	}
	task := &v1.EdgeTaskEnvelope{McpToolName: tool, ToolInputJson: payload, KubernetesScope: &v1.KubernetesScope{ClusterName: "green"}}
	if err := bindEdgeTask(task, good); err != nil || task.KubernetesScope.ClusterName != "blue" || len(task.KubernetesScope.Namespaces) != 1 || task.KubernetesScope.Namespaces[0] != "payments" {
		t.Fatalf("wrong bound scope %v: %v", task, err)
	}
	if err := validateToolBinding(good, tool, strings.Replace(payload, "blue:payments", "blue:other", 1)); err == nil {
		t.Error("accepted input namespace from a different target")
	}
}

func TestLongClusterSID(t *testing.T) {
	cluster := strings.Repeat("a", 65)
	if got := clusterSegment(cluster); got != strings.Repeat("a", 53)+"-635361c48b" {
		t.Fatalf("unexpected cluster segment %s", got)
	}
}

func TestDiscoveryRequiresCurrentBinding(t *testing.T) {
	binding := &v1.ConnectorBinding{Id: "current", Version: 4, ConnectorType: "gitops.argocd", ConfigPayloadJson: `{"server":"https://correct.invalid"}`}
	env := &v1.EdgeTaskEnvelope{McpToolName: "openmsp.discoverTopology", ConnectorBindingVersion: 3, ToolInputJson: `{"server":"https://old.invalid"}`}
	if err := bindEdgeTask(env, binding); err == nil {
		t.Fatal("stale discovery configuration accepted")
	}
	env.ConnectorBindingVersion = 4
	if err := bindEdgeTask(env, binding); err != nil || !strings.Contains(env.ToolInputJson, "correct.invalid") || strings.Contains(env.ToolInputJson, "old.invalid") {
		t.Fatalf("unexpected bound discovery request: %v, %v", env, err)
	}
}
