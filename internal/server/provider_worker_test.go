package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestPostgresWorkerLostAfterSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	st, admin, _ := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config = mem.Config
	st.TokenAuth = mem.TokenAuth
	st.Capabilities = mem.Capabilities
	tenant := admin.WriteTenantID
	secret := "openbao://tenants/" + tenant + "/apps"
	_, jwt := bearerOption(t, st, id.NewV7(), "agent_worker", tenant)
	var posts, reads atomic.Int32
	var opID atomic.Value
	posted := make(chan struct{}, 1)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" {
			reads.Add(1)
			op := ""
			if operation := opID.Load(); operation != nil {
				op = fmt.Sprintf(`,"operationState":{"operation":{"sync":{"revision":"7654321"},"info":[{"name":"openmsp-operation-id","value":"%s"}]},"phase":"Running"}`, operation)
			}
			fmt.Fprintf(w, `{"metadata":{"name":"checkout"},"spec":{"destination":{"name":"prod","namespace":"payments"}},"status":{"resources":[{"kind":"Deployment","namespace":"payments","name":"checkout"}],"sync":{"revision":"abcdef0","status":"OutOfSync"},"health":{"status":"Progressing"}%s}}`, op)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/api/v1/applications/checkout/sync" {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var msg struct {
				Revision string
				Infos    []struct{ Name, Value string }
			}
			if json.Unmarshal(raw, &msg) != nil || len(msg.Infos) != 1 || msg.Infos[0].Value == "" || msg.Infos[0].Name != "openmsp-operation-id" || msg.Revision != "7654321" {
				t.Errorf("missing sync marker")
				w.WriteHeader(400)
				return
			}
			if posts.Add(1) != 1 {
				t.Error("duplicate POST")
				w.WriteHeader(409)
				return
			}
			opID.Store(msg.Infos[0].Value)
			posted <- struct{}{}
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(remote.Close)
	cb := &v1.ConnectorBinding{TenantId: tenant, ConnectorType: "gitops.argocd", Name: "apps", ExecutionPlane: "CONTROL_PLANE", ConfigPayloadJson: fmt.Sprintf(`{"server":"%s"}`, remote.URL), SecretRefUri: secret, Enabled: true}
	if err := st.PGStore.CreateConnectorBinding(ctx, admin, cb); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewControlPlaneServer(st).Handler())
	t.Cleanup(server.Close)
	client := openmspv1connect.NewIntelligenceServiceClient(server.Client(), server.URL)
	created, err := client.CreateAgentExecution(ctx, v101AuthReq(&v1.CreateAgentExecutionRequest{TenantId: tenant, TemporalWorkflowId: "incident", TemporalRunId: "run-a", IdempotencyKey: id.NewV7()}, jwt))
	if err != nil {
		t.Fatal(err)
	}
	ex := created.Msg.Execution
	input := `{"application":"checkout","target_sid_uri":"sid:resource:k8s:prod:payments/deploy/checkout","target_revision":"7654321","expected_current_revision":"abcdef0"}`
	_, digest, err := audit.CanonicalizeJCS(json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	jti := id.NewV7()
	tool := "argocd.rollbackToRevision"
	token, err := st.Capabilities.Mint(crypto.CapabilityClaims{JTI: jti, TenantID: tenant, ConnectorBindingID: cb.Id, ConnectorBindingVersion: cb.Version, AgentExecutionID: ex.Id, MCPToolName: tool, ApprovedInputSHA256: digest, ExpiresAtUnix: time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"url": server.URL, "jwt": jwt, "request": map[string]string{
		"tenantId": tenant, "agentExecutionId": ex.Id, "connectorBindingId": cb.Id, "connectorBindingVersion": "1", "workItemId": "", "secretRefUri": secret, "mcpToolName": tool,
		"toolInputJson": input, "actionCapabilityToken": token, "capabilityTokenJti": jti,
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Crash after acceptance, reconcile from the provider, then replay the
	// saved result with yet another fresh worker.
	for i := range 3 {
		child := exec.CommandContext(ctx, "node", "../../workers/worker-ts/scripts/submit-remediation-fixture.mjs")
		child.Stdin = bytes.NewReader(payload)
		var output bytes.Buffer
		child.Stdout = &output
		child.Stderr = &output
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- child.Wait() }()
		if i == 0 {
			select {
			case <-posted:
				if err := child.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				if err := <-result; err == nil {
					t.Fatal("first worker unexpectedly completed")
				}
			case err := <-result:
				t.Fatalf("did not submit: %v %.600s", err, output.String())
			}
		} else {
			if err := <-result; err != nil {
				t.Fatalf("recovery %d: %v %.600s", i, err, output.String())
			}
			var result struct{ Outcome, OperationID, TargetRevision string }
			if json.Unmarshal(output.Bytes(), &result) != nil || result.OperationID != opID.Load() || result.Outcome != "SUBMITTED" || result.TargetRevision != "7654321" {
				t.Fatalf("wrong recovered output %.260s", output.String())
			}
		}
	}
	if posts.Load() != 1 || reads.Load() != 2 {
		t.Fatalf("expected precondition, one sync and reconciliation, got GET=%d POST=%d", reads.Load(), posts.Load())
	}
	batch, err := st.PGStore.ReadAgentTrace(ctx, admin, tenant, ex.Id, 0)
	frames := batch.Frames
	if err != nil || len(frames) != 1 {
		t.Fatalf("trace %d %v", len(frames), err)
	}
}
