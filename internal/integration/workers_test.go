package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
)

type syncLogBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	changed chan struct{}
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	select {
	case b.changed <- struct{}{}:
	default:
	}
	return n, err
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func repoRootDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func writeFixture(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func workerCredentials(t *testing.T, cert, key, ca []byte) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath, caPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	writeFixture(t, certPath, cert)
	writeFixture(t, keyPath, key)
	writeFixture(t, caPath, ca)
	return certPath, keyPath, caPath
}

func startWorker(t *testing.T, ctx context.Context, state *server.State, serverURL, temporalAddr, llmURL string) *syncLogBuffer {
	t.Helper()
	cert, key, ca, err := state.SpiffeDev.IssueInternalWorkerClientPEM("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatal(err)
	}
	wCertFile, wKeyFile, wCAFile := workerCredentials(t, cert, key, ca)
	return startNodeWorker(t, ctx, "worker-ts",
		"OPENMSP_PROFILE=production-ha",
		"OPENMSP_CONTROL_PLANE_URL="+serverURL,
		"OPENMSP_CONTROL_PLANE_INTERNAL_URL="+serverURL,
		"OPENMSP_INTERNAL_TLS_CERT_FILE="+wCertFile,
		"OPENMSP_INTERNAL_TLS_KEY_FILE="+wKeyFile,
		"OPENMSP_INTERNAL_TLS_CA_FILE="+wCAFile,
		"OPENMSP_TEMPORAL_ADDR="+temporalAddr,
		"OPENMSP_TEMPORAL_NAMESPACE=default",
		"OPENMSP_WORKER_HEALTH_PORT=0",
		"OPENMSP_ALLOW_LOOPBACK_FOR_LOCAL_TEST=true",
		"OPENMSP_LLM_API_URL="+llmURL,
		"OPENMSP_LLM_API_KEY=local-vllm-test-key",
		"OPENMSP_LLM_PROVIDER_ID=local_vllm",
		"OPENMSP_LLM_MODEL=qwen2.5-coder:32b",
		"OPENMSP_LLM_REGION=eu-north-1",
	)
}

func startEdgeWorker(t *testing.T, ctx context.Context, state *server.State, edgeURL string) *syncLogBuffer {
	t.Helper()
	edgeTmpDir := t.TempDir()
	certPEM, keyPEM, caPEM, err := state.SpiffeDev.IssueEdgeWorkerClientPEM(id.DemoTenantFjordBankID, "no-oslo-dc1")
	if err != nil {
		t.Fatalf("IssueEdgeWorkerClientPEM: %v", err)
	}
	certFile, keyFile, caFile := workerCredentials(t, certPEM, keyPEM, caPEM)
	for _, binding := range []string{"argocd-fjord-edge", "argocd-prod-mesh"} {
		writeFixture(t, filepath.Join(edgeTmpDir, "projected", binding, "token"), []byte("fjord-vpc-projected-argo-secret\n"))
	}

	return startNodeWorker(t, ctx, "edge-worker",
		"OPENMSP_PROFILE=production-ha",
		"OPENMSP_EDGE_GATEWAY_URL="+edgeURL,
		"OPENMSP_EDGE_TLS_CERT_FILE="+certFile,
		"OPENMSP_EDGE_TLS_KEY_FILE="+keyFile,
		"OPENMSP_EDGE_SPIFFE_CA_FILE="+caFile,
		"OPENMSP_CAPABILITY_ED25519_PUBLIC_KEY="+state.Capabilities.Ed25519PublicKeyBase64URL(),
		"OPENMSP_EDGE_SECRET_MOUNT_DIR="+filepath.Join(edgeTmpDir, "projected"),
		"OPENMSP_EDGE_POLL_INTERVAL_MS=150",
		"OPENMSP_EDGE_HEARTBEAT_INTERVAL_MS=300",
		"OPENMSP_EDGE_HEALTH_PORT=0",
		"OPENMSP_ALLOW_LOOPBACK_FOR_LOCAL_TEST=true",
	)
}

func startNodeWorker(t *testing.T, ctx context.Context, worker string, env ...string) *syncLogBuffer {
	t.Helper()
	child, stop := context.WithCancel(ctx)
	cmd := exec.CommandContext(child, "node", "dist/index.js")
	cmd.Dir = filepath.Join(repoRootDir(t), "workers", worker)
	cmd.Env = append(cmd.Environ(), env...)
	logs := &syncLogBuffer{changed: make(chan struct{}, 1)}
	cmd.Stdout, cmd.Stderr = logs, logs
	cmd.WaitDelay = 3 * time.Second
	if err := cmd.Start(); err != nil {
		stop()
		t.Fatalf("start %s: %v", worker, err)
	}
	// Cmd.Wait also joins the stdout and stderr copy goroutines.
	var exitErr error
	done := make(chan struct{})
	go func() { exitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	started := "openmsp-" + worker + "_started"
	deadline := time.NewTimer(35 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-done:
			t.Fatalf("%s exited during startup (%v): %s", worker, exitErr, logs.String())
		case <-ctx.Done():
			t.Fatalf("starting %s: %v", worker, ctx.Err())
		case <-deadline.C:
			t.Fatalf("%s did not report startup: %s", worker, logs.String())
		case <-logs.changed:
			for line := range strings.SplitSeq(logs.String(), "\n") {
				var startup struct {
					Msg     string `json:"msg"`
					Port    uint16 `json:"healthPort"`
					MTLS    bool   `json:"internalSpiffeMtlsEnabled"`
					Bundled bool   `json:"prebundledWorkflowIsolate"`
				}
				if json.Unmarshal([]byte(line), &startup) != nil || startup.Msg != started {
					continue
				}
				if startup.Port == 0 {
					t.Fatalf("%s did not report its bound health port", worker)
				}
				if worker == "worker-ts" && (!startup.MTLS || !startup.Bundled) {
					t.Fatalf("expected SPIFFE mTLS and a pre-bundled workflow isolate: %s", line)
				}
				waitHTTP(t, ctx, worker, fmt.Sprintf("http://127.0.0.1:%d/readyz", startup.Port), http.StatusOK)
				return logs
			}
		}
	}
}
