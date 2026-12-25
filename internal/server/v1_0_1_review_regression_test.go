package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"github.com/martinthommesen/openmsp/internal/testutil"
	"github.com/nats-io/nats.go/jetstream"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func v101RepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func v101FindHelmBinary() string {
	if p, err := exec.LookPath("helm"); err == nil && p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".local", "bin", "helm")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func v101StartMemServer(t *testing.T) (*State, *ControlPlaneServer, *httptest.Server, string, string) {
	t.Helper()
	t.Setenv("OPENMSP_PROFILE", "k3d-dev")
	t.Setenv("OPENMSP_SEED_DEMO", "true")
	t.Setenv("OPENMSP_K8S_CONNECTOR_ENABLED", "true")
	ctx := context.Background()
	st, err := NewStateWithConfig(ctx, StateConfig{
		Profile:    "k3d-dev",
		Domain:     "openmsp.local",
		TMFEnabled: true,
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig: %v", err)
	}
	t.Cleanup(func() { st.Close(context.Background()) })
	st.AllowLoopbackWebhooksForTest = true
	cp := NewControlPlaneServer(st)
	srv := httptest.NewServer(cp.Handler())
	t.Cleanup(srv.Close)

	now := time.Now().UTC()
	leadJWT, err := st.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, now)
	if err != nil {
		t.Fatalf("MintDevToken(lead): %v", err)
	}
	opJWT, err := st.TokenAuth.MintDevToken(id.DemoActorErikID, "msp_operator", "", time.Hour, now)
	if err != nil {
		t.Fatalf("MintDevToken(op): %v", err)
	}
	return st, cp, srv, leadJWT, opJWT
}

func v101AuthReq[T any](msg *T, jwt string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", "Bearer "+jwt)
	return req
}

type v101K8sDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name string `yaml:"name"`
					Env  []struct {
						Name      string `yaml:"name"`
						Value     string `yaml:"value"`
						ValueFrom *struct {
							SecretKeyRef *struct {
								Name     string `yaml:"name"`
								Key      string `yaml:"key"`
								Optional bool   `yaml:"optional"`
							} `yaml:"secretKeyRef"`
							FieldRef *struct {
								FieldPath string `yaml:"fieldPath"`
							} `yaml:"fieldRef"`
						} `yaml:"valueFrom"`
					} `yaml:"env"`
				} `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

func v101ExtractContainerEnv(t *testing.T, renderedYAML []byte, kind, namePrefix, containerName string) map[string]string {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(renderedYAML))
	for {
		var doc v101K8sDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode rendered YAML: %v", err)
		}
		if doc.Kind != kind || !strings.HasPrefix(doc.Metadata.Name, namePrefix) {
			continue
		}
		for _, c := range doc.Spec.Template.Spec.Containers {
			if c.Name != containerName {
				continue
			}
			env := make(map[string]string, len(c.Env))
			for _, e := range c.Env {
				if e.Value != "" {
					env[e.Name] = e.Value
					continue
				}
				if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
					if e.ValueFrom.SecretKeyRef.Optional {
						continue
					}
					env[e.Name] = "test-placeholder-" + e.ValueFrom.SecretKeyRef.Key
					continue
				}
				if e.ValueFrom != nil && e.ValueFrom.FieldRef != nil {
					env[e.Name] = "openmsp-pod-0"
					continue
				}
				env[e.Name] = e.Value
			}
			return env
		}
	}
	t.Fatalf("container %q not found in %s/%s*", containerName, kind, namePrefix)
	return nil
}

// =============================================================================
// D01 / D02: Rendered Helm envs for BOTH k3d-dev & production-ha fed directly
// into drivers.FromEnv (control-plane + bootstrap-job)
// =============================================================================

func TestV101Regression_D01_D02_HelmRenderedEnvsIntoDriversFromEnv(t *testing.T) {
	// Direct regression: scientific notation on OPENMSP_S3_MAX_ATTACHMENT_BYTES MUST fail closed (`D01`).
	if _, err := drivers.FromEnv(func(k string) string {
		if k == "OPENMSP_S3_MAX_ATTACHMENT_BYTES" {
			return "2.62144e+07"
		}
		return ""
	}); err == nil {
		t.Fatal("D01: expected drivers.FromEnv to reject scientific notation 2.62144e+07")
	}

	helmBin := v101FindHelmBinary()
	if helmBin == "" {
		t.Skip("helm binary not found in PATH or ~/.local/bin")
	}
	chartDir := filepath.Join(v101RepoRoot(t), "deploy", "helm", "openmsp")

	profiles := []struct {
		name string
		args []string
	}{
		{
			name: "k3d-dev",
			args: []string{
				"template", "openmsp", chartDir,
				"--set", "global.profile=k3d-dev",
			},
		},
		{
			name: "production-ha",
			args: []string{
				"template", "openmsp", chartDir,
				"--set", "global.profile=production-ha",
				"--set", "secrets.existingSecretName=openmsp-prod-secrets",
				"--set", "secrets.edgeMtlsSecretName=openmsp-edge-spiffe-tls",
				"--set", "bootstrapJob.initialProvider.slug=nordic-msp",
				"--set", "bootstrapJob.initialProvider.name=NordicCloudMSP",
				"--set", "bootstrapJob.initialProvider.adminSubjectId=oidc-admin-1",
				"--set", "global.odaCanvas.emitComponentCRD=true",
			},
		},
	}

	for _, prof := range profiles {
		t.Run(prof.name, func(t *testing.T) {
			out, err := exec.Command(helmBin, prof.args...).CombinedOutput()
			if err != nil {
				t.Fatalf("helm %v failed: %v\n%s", prof.args, err, string(out))
			}

			// Extract control-plane Deployment env and feed directly into drivers.FromEnv (`D01`).
			cpEnv := v101ExtractContainerEnv(t, out, "Deployment", "openmsp-control-plane", "control-plane")
			if got := cpEnv["OPENMSP_S3_MAX_ATTACHMENT_BYTES"]; got != "26214400" {
				t.Fatalf("D01 (%s): expected OPENMSP_S3_MAX_ATTACHMENT_BYTES=\"26214400\", got %q", prof.name, got)
			}
			cpCfg, err := drivers.FromEnv(func(k string) string { return cpEnv[k] })
			if err != nil {
				t.Fatalf("D01 (%s): control-plane drivers.FromEnv rejected rendered Helm env: %v", prof.name, err)
			}
			if cpCfg.S3MaxAttachmentBytes != 26214400 {
				t.Fatalf("D01 (%s): expected S3MaxAttachmentBytes=26214400, got %d", prof.name, cpCfg.S3MaxAttachmentBytes)
			}

			// Extract bootstrap Job env and feed directly into drivers.FromEnv (`D02`).
			bootEnv := v101ExtractContainerEnv(t, out, "Job", "openmsp-bootstrap", "bootstrap")
			bootCfg, err := drivers.FromEnv(func(k string) string { return bootEnv[k] })
			if err != nil {
				t.Fatalf("D02 (%s): bootstrap-job drivers.FromEnv rejected rendered Helm env: %v", prof.name, err)
			}
			if bootCfg.Storage != drivers.StoragePostgres || strings.TrimSpace(bootCfg.PostgresAppDSN) == "" {
				t.Fatalf("D02 (%s): expected resolved PostgresAppDSN from bootstrap-job env, got %+v", prof.name, bootCfg)
			}
		})
	}
}

// =============================================================================
// D08: Parse all 11 advertised ODA specification URLs from standalone manifest
// AND rendered oda-component.yaml; assert 200 on all 11 and 404 on TMF634/651
// =============================================================================

type v101ODAComponentDoc struct {
	Kind string `yaml:"kind"`
	Spec struct {
		CoreFunction struct {
			ExposedAPIs []struct {
				Name          string `yaml:"name"`
				Specification []struct {
					URL string `yaml:"url"`
				} `yaml:"specification"`
			} `yaml:"exposedAPIs"`
		} `yaml:"coreFunction"`
		SecurityFunction struct {
			ExposedAPIs []struct {
				Name          string `yaml:"name"`
				Specification []struct {
					URL string `yaml:"url"`
				} `yaml:"specification"`
			} `yaml:"exposedAPIs"`
		} `yaml:"securityFunction"`
	} `yaml:"spec"`
}

func v101ExtractODASpecPaths(t *testing.T, yamlBytes []byte) []string {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(yamlBytes))
	var paths []string
	for {
		var doc v101ODAComponentDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode ODA YAML: %v", err)
		}
		if doc.Kind != "Component" {
			continue
		}
		collect := func(apis []struct {
			Name          string `yaml:"name"`
			Specification []struct {
				URL string `yaml:"url"`
			} `yaml:"specification"`
		}) {
			for _, api := range apis {
				for _, spec := range api.Specification {
					u, pErr := url.Parse(strings.TrimSpace(spec.URL))
					if pErr != nil || u.Path == "" {
						t.Fatalf("invalid ODA specification url %q: %v", spec.URL, pErr)
					}
					paths = append(paths, u.Path)
				}
			}
		}
		collect(doc.Spec.CoreFunction.ExposedAPIs)
		collect(doc.Spec.SecurityFunction.ExposedAPIs)
	}
	return paths
}

func TestV101Regression_D08_ODAComponentDeclaredSpecURLs(t *testing.T) {
	root := v101RepoRoot(t)
	standaloneRaw, err := os.ReadFile(filepath.Join(root, "deploy", "oda-canvas", "openmsp-oda-component.yaml"))
	if err != nil {
		t.Fatalf("read standalone openmsp-oda-component.yaml: %v", err)
	}
	standalonePaths := v101ExtractODASpecPaths(t, standaloneRaw)
	if len(standalonePaths) != 11 {
		t.Fatalf("D08: expected exactly 11 advertised ODA specification URLs in standalone manifest, got %d: %v", len(standalonePaths), standalonePaths)
	}

	_, cp, _, _, _ := v101StartMemServer(t)
	mux := cp.Handler()

	checkAllPaths := func(label string, paths []string) {
		t.Helper()
		for _, p := range paths {
			if strings.Contains(strings.ToUpper(p), "TMF634") || strings.Contains(strings.ToUpper(p), "TMF651") {
				t.Fatalf("D08 (%s): unimplemented API leaked into ODA component manifest: %s", label, p)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("D08 (%s): expected HTTP 200 for advertised ODA spec %s, got %d", label, p, rec.Code)
			}
		}
	}
	checkAllPaths("standalone", standalonePaths)

	// Verify rendered Helm `oda-component.yaml` also declares the exact same 11 working spec URLs.
	if helmBin := v101FindHelmBinary(); helmBin != "" {
		chartDir := filepath.Join(root, "deploy", "helm", "openmsp")
		rendered, rErr := exec.Command(
			helmBin, "template", "openmsp", chartDir,
			"--set", "global.profile=k3d-dev",
			"--set", "global.odaCanvas.emitComponentCRD=true",
		).CombinedOutput()
		if rErr != nil {
			t.Fatalf("helm template oda-component.yaml: %v\n%s", rErr, string(rendered))
		}
		renderedPaths := v101ExtractODASpecPaths(t, rendered)
		if len(renderedPaths) != 11 {
			t.Fatalf("D08: expected 11 ODA spec URLs in rendered Helm oda-component.yaml, got %d: %v", len(renderedPaths), renderedPaths)
		}
		checkAllPaths("helm-rendered", renderedPaths)
	}

	// Verify unimplemented TMF634 & TMF651 strictly return 404.
	for _, unimpl := range []string{
		"/openapi/tmf/TMF634-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF651-v5.0.0.oas.yaml",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, unimpl, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("D08: expected HTTP 404 on unimplemented %s, got %d", unimpl, rec.Code)
		}
	}
}

// =============================================================================
// D10: Delayed lease cleanup with both 8-char and 36-char holder IDs preserves
// successor revision 2 (encoded from review-data/lease_test.go)
// =============================================================================

type v101MockLeaseKV struct {
	jetstream.KeyValue
	mu      sync.Mutex
	owner   string
	rev     uint64
	deleted bool
}

type v101MockLeaseEntry struct {
	jetstream.KeyValueEntry
	owner string
	rev   uint64
}

func (e *v101MockLeaseEntry) Value() []byte    { return []byte(e.owner) }
func (e *v101MockLeaseEntry) Revision() uint64 { return e.rev }

func (m *v101MockLeaseKV) Create(_ context.Context, _ string, value []byte, _ ...jetstream.KVCreateOpt) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.owner = string(value)
	m.rev++
	return m.rev, nil
}

func (m *v101MockLeaseKV) Update(_ context.Context, _ string, value []byte, last uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rev != last {
		return 0, errors.New("wrong last sequence")
	}
	m.owner = string(value)
	m.rev++
	return m.rev, nil
}

func (m *v101MockLeaseKV) Get(_ context.Context, _ string) (jetstream.KeyValueEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &v101MockLeaseEntry{owner: m.owner, rev: m.rev}, nil
}

func (m *v101MockLeaseKV) Delete(_ context.Context, _ string, _ ...jetstream.KVDeleteOpt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = true
	return nil
}

func TestV101Regression_D10_DelayedLeaseCleanupPreservesSuccessor(t *testing.T) {
	first, second := id.NewV7(), id.NewV7()
	for _, size := range []int{8, 36} {
		t.Run(fmt.Sprintf("holder_len_%d", size), func(t *testing.T) {
			a := "cp-wal-" + first[:size]
			b := "cp-wal-" + second[:size]
			ctx, cancel := context.WithCancel(context.Background())
			lease := &v101MockLeaseKV{}
			err := streaming.RunWithKVLeaderLease(ctx, lease, "wal_relay", a, time.Second, time.Second, func(leaseCtx context.Context) error {
				cancel()
				<-leaseCtx.Done()
				// Simulated delayed shutdown during which KV TTL expired and successor acquired revision 2.
				time.Sleep(120 * time.Millisecond)
				if _, cErr := lease.Create(context.Background(), "wal_relay", []byte(b)); cErr != nil {
					return cErr
				}
				return leaseCtx.Err()
			})
			lease.mu.Lock()
			deleted := lease.deleted
			rev := lease.rev
			owner := lease.owner
			lease.mu.Unlock()
			if deleted {
				t.Fatalf("D10 (len=%d): delayed lease cleanup deleted successor revision %d (owner=%q, err=%v)", size, rev, owner, err)
			}
			if rev != 2 || owner != b {
				t.Fatalf("D10 (len=%d): expected successor revision 2 owned by %q, got rev=%d owner=%q", size, b, rev, owner)
			}
		})
	}
}

// =============================================================================
// D15 / D19 / D25: Fleet metrics error handling & epoch-aware Neo4j projector lag
// =============================================================================

type v101FakeProjectorReporter struct {
	epoch string
	seq   uint64
}

func (f v101FakeProjectorReporter) AppliedJetStreamSeq(epoch string) uint64 {
	if epoch != "" && f.epoch != "" && epoch != f.epoch {
		return 0
	}
	return f.seq
}

func TestV101Regression_D15_D19_D25_MetricsErrorsAndProjectorLag(t *testing.T) {
	st, cp, _, _, _ := v101StartMemServer(t)
	metricsSrv := httptest.NewServer(cp.MetricsHandler())
	defer metricsSrv.Close()

	// D15 / D25: Simulate Postgres store failure -> openmsp_metrics_scrape_ok 0 + error counter, NO fabricated 0s.
	st.PGStore = &postgres.Store{}
	defer func() { st.PGStore = nil }()

	resp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	body := string(raw)

	if !strings.Contains(body, "openmsp_metrics_scrape_ok 0\n") || !strings.Contains(body, "openmsp_metrics_scrape_errors_total 1\n") {
		t.Fatalf("D15: expected scrape_ok=0 and scrape_errors_total=1, got:\n%s", body)
	}
	for _, forbidden := range []string{"openmsp_tenants_total", "openmsp_work_items_total", "openmsp_alarms_total", "openmsp_wal_relay_lag_bytes"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("D15: fabricated gauge %q emitted on metrics query error:\n%s", forbidden, body)
		}
	}

	// D19: Watermark seq 100 with applied seq 100 in same epoch MUST report lag 0 (NEVER 99!).
	epoch := st.StoreEpochID()
	if lag := ComputeNeo4jProjectorLagSeq(100, epoch, []ProjectorSeqReporter{
		v101FakeProjectorReporter{epoch: epoch, seq: 100},
	}); lag != 0 {
		t.Fatalf("D19: expected lag 0 when seq 100 applied in same epoch, got %d", lag)
	}
	if lag := ComputeNeo4jProjectorLagSeq(100, epoch, []ProjectorSeqReporter{
		v101FakeProjectorReporter{epoch: epoch, seq: 100},
		v101FakeProjectorReporter{epoch: epoch, seq: 25},
	}); lag != 75 {
		t.Fatalf("D19: expected worst-replica lag 75, got %d", lag)
	}
	if lag := ComputeNeo4jProjectorLagSeq(100, "rotated-epoch", []ProjectorSeqReporter{
		v101FakeProjectorReporter{epoch: epoch, seq: 100},
	}); lag != 100 {
		t.Fatalf("D19: expected lag 100 on epoch mismatch, got %d", lag)
	}
}

// =============================================================================
// D21 / D24: Zitadel URI preflight before migrations & OTLP partialSuccess
// =============================================================================

func TestV101Regression_D21_D24_ZitadelPreflightAndOTLPPartialSuccess(t *testing.T) {
	ctx := context.Background()

	// D21: production-ha bootstrap with ZitadelAdminPAT but missing RedirectURIs MUST fail BEFORE Stage 1 migrations!
	_, err := bootstrap.Run(ctx, bootstrap.Options{
		Profile:              "production-ha",
		IAMMode:              "bundled-zitadel",
		PostgresBootstrapDSN: "postgres://invalid-unreachable-host:1/openmsp",
		PostgresAppDSN:       "postgres://invalid-unreachable-host:1/openmsp",
		InitialProviderSlug:  "acme-msp",
		InitialProviderName:  "Acme MSP",
		InitialPlatformAdmin: id.NewV7(),
		ZitadelAdminURL:      "https://auth.acme.example",
		ZitadelAdminPAT:      "zitadel-pat-token",
	})
	if err == nil || !strings.Contains(err.Error(), "RedirectURIs") {
		t.Fatalf("D21: expected Zitadel RedirectURIs preflight error before migrations, got: %v", err)
	}

	// Adding only RedirectURIs still fails preflight on missing PostLogoutURIs!
	_, err = bootstrap.Run(ctx, bootstrap.Options{
		Profile:              "production-ha",
		IAMMode:              "bundled-zitadel",
		PostgresBootstrapDSN: "postgres://invalid-unreachable-host:1/openmsp",
		PostgresAppDSN:       "postgres://invalid-unreachable-host:1/openmsp",
		InitialProviderSlug:  "acme-msp",
		InitialProviderName:  "Acme MSP",
		InitialPlatformAdmin: id.NewV7(),
		ZitadelAdminURL:      "https://auth.acme.example",
		ZitadelAdminPAT:      "zitadel-pat-token",
		ZitadelRedirectURIs:  []string{"https://console.acme.example/auth/callback"},
	})
	if err == nil || !strings.Contains(err.Error(), "PostLogoutURIs") {
		t.Fatalf("D21: expected Zitadel PostLogoutURIs preflight error before migrations, got: %v", err)
	}

	// PublicOrigin cleanly derives both HTTPS redirect & post-logout URIs.
	if err := bootstrap.ValidateZitadelBootstrapConfig(bootstrap.ZitadelBootstrapConfig{
		AdminURL:     "https://auth.acme.example",
		AdminPAT:     "zitadel-pat-token",
		PublicOrigin: "https://console.acme.example",
		DevModeHTTP:  false,
	}); err != nil {
		t.Fatalf("D21: expected PublicOrigin to satisfy Zitadel preflight, got: %v", err)
	}

	// D24: OTLP exporter counts partialSuccess.rejectedSpans as dropped + export failure, NOT delivered!
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedSpans":"3","errorMessage":"rate limited"}}`))
	}))
	defer otlpSrv.Close()

	ratio := 1.0
	col := telemetry.NewCollectorWithOptions(telemetry.CollectorOptions{
		ServiceName:   "openmsp-v101-test",
		OTLPEndpoint:  otlpSrv.URL,
		SamplingRatio: &ratio,
	})
	wrapped := col.WrapHTTPHandler("control_plane", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < 5; i++ {
		wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/readyz", nil))
	}
	shCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := col.Shutdown(shCtx); err != nil {
		t.Fatalf("D24: collector Shutdown: %v", err)
	}
	if col.ExportedSpans() != 2 || col.DroppedSpans() != 3 || col.ExportFailures() < 1 {
		t.Fatalf("D24: expected exported=2 dropped=3 failures>=1 for partialSuccess rejectedSpans=\"3\", got exported=%d dropped=%d failures=%d",
			col.ExportedSpans(), col.DroppedSpans(), col.ExportFailures())
	}
}

// =============================================================================
// B01 / B02 / B06 / B07 / B08 / B15 / B22 / K11: Core work items, catalog,
// pinned schemas, pagination/filtering, and read consistency
// =============================================================================

func TestV101Regression_B01_B02_B06_B07_B08_B15_B22_WorkItemsAndCatalog(t *testing.T) {
	st, _, srv, leadJWT, _ := v101StartMemServer(t)
	ctx := context.Background()
	ops := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	cat := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)

	// B01: Duplicate create returns exact same ID; changed payload on same key conflicts (`CodeAlreadyExists`).
	baseCreate := &v1.CreateWorkItemRequest{
		IdempotencyKey: "v101-review-idem-1",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "Review example warehouse API",
		Severity:       v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Priority:       2,
	}
	r1, err := ops.CreateWorkItem(ctx, v101AuthReq(baseCreate, leadJWT))
	if err != nil {
		t.Fatalf("B01 create #1: %v", err)
	}
	r2, err := ops.CreateWorkItem(ctx, v101AuthReq(proto.Clone(baseCreate).(*v1.CreateWorkItemRequest), leadJWT))
	if err != nil {
		t.Fatalf("B01 create #2 replay: %v", err)
	}
	if r1.Msg.WorkItem.Id != r2.Msg.WorkItem.Id {
		t.Fatalf("B01: duplicate create opened two distinct work items: %s vs %s", r1.Msg.WorkItem.Id, r2.Msg.WorkItem.Id)
	}
	changedCreate := proto.Clone(baseCreate).(*v1.CreateWorkItemRequest)
	changedCreate.Title = "Modified body reusing same key"
	if _, cErr := ops.CreateWorkItem(ctx, v101AuthReq(changedCreate, leadJWT)); connect.CodeOf(cErr) != connect.CodeAlreadyExists {
		t.Fatalf("B01: expected CodeAlreadyExists on changed payload, got %v", cErr)
	}

	// B02: Stale v1 edit MUST be rejected with CodeAborted and preserve v2!
	t1 := "Writer A committed v2"
	updV2, err := ops.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
		TenantId:        id.DemoTenantOsloLogisticsID,
		WorkItemId:      r1.Msg.WorkItem.Id,
		ExpectedVersion: 1,
		Title:           &t1,
	}, leadJWT))
	if err != nil || updV2.Msg.WorkItem.Version != 2 {
		t.Fatalf("B02 writer A: err=%v ver=%d", err, updV2.Msg.GetWorkItem().GetVersion())
	}
	staleTitle := "Stale Writer B"
	if _, staleErr := ops.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
		TenantId:        id.DemoTenantOsloLogisticsID,
		WorkItemId:      r1.Msg.WorkItem.Id,
		ExpectedVersion: 1,
		Title:           &staleTitle,
	}, leadJWT)); connect.CodeOf(staleErr) != connect.CodeAborted {
		t.Fatalf("B02: expected CodeAborted on stale v1 edit, got %v", staleErr)
	}

	// B06 / K11: Distinct waiting states preserved & ServiceOrderItem COMPENSATION_FAILED rolls up parent!
	curVer := updV2.Msg.WorkItem.Version
	for _, stName := range []string{"WAITING_CUSTOMER", "WAITING_VENDOR", "WAITING_CHANGE"} {
		tr, tErr := ops.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{
			TenantId:             id.DemoTenantOsloLogisticsID,
			WorkItemId:           r1.Msg.WorkItem.Id,
			ExpectedVersion:      curVer,
			TargetLifecycleState: stName,
		}, leadJWT))
		if tErr != nil || tr.Msg.WorkItem.LifecycleState != stName {
			t.Fatalf("B06: expected %s preserved, got err=%v state=%q", stName, tErr, tr.Msg.GetWorkItem().GetLifecycleState())
		}
		curVer = tr.Msg.WorkItem.Version
	}
	inventory := testutil.PublishInventory(t, srv, leadJWT)
	ord, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:    "B06/K11 Compensation Failed Order",
		OrderItems: []*v1.ServiceOrderItem{
			{BlueprintId: inventory, ItemCode: "step-a", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD},
		},
	}, leadJWT))
	if err != nil {
		t.Fatalf("create order: %v", err)
	}
	workerJWT, err := st.TokenAuth.MintDevToken(id.NewV7(), "agent_worker", id.DemoTenantOsloLogisticsID, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ops.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID, WorkItemId: ord.Msg.WorkItem.Id, TargetLifecycleState: "IN_PROGRESS",
	}, workerJWT)); err != nil {
		t.Fatal(err)
	}
	trOrd, err := ops.TransitionServiceOrderItem(ctx, v101AuthReq(&v1.TransitionServiceOrderItemRequest{
		TenantId:        id.DemoTenantOsloLogisticsID,
		OrderWorkItemId: ord.Msg.WorkItem.Id,
		ItemCode:        "step-a",
		TargetItemState: "COMPENSATION_FAILED",
	}, workerJWT))
	if err != nil || trOrd.Msg.ParentOrderLifecycleState != "COMPENSATION_FAILED" {
		t.Fatalf("K11: expected parent COMPENSATION_FAILED, got err=%v state=%q", err, trOrd.Msg.GetParentOrderLifecycleState())
	}

	// B07: Existing ticket uses creation-time pinned v1.0 blueprint rules across stricter v1.1 minor publish!
	bp10, err := cat.ApplyBlueprint(ctx, v101AuthReq(&v1.ApplyBlueprintRequest{
		Key:          "v101.pinned.pool",
		MajorVersion: 1,
		MinorVersion: 0,
		Kind:         v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION,
		Status:       v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:        "Pinned Pool v1.0",
		JsonSchema:   `{"type":"object","required":["replicas"],"properties":{"replicas":{"type":"integer","minimum":2,"maximum":100}}}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B07 apply v1.0: %v", err)
	}
	wiPin, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "Ticket pinned to v1.0",
		BlueprintId:      bp10.Msg.Blueprint.Id,
		CustomFieldsJson: `{"replicas":4}`,
		Priority:         3,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B07 create pinned ticket: %v", err)
	}
	bp11, err := cat.ApplyBlueprint(ctx, v101AuthReq(&v1.ApplyBlueprintRequest{
		Key:          "v101.pinned.pool",
		MajorVersion: 1,
		MinorVersion: 1,
		Kind:         v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION,
		Status:       v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:        "Pinned Pool v1.1 (stricter)",
		JsonSchema:   `{"type":"object","required":["replicas"],"properties":{"replicas":{"type":"integer","minimum":20,"maximum":100}}}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B07 apply v1.1: %v", err)
	}
	editedFields := `{"replicas":6}`
	if _, err := ops.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		WorkItemId:       wiPin.Msg.WorkItem.Id,
		ExpectedVersion:  wiPin.Msg.WorkItem.Version,
		CustomFieldsJson: &editedFields,
	}, leadJWT)); err != nil {
		t.Fatalf("B07: editing existing v1.0 ticket against pinned schema failed: %v", err)
	}
	if _, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "New v1.1 ticket below min 20",
		BlueprintId:      bp11.Msg.Blueprint.Id,
		CustomFieldsJson: `{"replicas":6}`,
		Priority:         3,
	}, leadJWT)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("B07: expected new ticket under v1.1 to fail CodeInvalidArgument, got %v", err)
	}

	// B08: Live catalog intent recommendation (never hardcoded seed cost centers).
	liveBP, err := cat.ApplyBlueprint(ctx, v101AuthReq(&v1.ApplyBlueprintRequest{
		OwnerTenantId: id.DemoTenantOsloLogisticsID,
		Key:           "k8s.namespace.provision",
		MajorVersion:  2,
		MinorVersion:  0,
		Kind:          v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
		Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:         "Oslo Live Namespace v2",
		JsonSchema:    `{"type":"object"}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B08 apply live catalog bp: %v", err)
	}
	intent, err := cat.RouteConversationalIntent(ctx, v101AuthReq(&v1.RouteConversationalIntentRequest{
		TenantId:      id.DemoTenantOsloLogisticsID,
		UserUtterance: "provision a kubernetes namespace for warehouse",
	}, leadJWT))
	if err != nil || intent.Msg.RecommendedBlueprintId != liveBP.Msg.Blueprint.Id || strings.Contains(intent.Msg.PrefilledFieldsJson, "CC-9010") {
		t.Fatalf("B08: unexpected live catalog intent recommendation: err=%v msg=%+v", err, intent.Msg)
	}

	// B15: ListWorkItems filters (`OnlySlaBreached`, `AssigneePseudonymId`, `RequesterPseudonymId`) & pagination.
	for _, tc := range []struct {
		name string
		req  *v1.ListWorkItemsRequest
		want int
	}{
		{"page_size_1", &v1.ListWorkItemsRequest{SearchQuery: "Writer A committed v2", Page: &v1.PageRequest{PageSize: 1}}, 1},
		{"only_sla_breached", &v1.ListWorkItemsRequest{SearchQuery: "Writer A committed v2", OnlySlaBreached: true}, 0},
		{"unmatched_assignee", &v1.ListWorkItemsRequest{SearchQuery: "Writer A committed v2", AssigneePseudonymId: id.NewV7()}, 0},
		{"unmatched_requester", &v1.ListWorkItemsRequest{SearchQuery: "Writer A committed v2", RequesterPseudonymId: id.NewV7()}, 0},
	} {
		listRes, lErr := ops.ListWorkItems(ctx, v101AuthReq(tc.req, leadJWT))
		if lErr != nil || len(listRes.Msg.Items) != tc.want {
			t.Fatalf("B15 (%s): want %d items, got %d (err=%v)", tc.name, tc.want, len(listRes.Msg.GetItems()), lErr)
		}
	}

	// B22: ReadConsistency epoch mismatch -> CodeFailedPrecondition; unreachable seq -> CodeUnavailable!
	if _, epErr := ops.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		IdOrDisplayKey: r1.Msg.WorkItem.Id,
		Consistency:    &v1.ReadConsistency{ExpectedStoreEpochId: "review-previous-epoch"},
	}, leadJWT)); connect.CodeOf(epErr) != connect.CodeFailedPrecondition {
		t.Fatalf("B22: expected CodeFailedPrecondition on mismatched epoch, got %v", epErr)
	}
	seqCtx, seqCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer seqCancel()
	if _, seqErr := ops.GetWorkItem(seqCtx, v101AuthReq(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		IdOrDisplayKey: r1.Msg.WorkItem.Id,
		Consistency:    &v1.ReadConsistency{MinJetstreamSeq: 1_000_000_000},
	}, leadJWT)); connect.CodeOf(seqErr) != connect.CodeUnavailable {
		t.Fatalf("B22: expected CodeUnavailable on unreachable MinJetstreamSeq, got %v", seqErr)
	}
}

// =============================================================================
// B11 / B12 / B13 / B14 / B18: Zero-cursor catch-up, >768 KiB pointer + SLA
// delta envelopes, 513 lossless webhook triggers, circular ring allocs, Friday SLA
// =============================================================================

func TestV101Regression_B11_B12_B13_B14_B18_StreamingRingWebhookAndSLA(t *testing.T) {
	st, _, srv, leadJWT, _ := v101StartMemServer(t)
	ctx := context.Background()
	syncClient := openmspv1connect.NewSyncServiceClient(srv.Client(), srv.URL)

	// B11: alarm@seqA followed by work_item@seqW -> subscribing with work_items=seqW and alarms=0 MUST deliver alarm!
	alarmID := id.NewV7()
	workID := id.NewV7()
	st.mu.Lock()
	aSeq := st.emitDeltaLocked(id.DemoTenantOsloLogisticsID, v1.SyncCollection_SYNC_COLLECTION_ALARMS, alarmID, 1, v1.DeltaKind_DELTA_KIND_UPSERT, &v1.Alarm{
		Id:       alarmID,
		TenantId: id.DemoTenantOsloLogisticsID,
	})
	wSeq := st.emitDeltaLocked(id.DemoTenantOsloLogisticsID, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, workID, 1, v1.DeltaKind_DELTA_KIND_UPSERT, &v1.WorkItem{
		Id:       workID,
		TenantId: id.DemoTenantOsloLogisticsID,
		Title:    "Newer work item",
	})
	st.mu.Unlock()
	if !(wSeq > aSeq) {
		t.Fatalf("expected work seq (%d) > alarm seq (%d)", wSeq, aSeq)
	}

	sReq := v101AuthReq(&v1.StreamDeltasRequest{
		SubscribedCollections: []v1.SyncCollection{
			v1.SyncCollection_SYNC_COLLECTION_ALARMS,
			v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
		},
		Cursors: []*v1.ScopeCollectionCursor{
			{TenantId: id.DemoTenantOsloLogisticsID, Collection: v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, LastJetstreamSeq: wSeq},
			{TenantId: id.DemoTenantOsloLogisticsID, Collection: v1.SyncCollection_SYNC_COLLECTION_ALARMS, LastJetstreamSeq: 0},
		},
	}, leadJWT)
	sReq.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
	stream, err := syncClient.StreamDeltas(ctx, sReq)
	if err != nil {
		t.Fatalf("B11 StreamDeltas: %v", err)
	}
	foundAlarm := false
	for stream.Receive() {
		for _, d := range stream.Msg().Deltas {
			if d.EntityId == alarmID {
				foundAlarm = true
			}
		}
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("B11 stream err: %v", err)
	}
	_ = stream.Close()
	if !foundAlarm {
		t.Fatalf("B11: older alarm (seq %d) disappeared when work_items cursor was at %d and alarms cursor was 0", aSeq, wSeq)
	}

	// B12 (a): >768 KiB claim-check pointer envelope -> RECORD_POINTER without resolver (never blank WorkItem),
	// and RECORD_FULL when resolver hydrates the authoritative payload!
	bigEventID := id.NewV7()
	bigPayload := []byte(fmt.Sprintf(`{"id":"%s","tenantId":"%s","title":"800 KiB Ticket","descriptionTokenizedMd":"%s","version":3,"lifecycleState":"OPEN"}`,
		workID, id.DemoTenantOsloLogisticsID, strings.Repeat("a", 800*1024)))
	ptrEv := streaming.RelayedWALEvent{
		EventID:          bigEventID,
		EntityType:       "work_item",
		TenantID:         id.DemoTenantOsloLogisticsID,
		EntityID:         workID,
		EntityVersion:    3,
		Operation:        "upsert",
		EnvelopeKind:     streaming.WALEnvelopeKindRecordPointer,
		TokenizedPayload: []byte(fmt.Sprintf(`{"claim_check":true,"event_id":"%s","id":"%s","tenant_id":"%s","entity_type":"work_item","entity_version":3,"omitted_bytes":%d}`, bigEventID, workID, id.DemoTenantOsloLogisticsID, len(bigPayload))),
	}
	unresDeltas := streaming.WALEventToEntityDeltasWithResolver(ctx, 20, ptrEv, false, nil)
	if len(unresDeltas) != 1 || unresDeltas[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_POINTER || unresDeltas[0].Payload != nil {
		t.Fatalf("B12: expected unresolved claim-check to emit RECORD_POINTER with nil Payload, got %+v", unresDeltas)
	}
	resDeltas := streaming.WALEventToEntityDeltasWithResolver(ctx, 20, ptrEv, false, func(_ context.Context, evID string, _ time.Time) ([]byte, error) {
		if evID == bigEventID {
			return bigPayload, nil
		}
		return nil, errors.New("not found")
	})
	if len(resDeltas) != 1 || resDeltas[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL ||
		resDeltas[0].GetWorkItem().GetTitle() != "800 KiB Ticket" || len(resDeltas[0].GetWorkItem().GetDescriptionTokenizedMd()) != 800*1024 {
		t.Fatalf("B12: expected resolved pointer to hydrate full 800 KiB WorkItem, got %+v", resDeltas)
	}

	// B12 (b): SLA escalation WAL event emits typed SLA_TIMER_UPDATE with SlaTimers (never blank version-0 WorkItem!).
	slaEv := streaming.RelayedWALEvent{
		EntityType:       "work_item",
		TenantID:         id.DemoTenantOsloLogisticsID,
		EntityID:         workID,
		Operation:        "state_change",
		EntityVersion:    1,
		CEType:           "io.openmsp.v1.sla.warned_75",
		TokenizedPayload: []byte(`{"id":"` + workID + `","tenantId":"` + id.DemoTenantOsloLogisticsID + `","slaTimers":[{"metricKind":"resolution","warned75Pct":true,"accumulatedActiveSecs":80,"targetDurationSecs":100}]}`),
	}
	slaDeltas := streaming.WALEventToEntityDeltas(10, slaEv, false)
	if len(slaDeltas) != 1 || slaDeltas[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_SLA_TIMER_UPDATE ||
		slaDeltas[0].Payload != nil || len(slaDeltas[0].SlaTimers) != 1 || !slaDeltas[0].SlaTimers[0].Warned_75Pct {
		t.Fatalf("B12: expected typed SLA_TIMER_UPDATE delta with Warned_75Pct=true and nil WorkItem payload, got %+v", slaDeltas)
	}

	// A paused dispatcher must retain bursts larger than 512 events.
	sub := &v1.HubSubscription{Id: id.NewV7(), TenantId: id.DemoTenantOsloLogisticsID, TmfApiCode: "TMF621", Active: true}
	whState := &State{
		hubSubscriptions:        map[string]*v1.HubSubscription{sub.Id: sub},
		hubSubLastDispatchedSeq: map[string]uint64{}, webhookDeliveries: map[string][]*v1.WebhookDeliveryRecord{},
	}
	wi := &v1.WorkItem{TenantId: sub.TenantId, Id: workID, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET}
	for i := range 513 {
		whState.emitDeltaLocked(sub.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, workID, int64(i+1), v1.DeltaKind_DELTA_KIND_UPSERT, wi)
	}
	if n := len(whState.memWebhookQueue); n != 513 {
		t.Fatalf("expected all 513 deliveries queued while dispatcher stopped, got %d", n)
	}

	// B14: Circular event ring append on full 4096-entry ring MUST allocate < 64 KiB/op (not 2.18 MB/op!).
	ringState := &State{
		deltaWaitCh:  make(chan struct{}),
		relayedLog:   make([]relayedRingItem, MaxDeltaRingSize),
		relayedCount: MaxDeltaRingSize,
		relayedHead:  0,
	}
	ringEv := streaming.RelayedWALEvent{
		EntityType:  "work_item",
		TenantID:    "t",
		NATSSubject: "openmsp.t.work_items",
	}
	// Warm up one call
	ringState.ingestRelayedWALEvent(1, ringEv)
	const iters = 200
	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	for i := 0; i < iters; i++ {
		ringState.ingestRelayedWALEvent(uint64(i+2), ringEv)
	}
	runtime.ReadMemStats(&mAfter)
	bytesPerOp := (mAfter.TotalAlloc - mBefore.TotalAlloc) / iters
	if bytesPerOp >= 64*1024 {
		t.Fatalf("B14: circular event ring allocated %d B/op (want < 65536 B/op)", bytesPerOp)
	}

	// B18: Friday 16:30 UTC + 60m business SLA ticked at Friday 16:31 -> Monday 08:30 UTC!
	cal := &v1.BusinessCalendar{
		Id:                id.NewV7(),
		TenantId:          id.DemoTenantOsloLogisticsID,
		Name:              "Mon-Fri 08-17 UTC",
		IanaTimezone:      "UTC",
		WeeklyWindowsJson: `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`,
		HolidayIsoDates:   nil,
	}
	pol := &v1.SlaPolicy{
		Id:         id.NewV7(),
		TenantId:   id.DemoTenantOsloLogisticsID,
		CalendarId: cal.Id,
		Name:       "60m Business Resolution",
		TargetRules: []*v1.SlaTargetRule{
			{Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Priority: 1, ResolutionTargetSecs: 3600},
		},
	}
	fri1630 := time.Date(2026, 5, 15, 16, 30, 0, 0, time.UTC)
	fri1631 := time.Date(2026, 5, 15, 16, 31, 0, 0, time.UTC)
	wantMon0830 := time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)

	schedule, scheduleErr := newSLASchedule(pol, cal)
	if scheduleErr != nil {
		t.Fatal(scheduleErr)
	}
	timers := schedule.initialTimers(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, 1, "OPEN", timestamppb.New(fri1630))
	if len(timers) != 1 || !timers[0].ProjectedBreachAt.AsTime().UTC().Equal(wantMon0830) {
		t.Fatalf("B18: initial projected breach mismatch: got %+v want %v", timers, wantMon0830)
	}
	wiSLAID := id.NewV7()
	st.mu.Lock()
	st.calendars[id.DemoTenantOsloLogisticsID] = append(st.calendars[id.DemoTenantOsloLogisticsID], cal)
	st.slaPolicies[id.DemoTenantOsloLogisticsID] = append(st.slaPolicies[id.DemoTenantOsloLogisticsID], pol)
	st.workItems[wiSLAID] = &v1.WorkItem{
		Id:             wiSLAID,
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:     "INC-B18-FRI",
		LifecycleState: "OPEN",
		Priority:       1,
		SlaPolicyId:    pol.Id,
		Version:        1,
		SlaTimers:      timers,
	}
	st.mu.Unlock()
	if _, err := st.TickSLATimersAt(ctx, fri1631); err != nil {
		t.Fatalf("B18 TickSLATimersAt(16:31): %v", err)
	}
	st.mu.RLock()
	gotProj := st.workItems[wiSLAID].SlaTimers[0].ProjectedBreachAt.AsTime().UTC()
	gotActive := st.workItems[wiSLAID].SlaTimers[0].AccumulatedActiveSecs
	st.mu.RUnlock()
	if gotActive != 60 || !gotProj.Equal(wantMon0830) {
		t.Fatalf("B18: Friday 16:31 expected active=60s projected=%v, got active=%ds projected=%v", wantMon0830, gotActive, gotProj)
	}
}

// =============================================================================
// B24 / B25 / B26 / B27 / B33 / K25 / K26 / K27: Metering invariance & revisions,
// P3->P1 paging, future effective_from, policy delete archival, 503 advance,
// duplicate step caching, mid-incident policy edit pinning, failed child keeps page
// =============================================================================

func TestV101Regression_B24_B25_B26_B27_B33_K25_K26_K27_OnCallMeteringAndSwarm(t *testing.T) {
	st, cp, srv, leadJWT, _ := v101StartMemServer(t)
	ctx := context.Background()

	internalSrv := httptest.NewUnstartedServer(NewInternalWorkerServer(st, cp).Handler())
	internalSrv.EnableHTTP2 = true
	internalSrv.TLS = st.SpiffeDev.ServerTLS
	internalSrv.StartTLS()
	defer internalSrv.Close()

	party := openmspv1connect.NewPartyServiceClient(srv.Client(), srv.URL)
	ops := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	topo := openmspv1connect.NewTopologyServiceClient(srv.Client(), srv.URL)
	cat := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)

	// B24: Post-period/later resource rename leaves earlier billing month invariant + AllowNewRevision!
	tRes, err := party.CreateTenant(ctx, v101AuthReq(&v1.CreateTenantRequest{
		Slug:        "v101-b24-metering",
		DisplayName: "V101 B24 Metering Tenant",
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	tid := tRes.Msg.Tenant.Id
	curMonth := time.Now().UTC().Format("2006-01")
	if _, err := topo.IngestAssertions(ctx, v101AuthReq(&v1.IngestAssertionsRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       tid,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:v101:deploy/orig-name",
				SubjectSubtype: "Deployment",
				AttributesJson: `{"display_name":"orig-name"}`,
			},
		},
	}, leadJWT)); err != nil {
		t.Fatalf("B24 upsert resource: %v", err)
	}
	// Backdate presence interval into 2026-01 so we can simulate a post-period rename in curMonth!
	st.mu.Lock()
	for i := range st.resourcePresence[tid] {
		st.resourcePresence[tid][i].FirstObservedAt = time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	}
	st.mu.Unlock()
	rev1, err := cat.GenerateTenantUsageStatement(ctx, v101AuthReq(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey: "v101-b24-2026-01-r1",
		TenantId:       tid,
		BillingPeriod:  "2026-01",
	}, leadJWT))
	if err != nil || rev1.Msg.Statement.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24 2026-01 rev1 expected count=1, got err=%v count=%d", err, rev1.Msg.GetStatement().GetDiscoveredSidResourcesCount())
	}
	// Rename/retire the resource in the current month (after 2026-01 ended).
	if _, err := topo.IngestAssertions(ctx, v101AuthReq(&v1.IngestAssertionsRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       tid,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:v101:deploy/orig-name",
				SubjectSubtype: "Deployment",
			},
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:v101:deploy/renamed-name",
				SubjectSubtype: "Deployment",
				AttributesJson: `{"display_name":"renamed-name"}`,
			},
		},
	}, leadJWT)); err != nil {
		t.Fatalf("B24 post-period rename: %v", err)
	}
	if _, noAllowErr := cat.GenerateTenantUsageStatement(ctx, v101AuthReq(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey:   "v101-b24-2026-01-no-allow",
		TenantId:         tid,
		BillingPeriod:    "2026-01",
		AllowNewRevision: false,
	}, leadJWT)); connect.CodeOf(noAllowErr) != connect.CodeAlreadyExists {
		t.Fatalf("B24: expected CodeAlreadyExists when AllowNewRevision=false, got %v", noAllowErr)
	}
	rev2, err := cat.GenerateTenantUsageStatement(ctx, v101AuthReq(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey:   "v101-b24-2026-01-r2",
		TenantId:         tid,
		BillingPeriod:    "2026-01",
		AllowNewRevision: true,
	}, leadJWT))
	if err != nil || rev2.Msg.Statement.StatementRevision != 2 || rev2.Msg.Statement.Id == rev1.Msg.Statement.Id || rev2.Msg.Statement.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24: post-period rename altered earlier billing month 2026-01! err=%v rev2=%+v (curMonth=%s)", err, rev2.Msg.GetStatement(), curMonth)
	}

	// B26: Future `effective_from` layer MUST be skipped!
	var pager503 atomic.Bool
	var pagerAccepted atomic.Int32
	pagerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if pager503.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		pagerAccepted.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pagerSrv.Close()

	teamRes, err := party.UpsertTeam(ctx, v101AuthReq(&v1.UpsertTeamRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "v101-oncall-sre",
		DisplayName:    "V101 On-Call SRE",
		PagingWebhook:  pagerSrv.URL,
	}, leadJWT))
	if err != nil {
		t.Fatalf("UpsertTeam: %v", err)
	}
	teamID := teamRes.Msg.Team.Id

	futureSched, err := ops.UpsertOnCallSchedule(ctx, v101AuthReq(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamID,
		Name:           "B26 Future Schedule",
		IanaTimezone:   "UTC",
		Layers: []*v1.OnCallRotationLayer{
			{
				Name:                    "Future Layer",
				ParticipantPseudonymIds: []string{id.DemoActorAstridID},
				RotationIntervalHours:   168,
				HandoffHourLocal:        9,
				EffectiveFrom:           timestamppb.New(time.Now().UTC().Add(48 * time.Hour)),
			},
		},
	}, leadJWT))
	if err != nil {
		t.Fatalf("B26 UpsertOnCallSchedule: %v", err)
	}
	resolvedNow, err := ops.ResolveCurrentOnCall(ctx, v101AuthReq(&v1.ResolveCurrentOnCallRequest{
		TenantId:   id.DemoTenantFjordBankID,
		ScheduleId: futureSched.Msg.Schedule.Id,
		AtTime:     timestamppb.New(time.Now().UTC()),
	}, leadJWT))
	if err != nil {
		t.Fatalf("B26 ResolveCurrentOnCall: %v", err)
	}
	for _, r := range resolvedNow.Msg.Responders {
		if strings.TrimSpace(r.PrimaryResponderPseudonymId) != "" || strings.TrimSpace(r.SecondaryResponderPseudonymId) != "" {
			t.Fatalf("B26: future effective_from rotation returned responder before start date: %+v", r)
		}
	}

	// B25 / B27 / K25 / K26 / K27: Escalation policy + P3->P1 promotion + 503 advance + duplicate suppression + pinned target + delete archival!
	actorC := id.NewV7()
	polRes, err := ops.UpsertEscalationPolicy(ctx, v101AuthReq(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey:         id.NewV7(),
		TenantId:               id.DemoTenantFjordBankID,
		TeamId:                 teamID,
		Name:                   "V101 P1 Policy",
		AutoTriggerMaxPriority: 1,
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: id.DemoActorAstridID},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "subject", TargetId: id.DemoActorErikID},
		},
	}, leadJWT))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy: %v", err)
	}
	polID := polRes.Msg.Policy.Id

	// B25: P3 ticket does NOT page; promoting P3 -> P1 triggers 1 incident page!
	wiP3, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "B25 Ticket Initially P3",
		AssignedTeamId: teamID,
		Priority:       3,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B25 CreateWorkItem(P3): %v", err)
	}
	findPages := func(wiID string) []*v1.IncidentPage {
		res, lErr := ops.ListIncidentPages(ctx, v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: id.DemoTenantFjordBankID}, leadJWT))
		if lErr != nil {
			t.Fatalf("ListIncidentPages: %v", lErr)
		}
		var out []*v1.IncidentPage
		for _, p := range res.Msg.Pages {
			if p.WorkItemId == wiID {
				out = append(out, p)
			}
		}
		return out
	}
	if len(findPages(wiP3.Msg.WorkItem.Id)) != 0 {
		t.Fatal("B25: P3 ticket should not trigger page")
	}
	p1 := int32(1)
	if _, err := ops.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
		TenantId:        id.DemoTenantFjordBankID,
		WorkItemId:      wiP3.Msg.WorkItem.Id,
		ExpectedVersion: wiP3.Msg.WorkItem.Version,
		Priority:        &p1,
	}, leadJWT)); err != nil {
		t.Fatalf("B25 promote P3->P1: %v", err)
	}
	pages := findPages(wiP3.Msg.WorkItem.Id)
	if len(pages) != 1 || pages[0].Status != "TRIGGERED" {
		t.Fatalf("B25: expected 1 TRIGGERED page after P3->P1 promotion, got %+v", pages)
	}
	pageID := pages[0].Id

	// B27: Deleting policy with active page MUST fail closed and preserve active page!
	if _, delErr := ops.DeleteEscalationPolicy(ctx, v101AuthReq(&v1.DeleteEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: polID,
	}, leadJWT)); connect.CodeOf(delErr) != connect.CodeFailedPrecondition {
		t.Fatalf("B27: expected CodeFailedPrecondition deleting policy with active page, got %v", delErr)
	}

	// K27: Edit policy Step 2 -> actorC mid-incident; active page MUST preserve pinned target Erik!
	polIDCopy := polID
	if _, err := ops.UpsertEscalationPolicy(ctx, v101AuthReq(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version,
		TenantId:               id.DemoTenantFjordBankID,
		PolicyId:               &polIDCopy,
		TeamId:                 teamID,
		Name:                   "V101 P1 Policy",
		AutoTriggerMaxPriority: 1,
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: id.DemoActorAstridID},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "subject", TargetId: actorC},
		},
	}, leadJWT)); err != nil {
		t.Fatalf("K27 edit policy mid-incident: %v", err)
	}

	workerTLS, err := st.SpiffeDev.IssueInternalWorkerClientTLS("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatalf("IssueInternalWorkerClientTLS: %v", err)
	}
	mtlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: workerTLS, ForceAttemptHTTP2: true}}
	postAdvance := func(body map[string]any) (int, map[string]any) {
		body["pinned_policy_version"] = pages[0].PinnedPolicyVersion
		raw, _ := json.Marshal(body)
		resp, dErr := mtlsClient.Post(internalSrv.URL+"/internal/v1/oncall/advance-step", "application/json", bytes.NewReader(raw))
		if dErr != nil {
			t.Fatalf("POST advance-step: %v", dErr)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// K25: 503 from pager -> advance-step returns HTTP 503 (never 200)!
	pager503.Store(true)
	code503, body503 := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  2,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s2",
	})
	if code503 != http.StatusServiceUnavailable || body503["delivery_failed"] != true {
		t.Fatalf("K25: expected 503 delivery_failed=true, got %d %+v", code503, body503)
	}

	// Heal pager -> advance succeeds 200 with pinned target Erik (`K27`), duplicate step returns 200 cached with 0 extra webhooks (`K26`)!
	pager503.Store(false)
	codeOK, bodyOK := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  2,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s2",
	})
	if codeOK != http.StatusOK || bodyOK["delivery_status"] != "DELIVERED" {
		t.Fatalf("K25: expected healed advance 200 DELIVERED, got %d %+v", codeOK, bodyOK)
	}
	if cur := findPages(wiP3.Msg.WorkItem.Id); len(cur) != 1 || cur[0].CurrentResponderPseudonymId != id.DemoActorErikID {
		t.Fatalf("K27: expected pinned Step 2 responder Erik, got %+v", cur)
	}
	beforeDup := pagerAccepted.Load()
	codeDup, bodyDup := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  2,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s2",
	})
	if codeDup != http.StatusOK || bodyDup["duplicate"] != true || pagerAccepted.Load() != beforeDup {
		t.Fatalf("K26: expected 200 duplicate=true with 0 extra webhooks, got %d %+v (%d vs %d)", codeDup, bodyDup, beforeDup, pagerAccepted.Load())
	}

	// B33: Failed child ticket write MUST keep active incident page TRIGGERED!
	// (a) Stale ExpectedVersion TransitionWorkItem(RESOLVED) fails -> page stays TRIGGERED.
	if _, staleResErr := ops.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantFjordBankID,
		WorkItemId:           wiP3.Msg.WorkItem.Id,
		ExpectedVersion:      1, // stale (now version 2)
		TargetLifecycleState: "RESOLVED",
	}, leadJWT)); connect.CodeOf(staleResErr) != connect.CodeAborted {
		t.Fatalf("B33: expected CodeAborted on stale TransitionWorkItem(RESOLVED), got %v", staleResErr)
	}
	if cur := findPages(wiP3.Msg.WorkItem.Id); len(cur) != 1 || cur[0].Status != "TRIGGERED" {
		t.Fatalf("B33: failed TransitionWorkItem closed active incident page! got %+v", cur)
	}
	// (b) BroadcastSwarmUpdate(ResolveAllChildren: true) when child ticket write cannot proceed (missing child row)
	// MUST keep the child's active incident page TRIGGERED!
	masterWI, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantFjordBankID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "B33 Swarm Master",
		Priority: 2,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B33 create master: %v", err)
	}
	orphanChildWI, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantFjordBankID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "B33 Swarm Child Ticket",
		Priority: 2,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B33 create child: %v", err)
	}
	orphanChildID := orphanChildWI.Msg.WorkItem.Id
	orphanPageRes, err := ops.TriggerIncidentPage(ctx, v101AuthReq(&v1.TriggerIncidentPageRequest{
		IdempotencyKey: id.NewV7(), ExpectedTeamVersion: 1, ExpectedPolicyVersion: polRes.Msg.Policy.Version + 1,
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polID,
		WorkItemId:         orphanChildID,
		Summary:            "B33 Child Ticket Active Page",
	}, leadJWT))
	if err != nil {
		t.Fatalf("B33 TriggerIncidentPage: %v", err)
	}
	st.mu.Lock()
	st.swarmChildren[masterWI.Msg.WorkItem.Id] = []*v1.SwarmChildSummary{
		{
			ChildTenantId:             id.DemoTenantFjordBankID,
			ChildWorkItemId:           orphanChildID,
			MembershipId:              id.NewV7(),
			PropagateSanitizedUpdates: true,
		},
	}
	// Simulate child write failure / vanished child row so BroadcastSwarmUpdate cannot commit child resolution.
	delete(st.workItems, orphanChildID)
	st.mu.Unlock()
	if _, swarmErr := ops.BroadcastSwarmUpdate(ctx, v101AuthReq(&v1.BroadcastSwarmUpdateRequest{
		IdempotencyKey:           "resolve-swarm-children",
		MasterTenantId:           id.DemoTenantFjordBankID,
		MasterWorkItemId:         masterWI.Msg.WorkItem.Id,
		SanitizedPublicMessageMd: "Attempting swarm resolution",
		ResolveAllChildren:       true,
	}, leadJWT)); connect.CodeOf(swarmErr) != connect.CodeAborted {
		t.Fatalf("B33: expected CodeAborted when BroadcastSwarmUpdate fails child write, got %v", swarmErr)
	}
	orphanPages := findPages(orphanChildID)
	if len(orphanPages) != 1 || orphanPages[0].Id != orphanPageRes.Msg.Page.Id || orphanPages[0].Status != "TRIGGERED" {
		t.Fatalf("B33: expected active incident page to remain TRIGGERED when child write did not commit, got %+v", orphanPages)
	}

	// Resolve both active pages, then verify B27 DeleteEscalationPolicy soft-archives policy and preserves resolved pages!
	for _, pid := range []string{pageID, orphanPageRes.Msg.Page.Id} {
		if _, err := ops.AcknowledgeIncidentPage(ctx, v101AuthReq(&v1.AcknowledgeIncidentPageRequest{
			IdempotencyKey: id.NewV7(),
			TenantId:       id.DemoTenantFjordBankID,
			PageId:         pid,
			Resolve:        true,
			Note:           "Resolved",
		}, leadJWT)); err != nil {
			t.Fatalf("AcknowledgeIncidentPage(resolve %s): %v", pid, err)
		}
	}
	if _, err := ops.DeleteEscalationPolicy(ctx, v101AuthReq(&v1.DeleteEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version + 1,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: polID,
	}, leadJWT)); err != nil {
		t.Fatalf("B27 DeleteEscalationPolicy (historical only): %v", err)
	}
	if afterDel := findPages(wiP3.Msg.WorkItem.Id); len(afterDel) != 1 || afterDel[0].Status != "RESOLVED" {
		t.Fatalf("B27: policy deletion wiped resolved page history! got %+v", afterDel)
	}
}

// =============================================================================
// B29 / B30 / B31 / W01 / K12 / K29: SCIM filter AST + atomic PATCH, RFC 6902
// double remove 422, blank AmendOnly approval 0 votes, named schema & $ref sibling
// =============================================================================

func TestV101Regression_B29_B30_B31_W01_K12_K29_SCIM_TMFPatch_Approvals_Schemas(t *testing.T) {
	_, _, srv, leadJWT, _ := v101StartMemServer(t)
	ctx := context.Background()
	party := openmspv1connect.NewPartyServiceClient(srv.Client(), srv.URL)
	ops := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	intel := openmspv1connect.NewIntelligenceServiceClient(srv.Client(), srv.URL)

	// B29 & B30: SCIM 2.0 RFC 7644 Filter AST + Atomic PATCH unknown-path 400!
	tokRes, err := party.CreateScimToken(ctx, v101AuthReq(&v1.CreateScimTokenRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "V101 SCIM Token",
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateScimToken: %v", err)
	}
	scimTok := tokRes.Msg.PlaintextBearerToken
	doSCIM := func(method, path, body string) (int, []byte) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+scimTok)
		if body != "" {
			req.Header.Set("Content-Type", "application/scim+json")
		}
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("SCIM %s %s: %v", method, path, dErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, raw
	}
	uCode, uRaw := doSCIM(http.MethodPost, "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"v101-ada","userName":"ada.v101@fjordbank.no","displayName":"Ada V101","active":true,"emails":[{"value":"ada.v101@fjordbank.no","primary":true}]}`)
	if uCode != http.StatusCreated {
		t.Fatalf("SCIM create Ada: %d %s", uCode, string(uRaw))
	}
	var ada struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(uRaw, &ada)

	fCode, fRaw := doSCIM(http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`active eq false`), "")
	var fList struct {
		TotalResults int `json:"totalResults"`
	}
	_ = json.Unmarshal(fRaw, &fList)
	if fCode != http.StatusOK || fList.TotalResults != 0 {
		t.Fatalf("B29: active eq false returned wrong population: code=%d total=%d body=%s", fCode, fList.TotalResults, string(fRaw))
	}
	badFCode, _ := doSCIM(http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`unknownAttr eq "x"`), "")
	if badFCode != http.StatusBadRequest {
		t.Fatalf("B29: expected 400 on unknown SCIM filter attribute, got %d", badFCode)
	}
	patchCode, _ := doSCIM(http.MethodPatch, "/scim/v2/Users/"+ada.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Should Rollback"},{"op":"replace","path":"nonexistentAttr","value":"bad"}]}`)
	if patchCode != http.StatusBadRequest {
		t.Fatalf("B30: expected 400 on SCIM PATCH unknown attribute, got %d", patchCode)
	}
	_, adaAfter := doSCIM(http.MethodGet, "/scim/v2/Users/"+ada.ID, "")
	if !strings.Contains(string(adaAfter), `"displayName":"Ada V101"`) {
		t.Fatalf("B30: atomic SCIM PATCH leaked partial displayName change: %s", string(adaAfter))
	}

	// B31: RFC 6902 double `remove /description` returns HTTP 422 and commits nothing!
	wiRes, err := ops.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
		TenantId:      id.DemoTenantFjordBankID,
		Kind:          v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:         "B31 Ticket",
		DescriptionMd: "Initial description",
		Priority:      2,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B31 create ticket: %v", err)
	}
	pReq, _ := http.NewRequestWithContext(ctx, http.MethodPatch, srv.URL+"/tmf-api/troubleTicket/v5/troubleTicket/"+wiRes.Msg.WorkItem.Id,
		strings.NewReader(`[{"op":"replace","path":"/name","value":"Mutated"},{"op":"remove","path":"/description"},{"op":"remove","path":"/description"}]`))
	pReq.Header.Set("Authorization", "Bearer "+leadJWT)
	pReq.Header.Set("Content-Type", "application/json-patch+json")
	pResp, err := http.DefaultClient.Do(pReq)
	if err != nil {
		t.Fatalf("B31 PATCH: %v", err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("B31: expected HTTP 422 on double remove /description, got %d", pResp.StatusCode)
	}
	gotWI, _ := ops.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdOrDisplayKey: wiRes.Msg.WorkItem.Id,
	}, leadJWT))
	if gotWI.Msg.WorkItem.Version != 1 || gotWI.Msg.WorkItem.Title != "B31 Ticket" {
		t.Fatalf("B31: double remove mutated ticket: v=%d title=%q", gotWI.Msg.WorkItem.Version, gotWI.Msg.WorkItem.Title)
	}

	// W01: Blank `AmendOnly` approval edit MUST be rejected (`CodeInvalidArgument`) with 0 votes recorded!
	aprList, err := intel.ListApprovalRequests(ctx, v101AuthReq(&v1.ListApprovalRequestsRequest{
		TenantIds: []string{id.DemoTenantFjordBankID},
		Status:    "PENDING",
	}, leadJWT))
	if err != nil || len(aprList.Msg.Items) == 0 {
		t.Fatalf("W01 ListApprovalRequests: err=%v count=%d", err, len(aprList.Msg.GetItems()))
	}
	apr := aprList.Msg.Items[0]
	votesBefore := len(apr.Decisions)
	blank := "   "
	if _, blankErr := intel.DecideApprovalRequest(ctx, v101AuthReq(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 apr.TenantId,
		ApprovalRequestId:        apr.Id,
		ExpectedPayloadJcsSha256: apr.CurrentPayloadJcsSha256,
		Approved:                 true,
		AmendOnly:                true,
		ModifiedPayloadJson:      &blank,
	}, leadJWT)); connect.CodeOf(blankErr) != connect.CodeInvalidArgument {
		t.Fatalf("W01: expected CodeInvalidArgument on blank AmendOnly approval edit, got %v", blankErr)
	}
	aprAfter, err := intel.GetApprovalRequest(ctx, v101AuthReq(&v1.GetApprovalRequestRequest{
		TenantId:          apr.TenantId,
		ApprovalRequestId: apr.Id,
	}, leadJWT))
	if err != nil || len(aprAfter.Msg.Approval.Decisions) != votesBefore {
		t.Fatalf("W01: blank AmendOnly edit recorded a vote! before=%d after=%d err=%v", votesBefore, len(aprAfter.Msg.GetApproval().GetDecisions()), err)
	}

	// K12: Exact named Effect Schema (`$defs` + root `$ref`) and SDK-compiled Draft 2020-12 Layer-2 override!
	flatSchema := `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["namespace_slug","environment","cpu_quota_cores","cost_center"],"properties":{"namespace_slug":{"type":"string","pattern":"^[a-z0-9-]{3,32}$"},"environment":{"type":"string","enum":["dev","staging","production"]},"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":64},"cost_center":{"type":"string","minLength":3}},"additionalProperties":false}`
	namedSchema := `{"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":{"NamedSchema":{"type":"object","required":["namespace_slug","environment","cpu_quota_cores","cost_center"],"properties":{"namespace_slug":{"type":"string","pattern":"^[a-z0-9-]{3,32}$"},"environment":{"type":"string","enum":["dev","staging","production"]},"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":64},"cost_center":{"type":"string","minLength":3}},"additionalProperties":false}},"$ref":"#/$defs/NamedSchema"}`
	overridePatch := `{"type":"object","properties":{"cpu_quota_cores":{"type":"integer","maximum":4}}}`

	if _, err := blueprint.ValidatePayloadAgainstBlueprint(namedSchema, "", `{"namespace_slug":"prod-api","environment":"production","cpu_quota_cores":8,"cost_center":"CC-100"}`); err != nil {
		t.Fatalf("K12: named $defs+$ref schema rejected valid payload: %v", err)
	}
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(namedSchema, "", `{}`); err == nil {
		t.Fatal("K12: named $defs+$ref schema failed to reject missing required fields")
	}
	if _, err := blueprint.MergeLayer2Schema(flatSchema, overridePatch); err != nil {
		t.Fatalf("K12: MergeLayer2Schema(flat) rejected SDK-compiled override payload: %v", err)
	}
	if _, err := blueprint.MergeLayer2Schema(namedSchema, overridePatch); err != nil {
		t.Fatalf("K12: MergeLayer2Schema(named $defs+$ref) rejected SDK-compiled override payload: %v", err)
	}
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(namedSchema, overridePatch, `{"namespace_slug":"prod-api","environment":"production","cpu_quota_cores":8,"cost_center":"CC-100"}`); err == nil {
		t.Fatal("K12: merged Layer-2 override maximum=4 failed to reject cpu_quota_cores=8")
	}
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(namedSchema, overridePatch, `{"namespace_slug":"prod-api","environment":"production","cpu_quota_cores":4,"cost_center":"CC-100"}`); err != nil {
		t.Fatalf("K12: merged Layer-2 override rejected valid cpu_quota_cores=4: %v", err)
	}

	// K29: `$ref` + sibling keyword MUST evaluate as logical conjunction (sibling NEVER relaxes referenced bound!).
	refSiblingSchema := `{
		"$defs": {
			"StrictCount": { "type": "integer", "minimum": 10 }
		},
		"type": "object",
		"required": ["count"],
		"properties": {
			"count": { "$ref": "#/$defs/StrictCount", "minimum": 5 }
		}
	}`
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(refSiblingSchema, "", `{"count":7}`); err == nil {
		t.Fatal("K29: sibling minimum=5 relaxed referenced $defs.StrictCount minimum=10 (accepted 7)!")
	}
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(refSiblingSchema, "", `{"count":12}`); err != nil {
		t.Fatalf("K29: valid value 12 satisfying both $ref and sibling was rejected: %v", err)
	}
}
