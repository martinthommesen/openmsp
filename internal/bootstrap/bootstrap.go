package bootstrap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/policy"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	opaPolicy "github.com/martinthommesen/openmsp/policies/opa"
	"github.com/martinthommesen/openmsp/schemas"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	neo4jconfig "github.com/neo4j/neo4j-go-driver/v5/neo4j/config"
)

const (
	JetStreamWALStreamName          = "OPENMSP_WAL"
	JetStreamLeaderBucket           = "openmsp_leaders"
	defaultOpenBaoReadyTimeout      = 30 * time.Second
	defaultOpenBaoReadyPollInterval = 1 * time.Second
)

type Options struct {
	Profile string // "k3d-dev" | "production-ha"
	IAMMode string // "bundled-zitadel" | "external-oda-canvas"

	PostgresBootstrapDSN string
	PostgresAppDSN       string
	PostgresAppPassword  string
	PostgresWALPassword  string
	WALReplicationSlot   string

	// Optional Platform PostgreSQL & Temporal Database Provisioning (`D23`)
	PlatformPostgresAdminDSN   string
	TemporalDBOwnerRole        string
	TemporalDBName             string
	TemporalVisibilityDBName   string
	SkipTemporalDBProvisioning bool

	OpenBaoAddr              string
	OpenBaoToken             string
	OpenBaoNamespace         string
	OpenBaoTransitMount      string
	OpenBaoReadyTimeout      time.Duration
	OpenBaoReadyPollInterval time.Duration

	SpiceDBAddr          string
	SpiceDBPSK           string
	SpiceDBInsecure      bool
	SpiceDBTLSCACertFile string

	NATSURL       string
	NATSToken     string
	NATSCredsFile string
	NATSReplicas  int // 0 defaults to 3 in production-ha and 1 in k3d-dev

	Neo4jBoltURIs []string
	Neo4jUsername string
	Neo4jPassword string

	// Optional SeaweedFS / S3 WORM & Attachment Bucket Provisioning (`M4`)
	S3InternalEndpoint   string
	S3Region             string
	S3AccessKey          string
	S3SecretKey          string
	S3AttachmentsBucket  string
	S3AuditWORMBucket    string
	S3AllowedCORSOrigins []string

	// Shared application-layer internal TLS CA bundle (`OPENMSP_INTERNAL_TLS_CA_FILE`)
	InternalTLSCACertFile string

	// Optional Zitadel Management API v1 OIDC + PKCE (`S256`) Auto-Bootstrap (`v1.0 GA`, `D21`)
	PublicOrigin          string
	ZitadelAdminURL       string
	ZitadelAdminPAT       string
	ZitadelHostHeader     string
	ZitadelRedirectURIs   []string
	ZitadelPostLogoutURIs []string

	// Opt-in k3d-dev demo seeding (`D05`; strictly forbidden in production-ha and skipped on non-empty DBs)
	SeedDemo bool

	// Production-HA initial root bootstrap identifiers (zero demo customer data!)
	InitialProviderID    string
	InitialProviderSlug  string
	InitialProviderName  string
	InitialRootTenantID  string
	InitialPlatformAdmin string

	EmailPepper []byte
	Logger      *slog.Logger
}

type Result struct {
	StoreEpochID      string
	ProviderID        string
	RootInfraTenantID string
	OIDCWebClientID   string
	ZitadelProjectID  string
	SeededTenants     int
	LatestZedToken    string
}

func ParseCypherDDLStatements(cypherDoc string) []string {
	var cleanLines []string
	for _, line := range strings.Split(cypherDoc, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		cleanLines = append(cleanLines, line)
	}
	joined := strings.Join(cleanLines, "\n")
	var stmts []string
	for _, part := range strings.Split(joined, ";") {
		if s := strings.TrimSpace(part); s != "" {
			stmts = append(stmts, s)
		}
	}
	return stmts
}

func loadTLSConfigFromCAFile(caFile string) (*tls.Config, error) {
	caFile = strings.TrimSpace(caFile)
	if caFile == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read internal TLS CA file %q: %w", caFile, err)
	}
	pool, sysErr := x509.SystemCertPool()
	if sysErr != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid PEM certificates in internal TLS CA file %q", caFile)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}, nil
}

func zitadelAutoBootstrapEnabled(opts Options) bool {
	return opts.IAMMode == "bundled-zitadel" && strings.TrimSpace(opts.ZitadelAdminPAT) != ""
}

func buildZitadelBootstrapConfig(opts Options, isProd bool, tlsCfg *tls.Config) ZitadelBootstrapConfig {
	return ZitadelBootstrapConfig{
		AdminURL:       opts.ZitadelAdminURL,
		AdminPAT:       opts.ZitadelAdminPAT,
		HostHeader:     opts.ZitadelHostHeader,
		ProjectName:    "OpenMSP",
		WebAppName:     "openmsp-web",
		PublicOrigin:   opts.PublicOrigin,
		RedirectURIs:   opts.ZitadelRedirectURIs,
		PostLogoutURIs: opts.ZitadelPostLogoutURIs,
		DevModeHTTP:    !isProd,
		TLSConfig:      tlsCfg,
	}
}

func shouldSeedDemo(profile string, seedDemo bool, hasExistingWorkItems bool) (bool, error) {
	if profile == "production-ha" {
		if seedDemo {
			return false, errors.New("bootstrap: --seed-demo / SeedDemo=true is forbidden in production-ha")
		}
		return false, nil
	}
	if !seedDemo {
		return false, nil
	}
	if hasExistingWorkItems {
		return false, nil
	}
	return true, nil
}

// WaitForOpenBaoReady polls OpenBao `/v1/sys/health` with bounded retries until OpenBao
// reports initialized and unsealed, returning an actionable operator error if sealed or
// uninitialized (`D12`).
func WaitForOpenBaoReady(ctx context.Context, addr, namespace, caFile string, timeout, pollInterval time.Duration) error {
	baseURL := strings.TrimRight(strings.TrimSpace(addr), "/")
	if baseURL == "" {
		return errors.New("openbao address is required")
	}
	if timeout <= 0 {
		timeout = defaultOpenBaoReadyTimeout
	}
	if pollInterval <= 0 {
		pollInterval = defaultOpenBaoReadyPollInterval
	}
	tlsCfg, err := loadTLSConfigFromCAFile(caFile)
	if err != nil {
		return err
	}
	reqTimeout := 5 * time.Second
	if timeout < reqTimeout {
		reqTimeout = timeout
	}
	hc := &http.Client{
		Timeout: reqTimeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	healthURL := baseURL + "/v1/sys/health?standbyok=true&perfstandbyok=true"
	deadline := time.Now().Add(timeout)
	lastCategory := "unreachable"
	lastDetail := ""

	for {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if rErr != nil {
			return fmt.Errorf("build OpenBao health request: %w", rErr)
		}
		if ns := strings.TrimSpace(namespace); ns != "" {
			req.Header.Set("X-Vault-Namespace", ns)
		}
		resp, doErr := hc.Do(req)
		if doErr == nil && resp != nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()

			var health struct {
				Initialized *bool  `json:"initialized"`
				Sealed      *bool  `json:"sealed"`
				Standby     bool   `json:"standby"`
				Version     string `json:"version"`
			}
			jsonOK := json.Unmarshal(raw, &health) == nil
			isReadyStatus := resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == 473
			if isReadyStatus && jsonOK && health.Initialized != nil && *health.Initialized && health.Sealed != nil && !*health.Sealed {
				return nil
			}
			switch {
			case resp.StatusCode == http.StatusNotImplemented || (jsonOK && health.Initialized != nil && !*health.Initialized):
				lastCategory = "uninitialized"
				lastDetail = fmt.Sprintf("HTTP %d (initialized=false)", resp.StatusCode)
			case resp.StatusCode == http.StatusServiceUnavailable || (jsonOK && health.Sealed != nil && *health.Sealed):
				lastCategory = "sealed"
				lastDetail = fmt.Sprintf("HTTP %d (sealed=true)", resp.StatusCode)
			default:
				lastCategory = "not_ready"
				lastDetail = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			}
		} else {
			lastCategory = "unreachable"
			if doErr != nil {
				lastDetail = doErr.Error()
			}
		}

		remaining := time.Until(deadline)
		if ctx.Err() != nil || remaining <= 0 {
			switch lastCategory {
			case "uninitialized":
				return fmt.Errorf("openbao at %s is uninitialized (%s) after %s: initialize Raft storage via 'bao operator init' and configure KMS/Transit auto-unseal (openbao.autoUnseal), or point openbao.externalAddress to a pre-initialized cluster", baseURL, lastDetail, timeout)
			case "sealed":
				return fmt.Errorf("openbao at %s is initialized but sealed (%s) after %s: unseal via KMS/Transit auto-unseal (openbao.autoUnseal) or 'bao operator unseal' before running openmsp-bootstrap", baseURL, lastDetail, timeout)
			default:
				return fmt.Errorf("openbao at %s did not report initialized and unsealed within %s (last status: %s): verify OpenBao pods, internal TLS CA, 'bao operator init', and KMS/Transit auto-unseal", baseURL, timeout, lastDetail)
			}
		}

		waitFor := pollInterval
		if remaining < waitFor {
			waitFor = remaining
		}
		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("openbao readiness wait canceled (last status: %s): %w", lastDetail, ctx.Err())
		case <-timer.C:
		}
	}
}

// Run executes the idempotent 6-stage OpenMSP cluster bootstrap and profile-aware seeding:
//  0. Preflight validation (profile, SeedDemo guard, production identities, Zitadel OIDC config, OPA Rego)
//  1. PostgreSQL 17 FORCE RLS schema migrations & least-privilege role setup (+ optional 1b Temporal DBs)
//  2. OpenBao `/v1/sys/health` readiness check + `/v1/transit` mount & bootstrap keys
//  3. SpiceDB Zanzibar `schema.zed` push
//  4. NATS JetStream `OPENMSP_WAL` stream (`openmsp.>`) + `openmsp_leaders` KV lease bucket
//  5. Neo4j 5.26 SID uniqueness constraints & composite tenant indexes (+ 5b S3/WORM buckets)
//  6. Non-destructive root baseline & opt-in `--seed-demo` k3d-dev dataset seeding
func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.Profile != "k3d-dev" && opts.Profile != "production-ha" {
		return Result{}, fmt.Errorf("bootstrap: invalid profile %q", opts.Profile)
	}
	isProd := opts.Profile == "production-ha"
	if isProd && opts.SeedDemo {
		return Result{}, errors.New("bootstrap: --seed-demo / SeedDemo=true is forbidden in production-ha")
	}
	if isProd {
		if err := validateProductionBootstrapIdentities(opts); err != nil {
			return Result{}, err
		}
	}
	// D21: Validate Zitadel OIDC auto-bootstrap config in preflight BEFORE running any DB migrations!
	if zitadelAutoBootstrapEnabled(opts) {
		if err := ValidateZitadelBootstrapConfig(buildZitadelBootstrapConfig(opts, isProd, nil)); err != nil {
			return Result{}, fmt.Errorf("preflight (zitadel oidc bootstrap): %w", err)
		}
	}
	if _, err := policy.NewEngineFromSource(ctx, "agent_autonomy.rego", opaPolicy.AgentAutonomyRego); err != nil {
		return Result{}, fmt.Errorf("bootstrap: OPA Rego v1 preflight failed: %w", err)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Stage 1: PostgreSQL 17 Migrations
	if strings.TrimSpace(opts.PostgresBootstrapDSN) == "" || strings.TrimSpace(opts.PostgresAppDSN) == "" {
		return Result{}, errors.New("bootstrap: PostgresBootstrapDSN and PostgresAppDSN are required")
	}
	if err := postgres.ApplyMigrations(ctx, opts.PostgresBootstrapDSN, opts.PostgresAppPassword, opts.PostgresWALPassword, isProd, opts.WALReplicationSlot); err != nil {
		return Result{}, fmt.Errorf("stage 1 (postgres migrations): %w", err)
	}
	logger.Info("bootstrap_stage_completed", "stage", 1, "name", "postgres-migrations")

	// Stage 1b: Idempotent Temporal Database Provisioning on Platform PostgreSQL (`D23`)
	if !opts.SkipTemporalDBProvisioning && strings.TrimSpace(opts.PlatformPostgresAdminDSN) != "" {
		temporalDB := firstOrDefault(opts.TemporalDBName, "temporal")
		visibilityDB := firstOrDefault(opts.TemporalVisibilityDBName, "temporal_visibility")
		ownerRole := strings.TrimSpace(opts.TemporalDBOwnerRole)
		if err := postgres.EnsureDatabaseExists(ctx, opts.PlatformPostgresAdminDSN, temporalDB, ownerRole); err != nil {
			return Result{}, fmt.Errorf("stage 1b (ensure temporal database %q): %w", temporalDB, err)
		}
		if err := postgres.EnsureDatabaseExists(ctx, opts.PlatformPostgresAdminDSN, visibilityDB, ownerRole); err != nil {
			return Result{}, fmt.Errorf("stage 1b (ensure temporal visibility database %q): %w", visibilityDB, err)
		}
		logger.Info("bootstrap_stage_completed", "stage", "1b", "name", "temporal-databases", "databases", []string{temporalDB, visibilityDB})
	}

	// Stage 2: OpenBao Readiness Polling (`D12`) & Transit KMS
	if err := WaitForOpenBaoReady(ctx, opts.OpenBaoAddr, opts.OpenBaoNamespace, opts.InternalTLSCACertFile, opts.OpenBaoReadyTimeout, opts.OpenBaoReadyPollInterval); err != nil {
		return Result{}, fmt.Errorf("stage 2 (openbao readiness): %w", err)
	}
	kmsProvider, err := kms.NewOpenBaoTransitProvider(kms.OpenBaoConfig{
		Addr:          opts.OpenBaoAddr,
		Token:         opts.OpenBaoToken,
		Namespace:     opts.OpenBaoNamespace,
		TransitMount:  opts.OpenBaoTransitMount,
		TLSCACertFile: opts.InternalTLSCACertFile,
	})
	if err != nil {
		return Result{}, fmt.Errorf("stage 2 (openbao init): %w", err)
	}
	if err := kmsProvider.EnsureBootstrapKeys(ctx); err != nil {
		return Result{}, fmt.Errorf("stage 2 (openbao bootstrap keys): %w", err)
	}
	logger.Info("bootstrap_stage_completed", "stage", 2, "name", "openbao-transit-keys")

	// Stage 3: SpiceDB Zanzibar Schema
	spiceCA := firstOrDefault(opts.SpiceDBTLSCACertFile, opts.InternalTLSCACertFile)
	spiceEngine, err := authz.NewSpiceDBEngine(authz.SpiceDBConfig{
		Endpoint:      opts.SpiceDBAddr,
		PresharedKey:  opts.SpiceDBPSK,
		Insecure:      opts.SpiceDBInsecure,
		TLSCACertFile: spiceCA,
	})
	if err != nil {
		return Result{}, fmt.Errorf("stage 3 (spicedb connect): %w", err)
	}
	defer func() {
		_ = spiceEngine.Close()
	}()
	if err := spiceEngine.WriteSchema(ctx, schemas.SpiceDBSchemaZed); err != nil {
		return Result{}, fmt.Errorf("stage 3 (spicedb WriteSchema): %w", err)
	}
	logger.Info("bootstrap_stage_completed", "stage", 3, "name", "spicedb-schema")

	// Stage 4: NATS JetStream Stream + Leader Election KV Bucket
	if err := ensureNATSJetStreamTopology(ctx, opts.NATSURL, opts.NATSToken, opts.NATSCredsFile, opts.InternalTLSCACertFile, isProd, opts.NATSReplicas); err != nil {
		return Result{}, fmt.Errorf("stage 4 (nats jetstream): %w", err)
	}
	logger.Info("bootstrap_stage_completed", "stage", 4, "name", "nats-jetstream")

	// Stage 5: Neo4j 5.26 Constraints & Composite Indexes
	if err := applyNeo4jConstraints(ctx, opts.Neo4jBoltURIs, opts.Neo4jUsername, opts.Neo4jPassword, opts.InternalTLSCACertFile); err != nil {
		return Result{}, fmt.Errorf("stage 5 (neo4j constraints): %w", err)
	}
	logger.Info("bootstrap_stage_completed", "stage", 5, "name", "neo4j-constraints")

	// Stage 5b: SeaweedFS / S3 Attachment & Object-Lock WORM Bucket Bootstrap (when configured)
	if strings.TrimSpace(opts.S3InternalEndpoint) != "" {
		corsOrigins := opts.S3AllowedCORSOrigins
		if len(corsOrigins) == 0 && !isProd {
			corsOrigins = []string{
				"http://localhost:5173",
				"http://127.0.0.1:5173",
				"http://localhost:3000",
				"http://127.0.0.1:3000",
				"http://localhost:8080",
				"http://openmsp.local",
				"https://openmsp.local",
			}
		}
		s3Client, s3Err := storage.NewS3Client(storage.S3Config{
			InternalEndpoint:   opts.S3InternalEndpoint,
			PublicEndpoint:     opts.S3InternalEndpoint,
			Region:             opts.S3Region,
			AccessKeyID:        opts.S3AccessKey,
			SecretAccessKey:    opts.S3SecretKey,
			AttachmentsBucket:  opts.S3AttachmentsBucket,
			AuditWORMBucket:    opts.S3AuditWORMBucket,
			InternalTLSCAFile:  opts.InternalTLSCACertFile,
			AllowedCORSOrigins: corsOrigins,
		})
		if s3Err != nil {
			return Result{}, fmt.Errorf("stage 5b (s3 client init): %w", s3Err)
		}
		if bErr := s3Client.EnsureBuckets(ctx); bErr != nil {
			return Result{}, fmt.Errorf("stage 5b (s3 ensure buckets): %w", bErr)
		}
		logger.Info("bootstrap_stage_completed", "stage", "5b", "name", "s3-worm-buckets")
	}

	// Stage 6: Profile-Aware Baseline & Opt-In Demo Seeding via NOBYPASSRLS `openmsp_app` Store!
	pgStore, err := postgres.NewStore(ctx, opts.PostgresAppDSN, kmsProvider)
	if err != nil {
		return Result{}, fmt.Errorf("stage 6 (postgres NOBYPASSRLS store): %w", err)
	}
	defer pgStore.Close()

	res, err := seedProfileBaseline(ctx, opts, pgStore, kmsProvider, spiceEngine)
	if err != nil {
		return Result{}, fmt.Errorf("stage 6 (profile seeding): %w", err)
	}
	logger.Info("bootstrap_stage_completed", "stage", 6, "name", "profile-seed", "profile", opts.Profile, "seed_demo", opts.SeedDemo, "seeded_tenants", res.SeededTenants)
	return res, nil
}

func validateProductionBootstrapIdentities(opts Options) error {
	slug := strings.TrimSpace(opts.InitialProviderSlug)
	name := strings.TrimSpace(opts.InitialProviderName)
	admin := strings.TrimSpace(opts.InitialPlatformAdmin)
	if slug == "" || name == "" || admin == "" {
		return errors.New("bootstrap: OPENMSP_INITIAL_PROVIDER_SLUG, OPENMSP_INITIAL_PROVIDER_NAME, and OPENMSP_INITIAL_ADMIN_SUBJECT_ID are mandatory in production-ha")
	}
	if slug == "nordiccloud-msp" ||
		strings.TrimSpace(opts.InitialProviderID) == id.DemoProviderNordicCloudID ||
		strings.TrimSpace(opts.InitialRootTenantID) == id.DemoTenantSharedInfraID ||
		admin == id.DemoActorAstridID ||
		strings.EqualFold(admin, "astrid") {
		return errors.New("bootstrap: demo NordicCloud / Astrid identifiers are forbidden in production-ha")
	}
	return nil
}

func ensureNATSJetStreamTopology(ctx context.Context, natsURL, natsToken, natsCredsFile, caFile string, isProd bool, explicitReplicas int) error {
	if strings.TrimSpace(natsURL) == "" {
		return errors.New("NATSURL is required")
	}
	var nOpts []nats.Option
	if strings.TrimSpace(natsToken) != "" {
		nOpts = append(nOpts, nats.Token(strings.TrimSpace(natsToken)))
	}
	if strings.TrimSpace(natsCredsFile) != "" {
		nOpts = append(nOpts, nats.UserCredentials(strings.TrimSpace(natsCredsFile)))
	}
	if strings.TrimSpace(caFile) != "" {
		nOpts = append(nOpts, nats.RootCAs(strings.TrimSpace(caFile)))
	}
	nc, err := nats.Connect(natsURL, nOpts...)
	if err != nil {
		return err
	}
	defer nc.Close()

	js, err := jetstream.New(nc)
	if err != nil {
		return err
	}
	replicas := explicitReplicas
	if replicas <= 0 {
		if isProd {
			replicas = 3
		} else {
			replicas = 1
		}
	}
	_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:        JetStreamWALStreamName,
		Description: "OpenMSP PostgreSQL Logical WAL ordered multi-tenant entity & topology delta stream",
		Subjects:    []string{"openmsp.>"},
		Retention:   jetstream.LimitsPolicy,
		Storage:     jetstream.FileStorage,
		Replicas:    replicas,
		Duplicates:  1 * time.Hour,
		MaxAge:      7 * 24 * time.Hour,
	})
	if err != nil {
		return fmt.Errorf("CreateOrUpdateStream %s: %w", JetStreamWALStreamName, err)
	}

	_, err = js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:      JetStreamLeaderBucket,
		Description: "OpenMSP single-active WAL relay & Neo4j projector leader election leases",
		TTL:         5 * time.Second,
		Storage:     jetstream.FileStorage,
		Replicas:    replicas,
	})
	if err != nil {
		return fmt.Errorf("CreateOrUpdateKeyValue %s: %w", JetStreamLeaderBucket, err)
	}

	_, err = js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:      "openmsp_browser_cache_nonces",
		Description: "OpenMSP volatile per-subject browser AES-256-GCM cache key nonces (12h TTL)",
		TTL:         12 * time.Hour,
		Storage:     jetstream.MemoryStorage,
		Replicas:    replicas,
	})
	if err != nil {
		return fmt.Errorf("CreateOrUpdateKeyValue openmsp_browser_cache_nonces: %w", err)
	}
	return nil
}

func applyNeo4jConstraints(ctx context.Context, uris []string, user, pass, caFile string) error {
	if len(uris) == 0 {
		return errors.New("at least one Neo4j Bolt URI is required")
	}
	if strings.TrimSpace(user) == "" {
		user = "neo4j"
	}
	tlsCfg, err := loadTLSConfigFromCAFile(caFile)
	if err != nil {
		return err
	}
	var configurers []func(*neo4jconfig.Config)
	if tlsCfg != nil {
		configurers = append(configurers, func(cfg *neo4jconfig.Config) {
			cfg.TlsConfig = tlsCfg
		})
	}
	stmts := ParseCypherDDLStatements(schemas.Neo4jSidConstraints)
	for _, uri := range uris {
		drv, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(user, pass, ""), configurers...)
		if err != nil {
			return fmt.Errorf("neo4j driver %s: %w", uri, err)
		}
		if err := drv.VerifyConnectivity(ctx); err != nil {
			_ = drv.Close(ctx)
			return fmt.Errorf("neo4j connectivity %s: %w", uri, err)
		}
		sess := drv.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
		for _, stmt := range stmts {
			if _, err := sess.Run(ctx, stmt, nil); err != nil {
				_ = sess.Close(ctx)
				_ = drv.Close(ctx)
				return fmt.Errorf("neo4j execute DDL on %s (%s): %w", uri, stmt, err)
			}
		}
		_ = sess.Close(ctx)
		_ = drv.Close(ctx)
	}
	return nil
}

func day1Layer1Blueprints(providerID string) []*v1.Blueprint {
	return []*v1.Blueprint{
		{
			Id:                      id.DemoBlueprintK8sNamespaceID,
			ProviderId:              providerID,
			Key:                     "k8s.namespace.provision",
			MajorVersion:            1,
			MinorVersion:            2,
			Kind:                    v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
			Status:                  v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
			Title:                   "Provision Isolated Kubernetes Namespace",
			Description:             "Creates a NetworkPolicy-isolated namespace, OpenBao ExternalSecret binding, and ArgoCD ApplicationSet target.",
			JsonSchema:              `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["namespace_slug","environment","cpu_quota_cores","cost_center"],"properties":{"namespace_slug":{"type":"string","pattern":"^[a-z0-9-]{3,32}$"},"environment":{"type":"string","enum":["dev","staging","production"]},"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":64},"cost_center":{"type":"string"}}}`,
			UiFormLayoutJson:        `{"sections":[{"title":"Namespace Quota & Isolation","fields":["namespace_slug","environment","cpu_quota_cores","cost_center"]}]}`,
			CelRules:                &v1.BlueprintCelRules{TransitionGuardExpr: `to_state != "RESOLVED" || fields["namespace_slug"] != ""`, TeamRoutingExpr: `environment == "production" ? "platform-k8s" : "sre-payments"`},
			FulfillmentWorkflowName: "provisionK8sNamespaceWorkflow",
			MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
			GitopsSourceRef:         "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/k8s-namespace@v1.2.0",
		},
		{
			Id:                      id.DemoBlueprintArgoCdRollbackID,
			ProviderId:              providerID,
			Key:                     "gitops.argocd.rollback",
			MajorVersion:            1,
			MinorVersion:            0,
			Kind:                    v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW,
			Status:                  v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
			Title:                   "ArgoCD Revision Rollback & Health Verification",
			Description:             "Pins or reverts an ArgoCD Application to the last healthy Git commit SHA and verifies Prometheus 5xx recovery.",
			JsonSchema:              `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["target_sid_uri","target_revision","verify_prometheus_query"],"properties":{"target_sid_uri":{"type":"string"},"target_revision":{"type":"string"},"verify_prometheus_query":{"type":"string"}}}`,
			UiFormLayoutJson:        `{"sections":[{"title":"Rollback Target","fields":["target_sid_uri","target_revision","verify_prometheus_query"]}]}`,
			CelRules:                &v1.BlueprintCelRules{TransitionGuardExpr: `to_state != "CLOSED" || from_state == "RESOLVED"`, TeamRoutingExpr: `"sre-payments"`},
			FulfillmentWorkflowName: "argoCdRollbackRemediationWorkflow",
			MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS,
			GitopsSourceRef:         "git::https://github.com/nordiccloud/openmsp-blueprints//runbooks/argocd-rollback@v1.0.0",
		},
		{
			Id:                      id.DemoBlueprintJitRoleAccessID,
			ProviderId:              providerID,
			Key:                     "iam.zitadel.jit-group",
			MajorVersion:            1,
			MinorVersion:            1,
			Kind:                    v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
			Status:                  v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
			Title:                   "Time-Boxed Zitadel OIDC Role Grant",
			Description:             "Grants temporary group membership with automatic SpiceDB tuple expiry.",
			JsonSchema:              `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["role_slug","duration_hours","business_reason"],"properties":{"role_slug":{"type":"string","enum":["db-readonly","logs-investigator","release-approver"]},"duration_hours":{"type":"integer","minimum":1,"maximum":24},"business_reason":{"type":"string"}}}`,
			UiFormLayoutJson:        `{"sections":[{"title":"Access Scope","fields":["role_slug","duration_hours","business_reason"]}]}`,
			CelRules:                &v1.BlueprintCelRules{TransitionGuardExpr: `true`, TeamRoutingExpr: `"platform-k8s"`},
			FulfillmentWorkflowName: "grantTimeBoxedRoleWorkflow",
			MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
			GitopsSourceRef:         "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/jit-role@v1.1.0",
		},
	}
}

// Only the first installation appoints an administrator. Later reconciliations
// follow the persisted root policy, including suspension and JIT requirements.
func reconcileRoot(ctx context.Context, spice authz.Engine, provider, root, admin string, initial, allowGlobal, demo bool) (string, error) {
	parent := authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: root, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provider}
	global := parent
	global.Relation = "provider_global_access_enabled"
	agent := authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: root, Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID}
	rels := []authz.Relationship{parent}
	if initial {
		rels = append(rels, authz.Relationship{ResourceType: authz.TypeProviderOrg, ResourceID: provider, Relation: "platform_admin", SubjectType: authz.TypeUser, SubjectID: admin})
	}
	if allowGlobal {
		rels = append(rels, global)
		if initial && demo {
			rels = append(rels, agent)
		}
	} else if _, err := spice.DeleteRelationships(ctx, []authz.Relationship{global, agent}); err != nil {
		return "", fmt.Errorf("remove standing root access: %w", err)
	}
	return spice.UpsertRelationships(ctx, rels)
}

func seedProfileBaseline(ctx context.Context, opts Options, store *postgres.Store, kmsProv kms.Provider, spice authz.Engine) (Result, error) {
	isProd := opts.Profile == "production-ha"

	var provID, provSlug, provName, rootTenantID, adminID string
	if isProd {
		provSlug = strings.TrimSpace(opts.InitialProviderSlug)
		provName = strings.TrimSpace(opts.InitialProviderName)
		provID = strings.TrimSpace(opts.InitialProviderID)
		if !id.IsUUID(provID) {
			provID = id.DeterministicV5("provider:" + provSlug)
		}
		rootTenantID = strings.TrimSpace(opts.InitialRootTenantID)
		if !id.IsUUID(rootTenantID) {
			rootTenantID = id.DeterministicV5("root_infra_tenant:" + provID)
		}
		adminID = id.CanonicalOrV5("actor", strings.TrimSpace(opts.InitialPlatformAdmin))
	} else {
		provSlug = firstOrDefault(opts.InitialProviderSlug, "nordiccloud-msp")
		provName = firstOrDefault(opts.InitialProviderName, "NordicCloud Managed Operations")
		provID = firstOrDefault(opts.InitialProviderID, id.DemoProviderNordicCloudID)
		if !id.IsUUID(provID) {
			provID = id.CanonicalOrV5("provider", provID)
		}
		rootTenantID = firstOrDefault(opts.InitialRootTenantID, id.DemoTenantSharedInfraID)
		if !id.IsUUID(rootTenantID) {
			rootTenantID = id.CanonicalOrV5("tenant", rootTenantID)
		}
		adminID = id.CanonicalOrV5("actor", firstOrDefault(opts.InitialPlatformAdmin, id.DemoActorAstridID))
	}

	if err := kmsProv.EnsureTenantKEK(ctx, rootTenantID); err != nil {
		return Result{}, err
	}

	adminSess := postgres.SessionContext{
		ProviderID:          provID,
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    adminID,
		AuthorizedTenantIDs: []string{rootTenantID},
		WriteTenantID:       rootTenantID,
	}

	logOut := opts.Logger
	if logOut == nil {
		logOut = slog.Default()
	}

	var zitadelRes ZitadelBootstrapResult
	if zitadelAutoBootstrapEnabled(opts) {
		tlsCfg, tlsErr := loadTLSConfigFromCAFile(opts.InternalTLSCACertFile)
		if tlsErr != nil {
			return Result{}, tlsErr
		}
		zRes, zErr := BootstrapZitadelOIDC(ctx, buildZitadelBootstrapConfig(opts, isProd, tlsCfg))
		if zErr != nil {
			return Result{}, fmt.Errorf("stage 2b (zitadel oidc bootstrap): %w", zErr)
		}
		zitadelRes = zRes
		logOut.Info("bootstrap_stage_completed",
			"stage", "2b",
			"name", "zitadel-oidc-pkce",
			"project_id", zRes.ProjectID,
			"oidc_web_client_id", zRes.WebClientID,
		)
	}

	zitadelInstID := "zitadel-eu-north-1"
	if zitadelRes.InstanceID != "" {
		zitadelInstID = zitadelRes.InstanceID
	}
	prov := &v1.Provider{
		Id:                provID,
		Slug:              provSlug,
		DisplayName:       provName,
		ZitadelInstanceId: zitadelInstID,
		RootInfraTenantId: rootTenantID,
		OidcWebClientId:   zitadelRes.WebClientID,
		ZitadelProjectId:  zitadelRes.ProjectID,
	}
	rootTenant := &v1.Tenant{
		Id:                    rootTenantID,
		ProviderId:            provID,
		Slug:                  "msp-shared-infra",
		DisplayName:           provName + " Shared Core Platform",
		IsProviderRootInfra:   true,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		OpenbaoTransitKekName: "tenant-kek-" + rootTenantID,
		DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED,
	}
	var rootZed string
	if err := store.BootstrapProvider(ctx, adminSess, prov, rootTenant, func(initial, permitted bool) error {
		var err error
		rootZed, err = reconcileRoot(ctx, spice, provID, rootTenantID, adminID, initial, permitted, opts.SeedDemo && !isProd)
		return err
	}); err != nil {
		return Result{}, err
	}
	for _, bp := range day1Layer1Blueprints(provID) {
		if err := store.EnsureStarterBlueprintIfMissing(ctx, adminSess, bp); err != nil {
			return Result{}, err
		}
	}

	rootOnlyResult := func() (Result, error) {
		epoch, err := store.GetStoreEpochID(ctx)
		if err != nil {
			return Result{}, err
		}
		return Result{
			StoreEpochID:      epoch,
			ProviderID:        provID,
			RootInfraTenantID: rootTenantID,
			OIDCWebClientID:   zitadelRes.WebClientID,
			ZitadelProjectID:  zitadelRes.ProjectID,
			SeededTenants:     1,
			LatestZedToken:    rootZed,
		}, nil
	}

	if isProd || !opts.SeedDemo {
		if _, err := shouldSeedDemo(opts.Profile, opts.SeedDemo, false); err != nil {
			return Result{}, err
		}
		return rootOnlyResult()
	}

	// `k3d-dev` opt-in demo seeding (`--seed-demo` / `OPENMSP_BOOTSTRAP_SEED_DEMO=true`):
	// Skip demo seeding completely on non-empty databases so upgrade re-runs emit zero
	// duplicate demo work items, audit records, or WAL events (`D05`)!
	tFjord := id.DemoTenantFjordBankID
	tOslo := id.DemoTenantOsloLogisticsID
	tBergen := id.DemoTenantBergenEnergyID
	tDefense := id.DemoTenantNordicDefenseID
	allTenants := []string{rootTenantID, tFjord, tOslo, tBergen, tDefense}

	seenTenants := make(map[string]bool, len(allTenants))
	checkTenantIDs := make([]string, 0, len(allTenants))
	for _, tid := range allTenants {
		if !seenTenants[tid] {
			seenTenants[tid] = true
			checkTenantIDs = append(checkTenantIDs, tid)
		}
	}
	if existingTenants, lErr := store.ListTenants(ctx, adminSess); lErr == nil {
		for _, et := range existingTenants {
			if et != nil && et.Id != "" && !seenTenants[et.Id] {
				seenTenants[et.Id] = true
				checkTenantIDs = append(checkTenantIDs, et.Id)
			}
		}
	}
	checkSess := adminSess
	checkSess.AuthorizedTenantIDs = checkTenantIDs
	hasExisting, err := store.HasExistingWorkItems(ctx, checkSess)
	if err != nil {
		return Result{}, fmt.Errorf("check existing work items before demo seed: %w", err)
	}
	doDemoSeed, err := shouldSeedDemo(opts.Profile, opts.SeedDemo, hasExisting)
	if err != nil {
		return Result{}, err
	}
	if !doDemoSeed {
		logOut.Info("bootstrap_demo_seed_skipped", "reason", "database_already_contains_work_items")
		return rootOnlyResult()
	}

	adminSess.AuthorizedTenantIDs = allTenants

	demoEpoch := id.DeterministicV5("epoch:openmsp-v03-primary")
	if err := store.SetStoreEpochID(ctx, adminSess, demoEpoch); err != nil {
		return Result{}, err
	}

	demoTenants := []*v1.Tenant{
		{
			Id: tFjord, ProviderId: provID, Slug: "fjordbank-asa", DisplayName: "FjordBank ASA",
			OpenbaoTransitKekName: "tenant-kek-" + tFjord,
			DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED,
			AutonomyGovernance: &v1.AutonomyGovernancePolicy{
				DeniedMcpTools:        []string{"k8s.deleteNamespace", "opentofu.destroyWorkspace"},
				ProtectedResourceUris: []string{"sid:resource:k8s:statefulset/core-ledger-pg"},
				Tier2MaxImpactedCfs:   1, Tier3MaxImpactedCfsPerCall: 2, Tier3HourlyCfsBlastBudget: 4,
				MinAutoConfidence: 0.90, MinTier3Confidence: 0.95, RequireClientProductionSignoff: true,
			},
			WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "FjordBank Service Hub", CustomDomain: "service.fjordbank.no", PrimaryColorHex: "#1D4ED8"},
			Version:          3,
		},
		{
			Id: tOslo, ProviderId: provID, Slug: "oslo-logistics", DisplayName: "Oslo Logistics AS",
			OpenbaoTransitKekName: "tenant-kek-" + tOslo,
			DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
			AutonomyGovernance: &v1.AutonomyGovernancePolicy{
				DeniedMcpTools:      []string{"opentofu.destroyWorkspace"},
				Tier2MaxImpactedCfs: 1, Tier3MaxImpactedCfsPerCall: 3, Tier3HourlyCfsBlastBudget: 5,
				MinAutoConfidence: 0.85, MinTier3Confidence: 0.92,
			},
			WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "Oslo Logistics IT Portal", CustomDomain: "it.oslologistics.no", PrimaryColorHex: "#0369A1"},
			Version:          2,
		},
		{
			Id: tBergen, ProviderId: provID, Slug: "bergen-energy", DisplayName: "Bergen Energy Grid",
			OpenbaoTransitKekName: "tenant-kek-" + tBergen,
			DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS,
			AutonomyGovernance: &v1.AutonomyGovernancePolicy{
				DeniedMcpTools:      []string{"opentofu.destroyWorkspace"},
				Tier2MaxImpactedCfs: 2, Tier3MaxImpactedCfsPerCall: 3, Tier3HourlyCfsBlastBudget: 6,
				MinAutoConfidence: 0.85, MinTier3Confidence: 0.92,
			},
			WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "Bergen Grid Operations", CustomDomain: "support.bergengrid.no", PrimaryColorHex: "#15803D"},
			Version:          1,
		},
		{
			Id: tDefense, ProviderId: provID, Slug: "nordic-defense", DisplayName: "Nordic Defense Systems",
			OpenbaoTransitKekName: "tenant-kek-" + tDefense,
			DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE,
			AutonomyGovernance: &v1.AutonomyGovernancePolicy{
				DeniedMcpTools:    []string{"argocd.rollbackToRevision", "opentofu.destroyWorkspace"},
				MinAutoConfidence: 0.99, MinTier3Confidence: 0.99,
				RequireClientProductionSignoff: true, RequireJitForMsp: true,
				JitApprovalMode:    v1.JitApprovalMode_JIT_APPROVAL_MODE_CLIENT_CUSTOMER_LOCKBOX,
				MaxJitDurationSecs: 3600,
			},
			WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "Nordic Defense Support", CustomDomain: "portal.nordicdefense.no", PrimaryColorHex: "#334155"},
			Version:          1,
		},
	}
	for _, dt := range demoTenants {
		sess := adminSess
		sess.WriteTenantID = dt.Id
		if err := store.EnsureTenantIfMissing(ctx, sess, dt); err != nil {
			return Result{}, err
		}
	}

	// Seed Teams & Subjects
	teams := []*v1.Team{
		{Id: id.DemoTeamSrePaymentsID, TenantId: tFjord, Slug: "sre-payments", DisplayName: "Payments Reliability Squad"},
		{Id: id.DemoTeamPlatformK8sID, TenantId: tOslo, Slug: "platform-k8s", DisplayName: "Oslo Platform Kubernetes Squad"},
		{Id: id.DemoTeamSreSovereignID, TenantId: tDefense, Slug: "sre-sovereign", DisplayName: "Sovereign Airgap Operations"},
	}
	for _, tm := range teams {
		sess := adminSess
		sess.WriteTenantID = tm.TenantId
		if err := store.UpsertTeam(ctx, sess, tm); err != nil {
			return Result{}, err
		}
	}

	pepper := opts.EmailPepper
	if len(pepper) == 0 {
		pepper = []byte("k3d-dev-bootstrap-email-pepper-0123")
	}
	fjordSess := adminSess
	fjordSess.WriteTenantID = tFjord
	if _, err := store.RegisterSubject(ctx, fjordSess, tFjord, id.DemoActorHenrikID, "zitadel-henrik", crypto.BlindEmailHMAC(pepper, tFjord, "henrik.solberg@fjordbank.no"), "Henrik Solberg (FjordBank Prod Owner)", "henrik.solberg@fjordbank.no", nil); err != nil {
		return Result{}, err
	}
	if _, err := store.RegisterSubject(ctx, fjordSess, tFjord, id.DemoActorAstridID, "zitadel-astrid", crypto.BlindEmailHMAC(pepper, tFjord, "astrid@nordiccloud.no"), "Astrid Lindqvist (MSP Lead SRE)", "astrid@nordiccloud.no", nil); err != nil {
		return Result{}, err
	}
	if _, err := store.RegisterSubject(ctx, fjordSess, tFjord, id.DemoActorErikID, "zitadel-erik", crypto.BlindEmailHMAC(pepper, tFjord, "erik@nordiccloud.no"), "Erik Nygaard (MSP Peer SRE)", "erik@nordiccloud.no", nil); err != nil {
		return Result{}, err
	}
	for _, pr := range []*v1.PartyRole{
		{Id: id.DeterministicV5("party-role:" + tFjord + ":astrid-sre"), TenantId: tFjord, RoleName: "Astrid Lindqvist (Lead SRE)", EngagedSubjectId: id.DemoActorAstridID, SpicedbRelation: "eligible_jit_operator", Status: "approved"},
		{Id: id.DeterministicV5("party-role:" + tFjord + ":erik-sre"), TenantId: tFjord, RoleName: "Erik Nygaard (Peer SRE)", EngagedSubjectId: id.DemoActorErikID, SpicedbRelation: "eligible_jit_operator", Status: "approved"},
		{Id: id.DeterministicV5("party-role:" + tFjord + ":henrik-approver"), TenantId: tFjord, RoleName: "Henrik Solberg (Client Prod Approver)", EngagedSubjectId: id.DemoActorHenrikID, SpicedbRelation: "client_approver", Status: "approved"},
	} {
		if _, err := store.UpsertPartyRole(ctx, fjordSess, pr); err != nil {
			return Result{}, err
		}
	}

	osloSess := adminSess
	osloSess.WriteTenantID = tOslo
	if _, err := store.RegisterSubject(ctx, osloSess, tOslo, id.DemoActorMajaID, "zitadel-maja", crypto.BlindEmailHMAC(pepper, tOslo, "maja@oslologistics.no"), "Maja Nilsen (Oslo Logistics Requester)", "maja@oslologistics.no", nil); err != nil {
		return Result{}, err
	}
	if _, err := store.UpsertPartyRole(ctx, osloSess, &v1.PartyRole{
		Id:               id.DeterministicV5("party-role:" + tOslo + ":astrid-sre"),
		TenantId:         tOslo,
		RoleName:         "Astrid Lindqvist (Lead SRE)",
		EngagedSubjectId: id.DemoActorAstridID,
		SpicedbRelation:  "eligible_jit_operator",
		Status:           "approved",
	}); err != nil {
		return Result{}, err
	}

	if err := store.UpsertSlaPolicy(ctx, fjordSess, &v1.SlaPolicy{
		Id:       id.DemoSlaPolicyPlatinumID,
		TenantId: tFjord,
		Name:     "Platinum 24x7 Banking SLA",
		TierCode: "platinum",
		TargetRules: []*v1.SlaTargetRule{
			{Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Priority: 1, ResponseTargetSecs: 300, ResolutionTargetSecs: 3600},
		},
		Version: 1,
	}); err != nil {
		return Result{}, err
	}

	// Seed Connectors
	connectors := []*v1.ConnectorBinding{
		{Id: id.DemoConnectorFjordBankPromID, TenantId: tFjord, ConnectorType: "observability.prometheus-alertmanager", Name: "Prometheus & Alertmanager (prod-payments)", MaxSourcePrio: 80, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "edge-secret://prom-prod-payments", InboundHmacRef: "openbao://tenants/" + tFjord + "/hmac-prom", ConfigPayloadJson: `{"url":"https://prom.internal.fjordbank.no"}`, Enabled: true, Version: 1},
		{Id: id.DemoConnectorFjordBankArgoID, TenantId: tFjord, ConnectorType: "gitops.argocd", Name: "ArgoCD Production Mesh", MaxSourcePrio: 95, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "edge-secret://argocd-prod-mesh", ConfigPayloadJson: `{"url":"https://argocd.internal.fjordbank.no","server":"https://argocd.internal.fjordbank.no","grpc_web":true}`, Enabled: true, Version: 1},
		{Id: id.DemoConnectorBergenEdgeArgoID, TenantId: tBergen, ConnectorType: "observability.cloudevents", Name: "CloudEvents v1.0 SCADA Gateway", MaxSourcePrio: 80, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-bergen-hydro1", SecretRefUri: "edge-secret://scada-cloudevents", ConfigPayloadJson: `{"specversion":"1.0"}`, Enabled: true, Version: 1},
	}
	for _, cb := range connectors {
		sess := adminSess
		sess.WriteTenantID = cb.TenantId
		if err := store.CreateConnectorBinding(ctx, sess, cb); err != nil {
			if errors.Is(err, postgres.ErrBindingExists) {
				if _, lookupErr := store.GetConnectorBinding(ctx, sess, cb.TenantId, cb.Id); lookupErr == nil {
					continue
				}
			}
			return Result{}, err
		}
	}

	// Seed SID Topology Assertions (persisting to `graph_assertions` + `graph_snapshots` + `wal_relay_events`!)
	now := time.Now().UTC()
	seedAssertions := []graph.Assertion{
		{TenantID: rootTenantID, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "sid:resource:shared:eu-north-envoy-mesh", SubjectSubtype: "EnvoyGatewayCluster", SourceConnector: "argocd", SourcePriority: 90, Now: now, Attributes: map[string]any{"display_name": "EU-North Shared Envoy Gateway", "environment": "production"}},
		{TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "party", SubjectURI: "sid:party:fjordbank-retail", SubjectSubtype: "OrganizationDivision", SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", Now: now, Attributes: map[string]any{"display_name": "FjordBank Retail Banking", "is_vip": true}},
		{TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "agreement", SubjectURI: "sid:agreement:sla-platinum-24x7", SubjectSubtype: "SlaAgreement", SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", Now: now, Attributes: map[string]any{"display_name": "Platinum 24x7 Banking SLA", "tier_code": "platinum"}},
		{TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", SubjectSubtype: "PaymentProcessingCFS", SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", Now: now, Attributes: map[string]any{"display_name": "Vipps & SEPA Instant Checkout", "environment": "production", "business_criticality": "mission_critical", "require_client_prod_cosign": true}},
		{TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", SubjectSubtype: "MicroserviceMeshRFS", SourceConnector: "argocd", SourcePriority: 90, Now: now, Attributes: map[string]any{"display_name": "Payment Gateway RFS", "environment": "production"}},
		{TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", SubjectSubtype: "KubernetesDeployment", SourceConnector: "argocd", SourcePriority: 90, Now: now, Attributes: map[string]any{"display_name": "deploy/checkout-api", "environment": "production"}},
		{TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "change_event", SubjectURI: "sid:change:argocd:sync-a81f2c9", SubjectSubtype: "ArgoCdSync", SourceConnector: "argocd", SourcePriority: 95, Now: now.Add(-7 * time.Minute), Attributes: map[string]any{"display_name": "ArgoCD Sync #a81f2c9", "external_ref": "a81f2c9", "repo_url": "https://github.com/fjordbank/payments-gitops", "rollback_ref": "7f3d901"}},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "party", SubjectURI: "sid:party:fjordbank-retail", Predicate: "SUBSCRIBES_TO", ObjectLayer: "customer_facing_service", ObjectURI: "sid:cfs:fjordbank:instant-payments", SourceConnector: "human-attestation", FreshnessPolicy: "human_attested", Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", Predicate: "GOVERNED_BY", ObjectLayer: "agreement", ObjectURI: "sid:agreement:sla-platinum-24x7", SourceConnector: "human-attestation", FreshnessPolicy: "human_attested", Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", Predicate: "REALIZED_BY", ObjectLayer: "resource_facing_service", ObjectURI: "sid:rfs:fjordbank:payment-gateway", SourceConnector: "argocd", Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", SourceConnector: "argocd", Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", Predicate: "DEPENDS_ON", ObjectTenantID: rootTenantID, ObjectLayer: "resource", ObjectURI: "sid:resource:shared:eu-north-envoy-mesh", SourceConnector: "argocd", Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: "sid:change:argocd:sync-a81f2c9", Predicate: "MODIFIED", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", SourceConnector: "argocd", Now: now.Add(-7 * time.Minute)},
	}
	for _, a := range seedAssertions {
		sess := adminSess
		sess.WriteTenantID = a.TenantID
		if err := store.UpsertGraphAssertion(ctx, sess, a); err != nil {
			return Result{}, err
		}
	}

	// Seed Demo WorkItems + Chain-Bound OpenBao-HMAC JCS Audit Entries + WAL Outbox Deltas
	demoWorkItems := []*v1.WorkItem{
		{
			Id: id.DemoWorkItemFjordBank1042ID, TenantId: tFjord, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			DisplayKey: "FB-INC-1042", Title: "Checkout API HTTP 5xx Surge (38.4%): PG Connection Pool Exhausted",
			DescriptionTokenizedMd: "Prometheus alert HighErrorRate5xx fired in prod-payments 7m after ArgoCD sync a81f2c9.",
			LifecycleState:         "IN_PROGRESS", Severity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL, Priority: 1,
			Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER, RequesterPseudonymId: id.DemoActorHenrikID,
			AssignedTeamId: id.DemoTeamSrePaymentsID, AssigneePseudonymId: id.DemoActorAstridID,
			PrimaryResourceUri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", ImpactedCfsUris: []string{"sid:cfs:fjordbank:instant-payments"},
			BlueprintId: id.DemoBlueprintArgoCdRollbackID, SlaPolicyId: id.DemoSlaPolicyPlatinumID, Version: 2,
		},
		{
			Id: id.DemoWorkItemOsloOrder2018ID, TenantId: tOslo, Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
			DisplayKey: "OL-ORD-2018", Title: "Provision Staging Namespace & Telemetry Role for Route-Optimizer v3",
			LifecycleState: "IN_PROGRESS", Severity: v1.SeverityLevel_SEVERITY_LEVEL_MINOR, Priority: 3,
			Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER, RequesterPseudonymId: id.DemoActorMajaID,
			AssignedTeamId: id.DemoTeamPlatformK8sID, BlueprintId: id.DemoBlueprintK8sNamespaceID, Version: 1,
		},
		{
			Id: id.DemoWorkItemBergen3009ID, TenantId: tBergen, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			DisplayKey: "BE-INC-3009", Title: "Staging SCADA Telemetry Buffer Consumer Lag > 15s",
			LifecycleState: "RESOLVED", Severity: v1.SeverityLevel_SEVERITY_LEVEL_WARNING, Priority: 3,
			Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, RequesterPseudonymId: adminID, Version: 2,
		},
		{
			Id: id.DemoWorkItemNordicSec881ID, TenantId: tDefense, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			DisplayKey: "ND-SEC-881", Title: "Sovereign WireGuard Tunnel Keepalive Jitter on wireguard-gw-01",
			LifecycleState: "OPEN", Severity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR, Priority: 1,
			Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, RequesterPseudonymId: adminID,
			AssignedTeamId: id.DemoTeamSreSovereignID, Version: 1,
		},
	}
	for _, wi := range demoWorkItems {
		sess := adminSess
		sess.WriteTenantID = wi.TenantId
		pins := make(blueprint.Pins)
		if wi.BlueprintId != "" {
			bp, err := store.GetBlueprint(ctx, sess, wi.BlueprintId)
			if err != nil {
				return Result{}, fmt.Errorf("load seed blueprint: %w", err)
			}
			pins[bp.Id] = blueprint.Capture(bp, nil)
		}
		if _, _, err := store.CreateWorkItemAtomic(ctx, sess, postgres.CreateWorkItemAtomicInput{WorkItem: wi, Pins: pins, EmitWAL: true, AuditIn: &postgres.AuditAppendInput{
			TenantID:         wi.TenantId,
			ActorPseudonymID: adminID,
			ActorKind:        "human",
			Action:           "work_item.seeded",
			TargetURI:        "openmsp://work_item/" + wi.DisplayKey,
			ForensicPayload:  map[string]any{"display_key": wi.DisplayKey, "state": wi.LifecycleState},
		}}); err != nil {
			return Result{}, err
		}
	}

	if _, _, err := store.IngestAlarm(ctx, fjordSess, &v1.Alarm{
		Id:                       id.DemoAlarm9001ID,
		TenantId:                 tFjord,
		SourceConnectorBindingId: id.DemoConnectorFjordBankPromID,
		ExternalAlarmId:          "prom-alert-9001",
		DedupFingerprint:         "HighErrorRate5xx|sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
		AlarmType:                "qualityOfServiceAlarm",
		PerceivedSeverity:        v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		AlarmState:               v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		AckState:                 v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED,
		ProbableCause:            "connectionPoolExhausted",
		SpecificProblem:          "HTTP 5xx error rate 38.4% (>2.0% SLO) on checkout-api following ArgoCD sync a81f2c9",
		IsRootCause:              true,
		AffectedResourceUri:      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
		WorkItemId:               id.DemoWorkItemFjordBank1042ID,
	}, []byte(`{"alertname":"HighErrorRate5xx"}`), nil); err != nil {
		return Result{}, err
	}

	// Seed SpiceDB Relationships (Notice Nordic Defense has NO `provider_global_access_enabled` and NO `active_agent`!)
	defenseAdminID := id.DeterministicV5("actor:defense-ciso")
	cfsPaymentsObj := authz.SafeObjectID("cfs:"+tFjord, "sid:cfs:fjordbank:instant-payments")
	seedRels := []authz.Relationship{
		{ResourceType: authz.TypeProviderOrg, ResourceID: provID, Relation: "global_triage_operator", SubjectType: authz.TypeUser, SubjectID: id.DemoActorErikID},
		{ResourceType: authz.TypeProviderOrg, ResourceID: provID, Relation: "compliance_auditor", SubjectType: authz.TypeUser, SubjectID: id.DemoActorAuditorID},

		{ResourceType: authz.TypeTenantOrg, ResourceID: tFjord, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tFjord, Relation: "provider_global_access_enabled", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tFjord, Relation: "client_approver", SubjectType: authz.TypeUser, SubjectID: id.DemoActorHenrikID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tFjord, Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},

		{ResourceType: authz.TypeCustomerFacingService, ResourceID: cfsPaymentsObj, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tFjord},
		{ResourceType: authz.TypeCustomerFacingService, ResourceID: cfsPaymentsObj, Relation: "service_owner", SubjectType: authz.TypeUser, SubjectID: id.DemoActorHenrikID},

		{ResourceType: authz.TypeTenantOrg, ResourceID: tOslo, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tOslo, Relation: "provider_global_access_enabled", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tOslo, Relation: "client_requester", SubjectType: authz.TypeUser, SubjectID: id.DemoActorMajaID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tOslo, Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},

		{ResourceType: authz.TypeTenantOrg, ResourceID: tBergen, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tBergen, Relation: "provider_global_access_enabled", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tBergen, Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},

		// Nordic Defense: Customer Lockbox / JIT-only (NO provider_global_access_enabled, NO active_agent!)
		{ResourceType: authz.TypeTenantOrg, ResourceID: tDefense, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tDefense, Relation: "eligible_jit_operator", SubjectType: authz.TypeUser, SubjectID: id.DemoActorAstridID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tDefense, Relation: "eligible_jit_operator", SubjectType: authz.TypeUser, SubjectID: id.DemoActorErikID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tDefense, Relation: "client_admin", SubjectType: authz.TypeUser, SubjectID: defenseAdminID},

		// Demo WorkItem object-level ReBAC tuples (requester & tenant anchors)
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemFjordBank1042ID, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tFjord},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemFjordBank1042ID, Relation: "requester", SubjectType: authz.TypeUser, SubjectID: id.DemoActorHenrikID},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemOsloOrder2018ID, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tOslo},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemOsloOrder2018ID, Relation: "requester", SubjectType: authz.TypeUser, SubjectID: id.DemoActorMajaID},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemBergen3009ID, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tBergen},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemBergen3009ID, Relation: "requester", SubjectType: authz.TypeUser, SubjectID: adminID},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemNordicSec881ID, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tDefense},
		{ResourceType: authz.TypeWorkItem, ResourceID: id.DemoWorkItemNordicSec881ID, Relation: "requester", SubjectType: authz.TypeUser, SubjectID: adminID},
	}
	for _, cb := range connectors {
		seedRels = append(seedRels, authz.Relationship{
			ResourceType: authz.TypeConnectorBinding,
			ResourceID:   cb.Id,
			Relation:     "tenant",
			SubjectType:  authz.TypeTenantOrg,
			SubjectID:    cb.TenantId,
		})
		if cb.Enabled {
			seedRels = append(seedRels, authz.Relationship{
				ResourceType: authz.TypeConnectorBinding,
				ResourceID:   cb.Id,
				Relation:     "authorized_agent",
				SubjectType:  authz.TypeAgentPrincipal,
				SubjectID:    id.DemoActorAgentID,
			})
		}
	}
	zed, err := spice.UpsertRelationships(ctx, seedRels)
	if err != nil {
		return Result{}, err
	}

	return Result{
		StoreEpochID:      demoEpoch,
		ProviderID:        provID,
		RootInfraTenantID: rootTenantID,
		OIDCWebClientID:   zitadelRes.WebClientID,
		ZitadelProjectID:  zitadelRes.ProjectID,
		SeededTenants:     len(allTenants),
		LatestZedToken:    zed,
	}, nil
}

func firstOrDefault(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
