package drivers

import (
	"math"
	"strings"
	"testing"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestFromEnvBareSingleBinaryDevDefaultsToInMemory(t *testing.T) {
	cfg, err := FromEnv(mapEnv(nil))
	if err != nil {
		t.Fatalf("FromEnv(empty): %v", err)
	}
	if cfg.Profile != "k3d-dev" ||
		cfg.Storage != StorageMemory ||
		cfg.Stream != StreamMemory ||
		cfg.Authz != AuthzEmbedded ||
		cfg.KMS != KMSLocal ||
		cfg.Graph != GraphMemory ||
		cfg.S3ObjectStoreDriver != "memory" {
		t.Fatalf("expected bare k3d-dev defaults to memory/embedded/local, got %+v", cfg)
	}
	if !cfg.EdgeEnabled || !cfg.K8sConnectorEnabled || cfg.OPAMode != "embedded" || cfg.OTelSamplingRatio != 1.0 || cfg.EmbeddingDimensions != 1024 {
		t.Fatalf("unexpected default runtime switches: edge=%v k8s=%v opa=%q ratio=%v dims=%d",
			cfg.EdgeEnabled, cfg.K8sConnectorEnabled, cfg.OPAMode, cfg.OTelSamplingRatio, cfg.EmbeddingDimensions)
	}
}

func TestValidateZeroValueStructBackwardCompatibility(t *testing.T) {
	cfg := Config{
		Profile: "k3d-dev",
		Storage: StorageMemory,
		Stream:  StreamMemory,
		Authz:   AuthzEmbedded,
		KMS:     KMSLocal,
		Graph:   GraphMemory,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected zero-value k3d-dev struct literal to pass Validate(), got %v", err)
	}
}

func TestFromEnvProductionHAFailsClosedOnAnyInMemoryDriverOrInsecureTransport(t *testing.T) {
	baseProd := func() map[string]string {
		return map[string]string{
			"OPENMSP_PROFILE":              "production-ha",
			"OPENMSP_PG_DSN":               "postgres://openmsp_app:secret@openmsp-pgbouncer:5432/openmsp?sslmode=require",
			"OPENMSP_PG_REPLICATION_DSN":   "postgres://openmsp_wal_replicator:walsecret@openmsp-pg-core-rw:5432/openmsp?replication=database&sslmode=require",
			"OPENMSP_NATS_URL":             "tls://openmsp-nats-0:4222,tls://openmsp-nats-1:4222,tls://openmsp-nats-2:4222",
			"OPENMSP_NATS_TOKEN":           "prod-nats-auth-token",
			"OPENMSP_SPICEDB_ADDR":         "openmsp-spicedb:50051",
			"OPENMSP_SPICEDB_PSK":          "prod-spicedb-psk-0123456789",
			"OPENMSP_OPENBAO_ADDR":         "https://openmsp-openbao:8200",
			"OPENMSP_OPENBAO_TOKEN":        "s.prod-openbao-token",
			"OPENMSP_NEO4J_URIS":           "bolt+s://openmsp-neo4j-0:7687,bolt+s://openmsp-neo4j-1:7687",
			"OPENMSP_NEO4J_PASSWORD":       "prod-neo4j-pass",
			"OPENMSP_S3_INTERNAL_ENDPOINT": "https://s3-internal.acme.internal",
			"OPENMSP_S3_PUBLIC_ENDPOINT":   "https://s3.openmsp.example.com",
			"OPENMSP_S3_ACCESS_KEY":        "openmsp-s3-access",
			"OPENMSP_S3_SECRET_KEY":        "prod-s3-secret-key-0123456789",
		}
	}

	cfg, err := FromEnv(mapEnv(baseProd()))
	if err != nil {
		t.Fatalf("expected valid production-ha config to pass, got %v", err)
	}
	if cfg.Storage != StoragePostgres || cfg.Stream != StreamNATS || cfg.Authz != AuthzSpiceDB || cfg.KMS != KMSOpenBao || cfg.Graph != GraphNeo4j || cfg.S3ObjectStoreDriver != "s3" {
		t.Fatalf("unexpected production-ha driver resolution: %+v", cfg)
	}

	forbiddenOverrides := []struct {
		key string
		val string
	}{
		{"OPENMSP_STORAGE_DRIVER", "memory"},
		{"OPENMSP_STREAM_DRIVER", "memory"},
		{"OPENMSP_AUTHZ_DRIVER", "embedded"},
		{"OPENMSP_KMS_DRIVER", "local"},
		{"OPENMSP_GRAPH_DRIVER", "memory"},
		{"OPENMSP_SPICEDB_INSECURE", "true"},
		{"OPENMSP_OPENBAO_ADDR", "http://openmsp-openbao:8200"},
		{"OPENMSP_NATS_URL", "nats://openmsp-nats-0:4222"},
		{"OPENMSP_NATS_TOKEN", ""},
		{"OPENMSP_NEO4J_URIS", "bolt://openmsp-neo4j-0:7687"},
		{"OPENMSP_PG_DSN", "postgres://openmsp_app:secret@openmsp-pgbouncer:5432/openmsp?sslmode=disable"},
		{"OPENMSP_PG_REPLICATION_DSN", ""},
		{"OPENMSP_OBJECT_STORE_DRIVER", "memory"},
		{"OPENMSP_S3_INTERNAL_ENDPOINT", ""},
		{"OPENMSP_S3_INTERNAL_ENDPOINT", "http://s3-external.acme.internal:8333"},
		{"OPENMSP_S3_PUBLIC_ENDPOINT", "http://s3.openmsp.example.com"},
		{"OPENMSP_S3_SECRET_KEY", "dev-seaweed-s3-change-in-prod"},
		{"OPENMSP_PG_PLATFORM_DSN", "postgres://openmsp_platform:secret@openmsp-pg-platform-rw:5432/openmsp_core?sslmode=disable"},
	}
	for _, tc := range forbiddenOverrides {
		env := baseProd()
		env[tc.key] = tc.val
		if _, err := FromEnv(mapEnv(env)); err == nil {
			t.Fatalf("expected production-ha to fail closed when %s=%q", tc.key, tc.val)
		}
	}

	// Verify in-cluster openmsp-seaweedfs http:// is permitted only when internalTLS CA is unset
	inClusterEnv := baseProd()
	inClusterEnv["OPENMSP_S3_INTERNAL_ENDPOINT"] = "http://openmsp-seaweedfs:8333"
	if _, err := FromEnv(mapEnv(inClusterEnv)); err != nil {
		t.Fatalf("expected in-cluster SeaweedFS without internalTLS CA to pass, got %v", err)
	}
	inClusterEnv["OPENMSP_INTERNAL_TLS_CA_FILE"] = "/etc/openmsp/tls/ca.crt"
	if _, err := FromEnv(mapEnv(inClusterEnv)); err == nil {
		t.Fatal("expected plaintext http:// openmsp-seaweedfs to fail closed when internalTLS CA is active")
	}
}

func TestFromEnvResolvesBootstrapAliasesAndPlatformDSN(t *testing.T) {
	// D02: Production bootstrap-job supplies OPENMSP_PG_CORE_HOST & OPENMSP_PG_APP_PASSWORD
	// (even without OPENMSP_PG_HOST or OPENMSP_PG_PASSWORD) plus OPENMSP_PG_PLATFORM_* (D23).
	env := map[string]string{
		"OPENMSP_PROFILE":               "production-ha",
		"OPENMSP_PG_CORE_HOST":          "openmsp-pg-core-rw",
		"OPENMSP_PG_DATABASE":           "openmsp_core",
		"OPENMSP_PG_APP_PASSWORD":       "app-secret-123",
		"OPENMSP_PG_SUPER_PASSWORD":     "super-secret-123",
		"OPENMSP_PG_WAL_PASSWORD":       "wal-secret-123",
		"OPENMSP_PG_PLATFORM_HOST":      "openmsp-pg-platform-rw",
		"OPENMSP_PG_PLATFORM_DATABASE":  "openmsp_core",
		"OPENMSP_PG_PLATFORM_USER":      "openmsp_platform",
		"OPENMSP_PG_PLATFORM_PASSWORD":  "plat-secret-123",
		"OPENMSP_NATS_URL":              "tls://openmsp-nats:4222",
		"OPENMSP_NATS_TOKEN":            "prod-nats-token",
		"OPENMSP_SPICEDB_ADDR":          "openmsp-spicedb:50051",
		"OPENMSP_SPICEDB_PSK":           "prod-spicedb-psk",
		"OPENMSP_OPENBAO_ADDR":          "https://openmsp-openbao:8200",
		"OPENMSP_OPENBAO_TOKEN":         "s.prod-token",
		"OPENMSP_NEO4J_HEADLESS_SVC":    "openmsp-neo4j-projector",
		"OPENMSP_NEO4J_PROJECTOR_COUNT": "2",
		"OPENMSP_NEO4J_PASSWORD":        "prod-neo4j-pass",
		"OPENMSP_S3_INTERNAL_ENDPOINT":  "https://openmsp-seaweedfs:8334",
		"OPENMSP_S3_PUBLIC_ENDPOINT":    "https://s3.openmsp.local",
		"OPENMSP_S3_ACCESS_KEY":         "s3-access",
		"OPENMSP_S3_SECRET_KEY":         "prod-s3-secret-key",
	}

	cfg, err := FromEnv(mapEnv(env))
	if err != nil {
		t.Fatalf("expected production-ha bootstrap env with OPENMSP_PG_CORE_HOST/APP_PASSWORD aliases to pass, got %v", err)
	}
	if !strings.Contains(cfg.PostgresAppDSN, "openmsp_app:app-secret-123@openmsp-pg-core-rw:5432/openmsp_core") {
		t.Fatalf("unexpected resolved PostgresAppDSN: %q", cfg.PostgresAppDSN)
	}
	if !strings.Contains(cfg.PostgresBootstrapDSN, "postgres:super-secret-123@openmsp-pg-core-rw:5432/openmsp_core") {
		t.Fatalf("unexpected resolved PostgresBootstrapDSN: %q", cfg.PostgresBootstrapDSN)
	}
	if !strings.Contains(cfg.PostgresPlatformDSN, "openmsp_platform:plat-secret-123@openmsp-pg-platform-rw:5432/openmsp_core") {
		t.Fatalf("unexpected resolved PostgresPlatformDSN: %q", cfg.PostgresPlatformDSN)
	}
	if !strings.Contains(cfg.PostgresPlatformDSN, "sslmode=require") {
		t.Fatalf("expected sslmode=require on production PostgresPlatformDSN, got %q", cfg.PostgresPlatformDSN)
	}

	// Verify superuser override on platform Postgres takes precedence when configured
	env["OPENMSP_PG_PLATFORM_SUPER_USER"] = "postgres"
	env["OPENMSP_PG_PLATFORM_SUPER_PASSWORD"] = "plat-super-456"
	cfgSuper, err := FromEnv(mapEnv(env))
	if err != nil {
		t.Fatalf("FromEnv with platform superuser: %v", err)
	}
	if !strings.Contains(cfgSuper.PostgresPlatformDSN, "postgres:plat-super-456@openmsp-pg-platform-rw:5432/openmsp_core") {
		t.Fatalf("expected platform superuser DSN, got %q", cfgSuper.PostgresPlatformDSN)
	}
}

func TestFromEnvS3MaxAttachmentBytesValidation(t *testing.T) {
	cfg, err := FromEnv(mapEnv(map[string]string{
		"OPENMSP_S3_MAX_ATTACHMENT_BYTES": "26214400",
	}))
	if err != nil {
		t.Fatalf("expected valid integer attachment limit to pass, got %v", err)
	}
	if cfg.S3MaxAttachmentBytes != 26214400 {
		t.Fatalf("expected 26214400, got %d", cfg.S3MaxAttachmentBytes)
	}

	for _, bad := range []string{"2.62144e+07", "2.62144E+07", "0", "-100", "+26214400", "25Mi", "not-a-number"} {
		if _, err := FromEnv(mapEnv(map[string]string{"OPENMSP_S3_MAX_ATTACHMENT_BYTES": bad})); err == nil {
			t.Fatalf("expected OPENMSP_S3_MAX_ATTACHMENT_BYTES=%q to be rejected", bad)
		}
	}
}

func TestFromEnvRuntimeFeatureTelemetryOPAAndEmbeddingValidation(t *testing.T) {
	// Valid toggles
	cfg, err := FromEnv(mapEnv(map[string]string{
		"OPENMSP_EDGE_ENABLED":          "false",
		"OPENMSP_OTEL_SAMPLING_RATIO":   "0.25",
		"OPENMSP_K8S_CONNECTOR_ENABLED": "false",
		"OPENMSP_OPA_MODE":              "embedded",
		"OPENMSP_EMBEDDING_DIMENSIONS":  "1024",
	}))
	if err != nil {
		t.Fatalf("FromEnv valid toggles: %v", err)
	}
	if cfg.EdgeEnabled || cfg.K8sConnectorEnabled || cfg.OTelSamplingRatio != 0.25 || cfg.OPAMode != "embedded" || cfg.EmbeddingDimensions != 1024 {
		t.Fatalf("unexpected parsed switches: %+v", cfg)
	}

	// Boundary sampling ratios: 0 and 1
	for _, raw := range []string{"0", "0.0", "1", "1.0"} {
		if _, err := FromEnv(mapEnv(map[string]string{"OPENMSP_OTEL_SAMPLING_RATIO": raw})); err != nil {
			t.Fatalf("expected OPENMSP_OTEL_SAMPLING_RATIO=%q to pass, got %v", raw, err)
		}
	}

	// Alias OPENMSP_EMBEDDING_DIMS
	cfgAlias, err := FromEnv(mapEnv(map[string]string{"OPENMSP_EMBEDDING_DIMS": "1024"}))
	if err != nil || cfgAlias.EmbeddingDimensions != 1024 {
		t.Fatalf("expected OPENMSP_EMBEDDING_DIMS=1024 to pass, got dims=%d err=%v", cfgAlias.EmbeddingDimensions, err)
	}

	// Invalid cases MUST fail closed
	badCases := []struct {
		key string
		val string
	}{
		{"OPENMSP_EDGE_ENABLED", "sometimes"},
		{"OPENMSP_K8S_CONNECTOR_ENABLED", "nope"},
		{"OPENMSP_OTEL_SAMPLING_RATIO", "-0.01"},
		{"OPENMSP_OTEL_SAMPLING_RATIO", "1.01"},
		{"OPENMSP_OTEL_SAMPLING_RATIO", "NaN"},
		{"OPENMSP_OTEL_SAMPLING_RATIO", "Inf"},
		{"OPENMSP_OTEL_SAMPLING_RATIO", "-Inf"},
		{"OPENMSP_OTEL_SAMPLING_RATIO", "abc"},
		{"OPENMSP_OPA_MODE", "sidecar"},
		{"OPENMSP_OPA_MODE", "remote"},
		{"OPENMSP_EMBEDDING_DIMENSIONS", "384"},
		{"OPENMSP_EMBEDDING_DIMENSIONS", "768"},
		{"OPENMSP_EMBEDDING_DIMENSIONS", "1536"},
		{"OPENMSP_EMBEDDING_DIMENSIONS", "0"},
		{"OPENMSP_EMBEDDING_DIMENSIONS", "-1024"},
		{"OPENMSP_EMBEDDING_DIMENSIONS", "1.024e+03"},
	}
	for _, tc := range badCases {
		if _, err := FromEnv(mapEnv(map[string]string{tc.key: tc.val})); err == nil {
			t.Fatalf("expected %s=%q to be rejected", tc.key, tc.val)
		}
	}

	// Direct Validate() checks on NaN/Inf/negative ratio and unsupported modes
	directBad := []Config{
		{Profile: "k3d-dev", Storage: StorageMemory, Stream: StreamMemory, Authz: AuthzEmbedded, KMS: KMSLocal, Graph: GraphMemory, OTelSamplingRatio: math.NaN()},
		{Profile: "k3d-dev", Storage: StorageMemory, Stream: StreamMemory, Authz: AuthzEmbedded, KMS: KMSLocal, Graph: GraphMemory, OTelSamplingRatio: math.Inf(1)},
		{Profile: "k3d-dev", Storage: StorageMemory, Stream: StreamMemory, Authz: AuthzEmbedded, KMS: KMSLocal, Graph: GraphMemory, OTelSamplingRatio: -0.1},
		{Profile: "k3d-dev", Storage: StorageMemory, Stream: StreamMemory, Authz: AuthzEmbedded, KMS: KMSLocal, Graph: GraphMemory, OTelSamplingRatio: 1.5},
		{Profile: "k3d-dev", Storage: StorageMemory, Stream: StreamMemory, Authz: AuthzEmbedded, KMS: KMSLocal, Graph: GraphMemory, OPAMode: "sidecar"},
		{Profile: "k3d-dev", Storage: StorageMemory, Stream: StreamMemory, Authz: AuthzEmbedded, KMS: KMSLocal, Graph: GraphMemory, EmbeddingDimensions: 768},
	}
	for i, c := range directBad {
		if err := c.Validate(); err == nil {
			t.Fatalf("expected directBad[%d] to fail Validate()", i)
		}
	}
}

func TestLogicalSlotConfiguration(t *testing.T) {
	for _, name := range []string{"Team", "bad-name", "a b", strings.Repeat("x", 64)} {
		if _, err := FromEnv(mapEnv(map[string]string{"OPENMSP_WAL_REPLICATION_SLOT": name})); err == nil {
			t.Fatalf("expected invalid slot %q", name)
		}
	}
	for key, want := range map[string]string{"": DefaultWALSlot, " team_finance ": "team_finance"} {
		c, err := FromEnv(mapEnv(map[string]string{"OPENMSP_WAL_REPLICATION_SLOT": key}))
		if err != nil || c.WALReplicationSlot != want {
			t.Fatalf("slot %q, want %q, error %v", c.WALReplicationSlot, want, err)
		}
	}
}
