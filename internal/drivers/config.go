package drivers

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type (
	StorageDriver string
	StreamDriver  string
	AuthzDriver   string
	KMSDriver     string
	GraphDriver   string
)

const DefaultWALSlot = "openmsp_jetstream_slot"

var slotIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// ResolveWALSlot is shared by bootstrap, the replication connection and metrics.
func ResolveWALSlot(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return DefaultWALSlot, nil
	}
	if !slotIdentifier.MatchString(name) {
		return "", fmt.Errorf("invalid OPENMSP_WAL_REPLICATION_SLOT %q: expected a lowercase PostgreSQL slot identifier", name)
	}
	return name, nil
}

const (
	StorageMemory   StorageDriver = "memory"
	StoragePostgres StorageDriver = "postgres"

	StreamMemory StreamDriver = "memory"
	StreamNATS   StreamDriver = "nats"

	AuthzEmbedded AuthzDriver = "embedded"
	AuthzSpiceDB  AuthzDriver = "spicedb"

	KMSLocal   KMSDriver = "local"
	KMSOpenBao KMSDriver = "openbao"

	GraphMemory GraphDriver = "memory"
	GraphNeo4j  GraphDriver = "neo4j"
)

// Config holds composable per-subsystem driver selections and backing service endpoints.
// In `production-ha`, `Validate()` fails closed unless all 5 drivers are configured
// for real external backing services (`postgres`, `nats`, `spicedb`, `openbao`, `neo4j`).
type Config struct {
	Profile string

	Storage StorageDriver
	Stream  StreamDriver
	Authz   AuthzDriver
	KMS     KMSDriver
	Graph   GraphDriver

	// PostgreSQL 17 (RLS application pool + direct primary logical replication + bootstrap + platform)
	PostgresAppDSN         string
	PostgresReplicationDSN string
	WALReplicationSlot     string
	PostgresBootstrapDSN   string
	PostgresPlatformDSN    string

	// NATS JetStream (3-node Raft stream + KV leader election)
	NATSURL       string
	NATSToken     string
	NATSCredsFile string

	// SpiceDB Zanzibar ReBAC
	SpiceDBAddr          string
	SpiceDBPresharedKey  string
	SpiceDBInsecure      bool
	SpiceDBTLSCACertFile string

	// OpenBao Transit KMS, Audit HMAC & KV v2 Connector/Webhook Secrets
	OpenBaoAddr          string
	OpenBaoToken         string
	OpenBaoNamespace     string
	OpenBaoTransitMount  string
	OpenBaoKVSecretMount string

	// Shared Application-Layer Internal PKI CA Bundle (`OPENMSP_INTERNAL_TLS_CA_FILE`)
	InternalTLSCACertFile string

	// Active-Standby Neo4j 5.26 Bolt Projectors
	Neo4jBoltURIs          []string
	Neo4jUsername          string
	Neo4jPassword          string
	Neo4jMaxReplicationLag time.Duration

	// Temporal Workflow Orchestration & Out-of-Process 1024d `BAAI/bge-m3` Embeddings (`M3`)
	TemporalAddr        string
	TemporalNamespace   string
	EmbeddingEndpoint   string
	EmbeddingModel      string
	EmbeddingAPIKey     string
	EmbeddingDimensions int

	// Split-Endpoint S3 SigV4 Attachments & Object Lock WORM Store (`M4`)
	S3ObjectStoreDriver  string // "" | "s3" | "memory"
	S3InternalEndpoint   string
	S3PublicEndpoint     string
	S3Region             string
	S3AccessKey          string
	S3SecretKey          string
	S3AttachmentsBucket  string
	S3AuditWORMBucket    string
	S3MaxAttachmentBytes int64

	// Runtime feature, policy, connector, and telemetry switches (`D07`, `D18`)
	EdgeEnabled         bool
	OTelSamplingRatio   float64
	K8sConnectorEnabled bool
	OPAMode             string
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func buildPostgresDSN(host, port, user, password, dbName, sslMode string, extraParams map[string]string) string {
	if host == "" {
		return ""
	}
	if port == "" {
		port = "5432"
	}
	if user == "" {
		user = "openmsp_app"
	}
	if dbName == "" {
		dbName = "openmsp"
	}
	if sslMode == "" {
		sslMode = "disable"
	}
	u := &url.URL{
		Scheme: "postgres",
		Host:   host + ":" + port,
		Path:   "/" + dbName,
	}
	if password != "" {
		u.User = url.UserPassword(user, password)
	} else {
		u.User = url.User(user)
	}
	q := url.Values{}
	q.Set("sslmode", sslMode)
	for k, v := range extraParams {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// FromEnv resolves composable driver settings from environment variables using `getenv`
// (pass `os.Getenv` in production or a map closure in unit tests).
func FromEnv(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	profile := firstNonEmpty(getenv("OPENMSP_PROFILE"), "k3d-dev")
	if profile != "k3d-dev" && profile != "production-ha" {
		return Config{}, fmt.Errorf("invalid OPENMSP_PROFILE %q (must be k3d-dev or production-ha)", profile)
	}
	isProd := profile == "production-ha"

	sslDefault := "disable"
	if isProd {
		sslDefault = "require"
	}
	pgSSL := firstNonEmpty(getenv("OPENMSP_PG_SSLMODE"), sslDefault)
	pgDB := firstNonEmpty(getenv("OPENMSP_PG_DATABASE"), "openmsp")
	pgPort := firstNonEmpty(getenv("OPENMSP_PG_PORT"), "5432")

	pgHost := firstNonEmpty(getenv("OPENMSP_PG_HOST"), getenv("OPENMSP_PG_CORE_HOST"))
	pgAppPass := firstNonEmpty(getenv("OPENMSP_PG_PASSWORD"), getenv("OPENMSP_PG_APP_PASSWORD"))
	pgAppDSN := firstNonEmpty(getenv("OPENMSP_PG_DSN"))
	if pgAppDSN == "" && pgHost != "" {
		pgAppDSN = buildPostgresDSN(
			pgHost,
			pgPort,
			firstNonEmpty(getenv("OPENMSP_PG_ROLE"), "openmsp_app"),
			pgAppPass,
			pgDB,
			pgSSL,
			nil,
		)
	}

	pgReplDSN := firstNonEmpty(getenv("OPENMSP_PG_REPLICATION_DSN"))
	if pgReplDSN == "" {
		replHost := firstNonEmpty(getenv("OPENMSP_PG_REPLICATION_HOST"), getenv("OPENMSP_PG_CORE_HOST"))
		if replHost != "" {
			pgReplDSN = buildPostgresDSN(
				replHost,
				pgPort,
				firstNonEmpty(getenv("OPENMSP_PG_REPLICATION_ROLE"), "openmsp_wal_replicator"),
				firstNonEmpty(getenv("OPENMSP_PG_REPLICATION_PASSWORD"), getenv("OPENMSP_PG_WAL_PASSWORD")),
				pgDB,
				pgSSL,
				map[string]string{"replication": "database"},
			)
		}
	}

	pgBootDSN := firstNonEmpty(getenv("OPENMSP_PG_BOOTSTRAP_DSN"))
	if pgBootDSN == "" {
		bootHost := firstNonEmpty(getenv("OPENMSP_PG_CORE_HOST"))
		if bootHost == "" && (strings.TrimSpace(getenv("OPENMSP_PG_SUPER_PASSWORD")) != "" || strings.TrimSpace(getenv("OPENMSP_PG_SUPER_USER")) != "") {
			bootHost = pgHost
		}
		if bootHost != "" {
			pgBootDSN = buildPostgresDSN(
				bootHost,
				pgPort,
				firstNonEmpty(getenv("OPENMSP_PG_SUPER_USER"), "postgres"),
				getenv("OPENMSP_PG_SUPER_PASSWORD"),
				pgDB,
				pgSSL,
				nil,
			)
		}
	}

	pgPlatformDSN := firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_DSN"))
	if pgPlatformDSN == "" {
		if platHost := firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_HOST")); platHost != "" {
			platPort := firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_PORT"), pgPort, "5432")
			platDB := firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_DATABASE"), "postgres")
			platSSL := firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_SSLMODE"), pgSSL)
			var platUser, platPass string
			if superUser := strings.TrimSpace(getenv("OPENMSP_PG_PLATFORM_SUPER_USER")); superUser != "" {
				platUser = superUser
				platPass = firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_SUPER_PASSWORD"), getenv("OPENMSP_PG_PLATFORM_PASSWORD"))
			} else if superPass := strings.TrimSpace(getenv("OPENMSP_PG_PLATFORM_SUPER_PASSWORD")); superPass != "" {
				platUser = firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_USER"), "postgres")
				platPass = superPass
			} else {
				platUser = firstNonEmpty(getenv("OPENMSP_PG_PLATFORM_USER"), "openmsp_platform")
				platPass = getenv("OPENMSP_PG_PLATFORM_PASSWORD")
			}
			pgPlatformDSN = buildPostgresDSN(platHost, platPort, platUser, platPass, platDB, platSSL, nil)
		}
	}

	natsURL := firstNonEmpty(getenv("OPENMSP_NATS_URL"))
	spiceAddr := firstNonEmpty(getenv("OPENMSP_SPICEDB_ADDR"), getenv("OPENMSP_SPICEDB_ENDPOINT"))
	spicePSK := firstNonEmpty(getenv("OPENMSP_SPICEDB_PSK"), getenv("OPENMSP_SPICEDB_TOKEN"))
	spiceInsecure := !isProd
	if raw := strings.TrimSpace(getenv("OPENMSP_SPICEDB_INSECURE")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPENMSP_SPICEDB_INSECURE %q: %w", raw, err)
		}
		spiceInsecure = parsed
	}

	baoAddr := firstNonEmpty(getenv("OPENMSP_OPENBAO_ADDR"))
	baoToken := firstNonEmpty(getenv("OPENMSP_OPENBAO_TOKEN"))
	baoMount := firstNonEmpty(getenv("OPENMSP_OPENBAO_TRANSIT_MOUNT"), "transit")

	var neo4jURIs []string
	if rawURIs := firstNonEmpty(getenv("OPENMSP_NEO4J_URIS"), getenv("OPENMSP_NEO4J_URI")); rawURIs != "" {
		for _, part := range strings.Split(rawURIs, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				neo4jURIs = append(neo4jURIs, trimmed)
			}
		}
	} else if headless := strings.TrimSpace(getenv("OPENMSP_NEO4J_HEADLESS_SVC")); headless != "" {
		count := 1
		if rawCount := strings.TrimSpace(getenv("OPENMSP_NEO4J_PROJECTOR_COUNT")); rawCount != "" {
			if n, err := strconv.Atoi(rawCount); err == nil && n > 0 {
				count = n
			}
		}
		scheme := "bolt"
		if isProd {
			scheme = "bolt+s"
		}
		for i := 0; i < count; i++ {
			neo4jURIs = append(neo4jURIs, fmt.Sprintf("%s://%s-%d.%s:7687", scheme, headless, i, headless))
		}
	}

	maxLag := 10 * time.Second
	if rawLag := strings.TrimSpace(getenv("OPENMSP_NEO4J_MAX_LAG_DURATION")); rawLag != "" {
		d, err := time.ParseDuration(rawLag)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid OPENMSP_NEO4J_MAX_LAG_DURATION %q", rawLag)
		}
		maxLag = d
	}

	// Resolve driver selections:
	//   1. Explicit OPENMSP_*_DRIVER env var wins.
	//   2. In `production-ha`, unset drivers default to real external drivers.
	//   3. In `k3d-dev`, unset drivers auto-select external driver when its endpoint/DSN is set,
	//      otherwise default to `memory`/`embedded`/`local` for zero-dependency single-binary runs.
	storageDrv := StorageDriver(strings.ToLower(strings.TrimSpace(getenv("OPENMSP_STORAGE_DRIVER"))))
	if storageDrv == "" {
		if isProd || pgAppDSN != "" {
			storageDrv = StoragePostgres
		} else {
			storageDrv = StorageMemory
		}
	}

	streamDrv := StreamDriver(strings.ToLower(strings.TrimSpace(getenv("OPENMSP_STREAM_DRIVER"))))
	if streamDrv == "" {
		if isProd || natsURL != "" {
			streamDrv = StreamNATS
		} else {
			streamDrv = StreamMemory
		}
	}

	authzDrv := AuthzDriver(strings.ToLower(strings.TrimSpace(getenv("OPENMSP_AUTHZ_DRIVER"))))
	if authzDrv == "" {
		if isProd || (spiceAddr != "" && spicePSK != "") {
			authzDrv = AuthzSpiceDB
		} else {
			authzDrv = AuthzEmbedded
		}
	}

	kmsDrv := KMSDriver(strings.ToLower(strings.TrimSpace(getenv("OPENMSP_KMS_DRIVER"))))
	if kmsDrv == "" {
		if isProd || (baoAddr != "" && baoToken != "") {
			kmsDrv = KMSOpenBao
		} else {
			kmsDrv = KMSLocal
		}
	}

	graphDrv := GraphDriver(strings.ToLower(strings.TrimSpace(getenv("OPENMSP_GRAPH_DRIVER"))))
	if graphDrv == "" {
		if isProd || (len(neo4jURIs) > 0 && strings.TrimSpace(getenv("OPENMSP_NEO4J_PASSWORD")) != "") {
			graphDrv = GraphNeo4j
		} else {
			graphDrv = GraphMemory
		}
	}

	internalCA := strings.TrimSpace(getenv("OPENMSP_INTERNAL_TLS_CA_FILE"))

	edgeEnabled := true
	if rawEdge := strings.TrimSpace(getenv("OPENMSP_EDGE_ENABLED")); rawEdge != "" {
		parsed, err := strconv.ParseBool(rawEdge)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPENMSP_EDGE_ENABLED %q: %w", rawEdge, err)
		}
		edgeEnabled = parsed
	}

	otelSamplingRatio := 1.0
	if rawRatio := strings.TrimSpace(getenv("OPENMSP_OTEL_SAMPLING_RATIO")); rawRatio != "" {
		parsed, err := strconv.ParseFloat(rawRatio, 64)
		if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < 0 || parsed > 1 {
			return Config{}, fmt.Errorf("invalid OPENMSP_OTEL_SAMPLING_RATIO %q (must be finite float in [0.0, 1.0])", rawRatio)
		}
		otelSamplingRatio = parsed
	}

	k8sConnectorEnabled := true
	if rawK8s := strings.TrimSpace(getenv("OPENMSP_K8S_CONNECTOR_ENABLED")); rawK8s != "" {
		parsed, err := strconv.ParseBool(rawK8s)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPENMSP_K8S_CONNECTOR_ENABLED %q: %w", rawK8s, err)
		}
		k8sConnectorEnabled = parsed
	}

	opaMode := strings.ToLower(firstNonEmpty(getenv("OPENMSP_OPA_MODE"), "embedded"))

	embeddingDimensions := 1024
	if rawDims := firstNonEmpty(getenv("OPENMSP_EMBEDDING_DIMENSIONS"), getenv("OPENMSP_EMBEDDING_DIMS")); rawDims != "" {
		parsed, err := strconv.Atoi(rawDims)
		if err != nil || parsed <= 0 || strings.HasPrefix(rawDims, "+") {
			return Config{}, fmt.Errorf("invalid OPENMSP_EMBEDDING_DIMENSIONS %q", rawDims)
		}
		embeddingDimensions = parsed
	}

	cfg := Config{
		Profile:                profile,
		Storage:                storageDrv,
		Stream:                 streamDrv,
		Authz:                  authzDrv,
		KMS:                    kmsDrv,
		Graph:                  graphDrv,
		PostgresAppDSN:         pgAppDSN,
		PostgresReplicationDSN: pgReplDSN,
		WALReplicationSlot:     firstNonEmpty(getenv("OPENMSP_WAL_REPLICATION_SLOT"), DefaultWALSlot),
		PostgresBootstrapDSN:   pgBootDSN,
		PostgresPlatformDSN:    pgPlatformDSN,
		NATSURL:                natsURL,
		NATSToken:              strings.TrimSpace(getenv("OPENMSP_NATS_TOKEN")),
		NATSCredsFile:          strings.TrimSpace(getenv("OPENMSP_NATS_CREDS_FILE")),
		SpiceDBAddr:            spiceAddr,
		SpiceDBPresharedKey:    spicePSK,
		SpiceDBInsecure:        spiceInsecure,
		SpiceDBTLSCACertFile:   firstNonEmpty(getenv("OPENMSP_SPICEDB_TLS_CA_FILE"), internalCA),
		OpenBaoAddr:            baoAddr,
		OpenBaoToken:           baoToken,
		OpenBaoNamespace:       strings.TrimSpace(getenv("OPENMSP_OPENBAO_NAMESPACE")),
		OpenBaoTransitMount:    baoMount,
		OpenBaoKVSecretMount:   firstNonEmpty(getenv("OPENMSP_OPENBAO_KV_MOUNT"), "secret"),
		InternalTLSCACertFile:  internalCA,
		Neo4jBoltURIs:          neo4jURIs,
		Neo4jUsername:          firstNonEmpty(getenv("OPENMSP_NEO4J_USER"), "neo4j"),
		Neo4jPassword:          getenv("OPENMSP_NEO4J_PASSWORD"),
		Neo4jMaxReplicationLag: maxLag,
		TemporalAddr:           firstNonEmpty(getenv("OPENMSP_TEMPORAL_ADDR"), getenv("TEMPORAL_ADDRESS")),
		TemporalNamespace:      firstNonEmpty(getenv("OPENMSP_TEMPORAL_NAMESPACE"), getenv("TEMPORAL_NAMESPACE"), "default"),
		EmbeddingEndpoint:      strings.TrimSpace(getenv("OPENMSP_EMBEDDING_ENDPOINT")),
		EmbeddingModel:         firstNonEmpty(getenv("OPENMSP_EMBEDDING_MODEL"), "BAAI/bge-m3"),
		EmbeddingAPIKey:        strings.TrimSpace(getenv("OPENMSP_EMBEDDING_API_KEY")),
		EmbeddingDimensions:    embeddingDimensions,
		S3ObjectStoreDriver:    strings.ToLower(strings.TrimSpace(getenv("OPENMSP_OBJECT_STORE_DRIVER"))),
		S3InternalEndpoint:     firstNonEmpty(getenv("OPENMSP_S3_INTERNAL_ENDPOINT"), getenv("OPENMSP_S3_ENDPOINT")),
		S3PublicEndpoint:       firstNonEmpty(getenv("OPENMSP_S3_PUBLIC_ENDPOINT"), getenv("OPENMSP_S3_EXTERNAL_ENDPOINT")),
		S3Region:               firstNonEmpty(getenv("OPENMSP_S3_REGION"), "us-east-1"),
		S3AccessKey:            strings.TrimSpace(getenv("OPENMSP_S3_ACCESS_KEY")),
		S3SecretKey:            strings.TrimSpace(getenv("OPENMSP_S3_SECRET_KEY")),
		S3AttachmentsBucket:    firstNonEmpty(getenv("OPENMSP_S3_ATTACHMENTS_BUCKET"), "openmsp-attachments"),
		S3AuditWORMBucket:      firstNonEmpty(getenv("OPENMSP_S3_AUDIT_WORM_BUCKET"), "openmsp-audit-worm"),
		EdgeEnabled:            edgeEnabled,
		OTelSamplingRatio:      otelSamplingRatio,
		K8sConnectorEnabled:    k8sConnectorEnabled,
		OPAMode:                opaMode,
	}
	if cfg.S3ObjectStoreDriver == "" {
		if isProd || strings.TrimSpace(cfg.S3InternalEndpoint) != "" {
			cfg.S3ObjectStoreDriver = "s3"
		} else {
			cfg.S3ObjectStoreDriver = "memory"
		}
	}
	if rawMax := strings.TrimSpace(getenv("OPENMSP_S3_MAX_ATTACHMENT_BYTES")); rawMax != "" {
		parsedMax, pErr := strconv.ParseInt(rawMax, 10, 64)
		if pErr != nil || parsedMax <= 0 || strings.HasPrefix(rawMax, "+") {
			return Config{}, fmt.Errorf("invalid OPENMSP_S3_MAX_ATTACHMENT_BYTES %q", rawMax)
		}
		cfg.S3MaxAttachmentBytes = parsedMax
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces valid driver enums, fail-closed `production-ha` external-service mandates,
// and mandatory connection parameters for every enabled external driver.
func (c Config) Validate() error {
	if _, err := ResolveWALSlot(c.WALReplicationSlot); err != nil {
		return err
	}
	if c.Profile != "k3d-dev" && c.Profile != "production-ha" {
		return fmt.Errorf("drivers: invalid profile %q", c.Profile)
	}
	isProd := c.Profile == "production-ha"

	if math.IsNaN(c.OTelSamplingRatio) || math.IsInf(c.OTelSamplingRatio, 0) || c.OTelSamplingRatio < 0 || c.OTelSamplingRatio > 1 {
		return fmt.Errorf("drivers: invalid OPENMSP_OTEL_SAMPLING_RATIO %v (must be in [0.0, 1.0])", c.OTelSamplingRatio)
	}

	opaMode := strings.ToLower(strings.TrimSpace(c.OPAMode))
	if opaMode != "" && opaMode != "embedded" {
		return fmt.Errorf("drivers: unsupported OPENMSP_OPA_MODE %q (only \"embedded\" is supported)", c.OPAMode)
	}

	if c.EmbeddingDimensions != 0 && c.EmbeddingDimensions != 1024 {
		return fmt.Errorf("drivers: unsupported OPENMSP_EMBEDDING_DIMENSIONS %d (pgvector knowledge_entries.embedding schema requires 1024)", c.EmbeddingDimensions)
	}

	if c.S3MaxAttachmentBytes < 0 {
		return fmt.Errorf("drivers: invalid OPENMSP_S3_MAX_ATTACHMENT_BYTES %d (must be positive)", c.S3MaxAttachmentBytes)
	}

	switch c.Storage {
	case StorageMemory:
		if isProd {
			return errors.New("drivers: OPENMSP_STORAGE_DRIVER=memory is forbidden in production-ha (must be postgres)")
		}
	case StoragePostgres:
		if strings.TrimSpace(c.PostgresAppDSN) == "" {
			return errors.New("drivers: OPENMSP_PG_DSN (or OPENMSP_PG_HOST) is required when storage driver is postgres")
		}
		if isProd && strings.Contains(strings.ToLower(c.PostgresAppDSN), "sslmode=disable") {
			return errors.New("drivers: sslmode=disable on OPENMSP_PG_DSN is forbidden in production-ha")
		}
	default:
		return fmt.Errorf("drivers: unsupported OPENMSP_STORAGE_DRIVER %q", c.Storage)
	}

	if isProd && strings.TrimSpace(c.PostgresPlatformDSN) != "" && strings.Contains(strings.ToLower(c.PostgresPlatformDSN), "sslmode=disable") {
		return errors.New("drivers: sslmode=disable on OPENMSP_PG_PLATFORM_DSN is forbidden in production-ha")
	}

	switch c.Stream {
	case StreamMemory:
		if isProd {
			return errors.New("drivers: OPENMSP_STREAM_DRIVER=memory is forbidden in production-ha (must be nats)")
		}
	case StreamNATS:
		if strings.TrimSpace(c.NATSURL) == "" {
			return errors.New("drivers: OPENMSP_NATS_URL is required when stream driver is nats")
		}
		if isProd {
			for _, seg := range strings.Split(c.NATSURL, ",") {
				trimmed := strings.ToLower(strings.TrimSpace(seg))
				if trimmed == "" {
					continue
				}
				if !strings.HasPrefix(trimmed, "tls://") {
					return fmt.Errorf("drivers: plaintext OPENMSP_NATS_URL segment %q is forbidden in production-ha (use tls://)", seg)
				}
			}
			if strings.TrimSpace(c.NATSToken) == "" && strings.TrimSpace(c.NATSCredsFile) == "" {
				return errors.New("drivers: OPENMSP_NATS_TOKEN or OPENMSP_NATS_CREDS_FILE is mandatory in production-ha")
			}
		}
	default:
		return fmt.Errorf("drivers: unsupported OPENMSP_STREAM_DRIVER %q", c.Stream)
	}

	switch c.Authz {
	case AuthzEmbedded:
		if isProd {
			return errors.New("drivers: OPENMSP_AUTHZ_DRIVER=embedded is forbidden in production-ha (must be spicedb)")
		}
	case AuthzSpiceDB:
		if strings.TrimSpace(c.SpiceDBAddr) == "" || strings.TrimSpace(c.SpiceDBPresharedKey) == "" {
			return errors.New("drivers: OPENMSP_SPICEDB_ADDR and OPENMSP_SPICEDB_PSK are required when authz driver is spicedb")
		}
		if isProd && c.SpiceDBInsecure {
			return errors.New("drivers: OPENMSP_SPICEDB_INSECURE=true is forbidden in production-ha")
		}
	default:
		return fmt.Errorf("drivers: unsupported OPENMSP_AUTHZ_DRIVER %q", c.Authz)
	}

	switch c.KMS {
	case KMSLocal:
		if isProd {
			return errors.New("drivers: OPENMSP_KMS_DRIVER=local is forbidden in production-ha (must be openbao)")
		}
	case KMSOpenBao:
		if strings.TrimSpace(c.OpenBaoAddr) == "" || strings.TrimSpace(c.OpenBaoToken) == "" {
			return errors.New("drivers: OPENMSP_OPENBAO_ADDR and OPENMSP_OPENBAO_TOKEN are required when kms driver is openbao")
		}
		if isProd && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.OpenBaoAddr)), "https://") {
			return errors.New("drivers: non-https OPENMSP_OPENBAO_ADDR is forbidden in production-ha (use https://)")
		}
	default:
		return fmt.Errorf("drivers: unsupported OPENMSP_KMS_DRIVER %q", c.KMS)
	}

	switch c.Graph {
	case GraphMemory:
		if isProd {
			return errors.New("drivers: OPENMSP_GRAPH_DRIVER=memory is forbidden in production-ha (must be neo4j)")
		}
	case GraphNeo4j:
		if len(c.Neo4jBoltURIs) == 0 || strings.TrimSpace(c.Neo4jPassword) == "" {
			return errors.New("drivers: OPENMSP_NEO4J_URIS (or OPENMSP_NEO4J_HEADLESS_SVC) and OPENMSP_NEO4J_PASSWORD are required when graph driver is neo4j")
		}
		if isProd {
			for _, u := range c.Neo4jBoltURIs {
				lu := strings.ToLower(strings.TrimSpace(u))
				if !strings.HasPrefix(lu, "bolt+s://") && !strings.HasPrefix(lu, "neo4j+s://") {
					return fmt.Errorf("drivers: non-TLS Neo4j URI %q is forbidden in production-ha (use bolt+s:// or neo4j+s://)", u)
				}
			}
		}
	default:
		return fmt.Errorf("drivers: unsupported OPENMSP_GRAPH_DRIVER %q", c.Graph)
	}

	if isProd && c.Storage == StoragePostgres && c.Stream == StreamNATS {
		if strings.TrimSpace(c.PostgresReplicationDSN) == "" {
			return errors.New("drivers: OPENMSP_PG_REPLICATION_DSN (direct primary RW connection for openmsp_wal_replicator) is mandatory in production-ha")
		}
		if strings.Contains(strings.ToLower(c.PostgresReplicationDSN), "sslmode=disable") {
			return errors.New("drivers: sslmode=disable on OPENMSP_PG_REPLICATION_DSN is forbidden in production-ha")
		}
	}

	s3Drv := strings.ToLower(strings.TrimSpace(c.S3ObjectStoreDriver))
	if s3Drv != "" && s3Drv != "s3" && s3Drv != "memory" {
		return fmt.Errorf("drivers: unsupported OPENMSP_OBJECT_STORE_DRIVER %q", c.S3ObjectStoreDriver)
	}
	if isProd && s3Drv != "s3" {
		return errors.New("drivers: OPENMSP_OBJECT_STORE_DRIVER=s3 is mandatory in production-ha (memory object storage is forbidden)")
	}
	if s3Drv == "s3" || (s3Drv == "" && strings.TrimSpace(c.S3InternalEndpoint) != "") {
		if strings.TrimSpace(c.S3InternalEndpoint) == "" || strings.TrimSpace(c.S3AccessKey) == "" || strings.TrimSpace(c.S3SecretKey) == "" {
			return errors.New("drivers: OPENMSP_S3_INTERNAL_ENDPOINT, OPENMSP_S3_ACCESS_KEY, and OPENMSP_S3_SECRET_KEY are required when S3 object storage is enabled")
		}
		if isProd {
			if c.S3SecretKey == "dev-seaweed-s3-change-in-prod" {
				return errors.New("drivers: default dev OPENMSP_S3_SECRET_KEY is forbidden in production-ha")
			}
			intEP := strings.ToLower(strings.TrimSpace(c.S3InternalEndpoint))
			isInClusterSeaweedNoInternalCA := strings.TrimSpace(c.InternalTLSCACertFile) == "" &&
				(strings.HasPrefix(intEP, "http://openmsp-seaweedfs:") || strings.HasPrefix(intEP, "http://openmsp-seaweedfs."))
			if !strings.HasPrefix(intEP, "https://") && !isInClusterSeaweedNoInternalCA {
				return errors.New("drivers: https:// OPENMSP_S3_INTERNAL_ENDPOINT is mandatory in production-ha (plaintext http:// is only allowed for in-cluster openmsp-seaweedfs when internalTLS is disabled)")
			}
			pub := strings.ToLower(strings.TrimSpace(c.S3PublicEndpoint))
			if pub == "" || !strings.HasPrefix(pub, "https://") {
				return errors.New("drivers: https:// OPENMSP_S3_PUBLIC_ENDPOINT is mandatory in production-ha when S3 is enabled")
			}
		}
	}

	return nil
}
