package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/policy"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"github.com/martinthommesen/openmsp/internal/temporal"
	opaPolicy "github.com/martinthommesen/openmsp/policies/opa"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const MaxDeltaRingSize = 4096

// CallerPrincipal represents the cryptographically verified OIDC JWT or SPIFFE mTLS principal.
type CallerPrincipal struct {
	SubjectID     string
	Role          string // "msp_operator", "msp_lead", "client_admin", "client_it_staff", "client_approver", "client_requester", "compliance_auditor", "agent_worker", "system_temporal_worker"
	BoundTenantID string // mandatory for client_* and agent_worker tokens; empty for cluster-wide system_temporal_worker
}

func (c CallerPrincipal) IsMSP() bool {
	return c.Role == "msp_operator" || c.Role == "msp_lead"
}

func (c CallerPrincipal) IsWorker() bool {
	return c.Role == "system_temporal_worker" || c.Role == "agent_worker"
}

func (c CallerPrincipal) IsClientRole() bool {
	return c.Role == "client_admin" || c.Role == "client_it_staff" || c.Role == "client_approver" || c.Role == "client_requester"
}

func (c CallerPrincipal) CanApproveClientQuorum() bool {
	return c.Role == "client_admin" || c.Role == "client_approver"
}

func (c CallerPrincipal) CanApproveMSPQuorum(sharedInfraEscalation bool) bool {
	if sharedInfraEscalation {
		return c.Role == "msp_lead"
	}
	return c.Role == "msp_operator" || c.Role == "msp_lead"
}

type internalWorkerCallerCtxKey struct{}

// WithInternalWorkerCaller attaches a verified `:8443` SPIFFE mTLS machine principal
// (`system_temporal_worker`) to the request context. Because the key is an unexported
// struct type, it can never be forged via HTTP headers on `:8080` or `:8444`.
func WithInternalWorkerCaller(ctx context.Context, caller CallerPrincipal) context.Context {
	return context.WithValue(ctx, internalWorkerCallerCtxKey{}, caller)
}

func CallerFromInternalWorkerContext(ctx context.Context) (CallerPrincipal, bool) {
	if ctx == nil {
		return CallerPrincipal{}, false
	}
	c, ok := ctx.Value(internalWorkerCallerCtxKey{}).(CallerPrincipal)
	return c, ok && c.SubjectID != "" && c.Role == "system_temporal_worker"
}

type Permission int

const (
	PermReadPortal Permission = iota + 1
	PermReadOperational
	PermCreateTicketOrOrder
	PermManageWorkItemOps
	PermManageTenantAdmin
	PermManageConnectors
	PermAgentExecution
)

type StateConfig struct {
	Profile                string
	Domain                 string
	TMFEnabled             bool
	TMFBasePath            string
	CORSAllowedOrigins     []string
	EdgeTokenAEADKey       []byte
	TransitHMACKey         []byte
	CapabilitySigningKey   []byte
	CapabilityEd25519Key   string
	CapabilityKID          string
	EmailPepper            []byte
	OIDCIssuer             string
	OIDCAudience           string
	OIDCClientID           string
	OIDCPublicKeyPEM       []byte
	OIDCJWKSURL            string
	OperatorConsoleEnabled *bool
	ClientPortalEnabled    *bool
	Drivers                *drivers.Config
}

func (c StateConfig) IsOperatorConsoleEnabled() bool {
	return c.OperatorConsoleEnabled == nil || *c.OperatorConsoleEnabled
}

func (c StateConfig) IsClientPortalEnabled() bool {
	return c.ClientPortalEnabled == nil || *c.ClientPortalEnabled
}

func ConfigFromEnv() (StateConfig, error) {
	drvCfg, err := drivers.FromEnv(os.Getenv)
	if err != nil {
		return StateConfig{}, err
	}
	profile := drvCfg.Profile
	domain := strings.TrimSpace(os.Getenv("OPENMSP_DOMAIN"))
	if domain == "" {
		domain = "openmsp.local"
	}
	tmfEnabled := true
	if raw := strings.TrimSpace(os.Getenv("OPENMSP_TMF_ENABLED")); raw != "" {
		if parsed, err := strconv.ParseBool(raw); err == nil {
			tmfEnabled = parsed
		}
	}
	tmfBase := strings.TrimRight(strings.TrimSpace(os.Getenv("OPENMSP_TMF_BASE_PATH")), "/")
	if tmfBase == "" {
		tmfBase = "/tmf-api"
	}
	if !strings.HasPrefix(tmfBase, "/") {
		tmfBase = "/" + tmfBase
	}

	var allowedOrigins []string
	if rawOrigins := strings.TrimSpace(os.Getenv("OPENMSP_CORS_ALLOWED_ORIGINS")); rawOrigins != "" {
		for _, o := range strings.Split(rawOrigins, ",") {
			if trimmed := strings.TrimSpace(o); trimmed != "" && trimmed != "*" {
				allowedOrigins = append(allowedOrigins, trimmed)
			}
		}
	}
	if len(allowedOrigins) == 0 {
		if profile == "production-ha" {
			allowedOrigins = []string{
				"https://" + domain,
				"https://console." + domain,
				"https://portal." + domain,
			}
		} else {
			allowedOrigins = []string{
				"http://localhost:5173",
				"http://127.0.0.1:5173",
				"http://localhost:3000",
				"http://127.0.0.1:3000",
				"http://localhost:4173",
				"http://localhost:8080",
				"http://" + domain,
			}
		}
	}

	issuer := strings.TrimSpace(os.Getenv("OPENMSP_EXTERNAL_ISSUER_URL"))
	if issuer == "" {
		issuer = "https://auth." + domain
	}
	aud := strings.TrimSpace(os.Getenv("OPENMSP_OIDC_AUDIENCE"))
	if aud == "" {
		aud = "openmsp-api"
	}

	var pubPEM []byte
	if rawPEM := os.Getenv("OPENMSP_OIDC_PUBLIC_KEY_PEM"); rawPEM != "" {
		pubPEM = []byte(rawPEM)
	} else if pemFile := strings.TrimSpace(os.Getenv("OPENMSP_OIDC_PUBLIC_KEY_FILE")); pemFile != "" {
		b, err := os.ReadFile(pemFile)
		if err != nil {
			return StateConfig{}, fmt.Errorf("read OPENMSP_OIDC_PUBLIC_KEY_FILE: %w", err)
		}
		pubPEM = b
	}

	capEdKey := strings.TrimSpace(os.Getenv("OPENMSP_CAPABILITY_ED25519_PRIVATE_KEY"))
	if capEdKey == "" {
		if keyFile := strings.TrimSpace(os.Getenv("OPENMSP_CAPABILITY_ED25519_PRIVATE_KEY_FILE")); keyFile != "" {
			b, err := os.ReadFile(keyFile)
			if err != nil {
				return StateConfig{}, fmt.Errorf("read OPENMSP_CAPABILITY_ED25519_PRIVATE_KEY_FILE: %w", err)
			}
			capEdKey = strings.TrimSpace(string(b))
		}
	}

	parseOptBool := func(envKey string) *bool {
		if raw := strings.TrimSpace(os.Getenv(envKey)); raw != "" {
			if parsed, bErr := strconv.ParseBool(raw); bErr == nil {
				return &parsed
			}
		}
		return nil
	}

	return StateConfig{
		Profile:                profile,
		Domain:                 domain,
		TMFEnabled:             tmfEnabled,
		TMFBasePath:            tmfBase,
		CORSAllowedOrigins:     allowedOrigins,
		EdgeTokenAEADKey:       []byte(os.Getenv("OPENMSP_EDGE_TOKEN_AEAD_KEY")),
		TransitHMACKey:         []byte(os.Getenv("OPENMSP_TRANSIT_HMAC_KEY")),
		CapabilitySigningKey:   []byte(os.Getenv("OPENMSP_CAPABILITY_SIGNING_KEY")),
		CapabilityEd25519Key:   capEdKey,
		CapabilityKID:          strings.TrimSpace(os.Getenv("OPENMSP_CAPABILITY_KID")),
		EmailPepper:            []byte(os.Getenv("OPENMSP_EMAIL_PEPPER")),
		OIDCIssuer:             issuer,
		OIDCAudience:           aud,
		OIDCClientID:           strings.TrimSpace(os.Getenv("OPENMSP_OIDC_CLIENT_ID")),
		OIDCPublicKeyPEM:       pubPEM,
		OIDCJWKSURL:            strings.TrimSpace(os.Getenv("OPENMSP_OIDC_JWKS_URL")),
		OperatorConsoleEnabled: parseOptBool("OPENMSP_OPERATOR_CONSOLE_ENABLED"),
		ClientPortalEnabled:    parseOptBool("OPENMSP_CLIENT_PORTAL_ENABLED"),
		Drivers:                &drvCfg,
	}, nil
}

func randomSecretOrEnv(existing []byte, isProd bool, name string) ([]byte, error) {
	if len(existing) >= 16 {
		return append([]byte(nil), existing...), nil
	}
	if isProd {
		return nil, fmt.Errorf("%s (>= 16 bytes) is mandatory in production-ha", name)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type subjectVaultEntry struct {
	keyHistory       seatHistory
	directoryHistory seatHistory
	Resolved         *v1.ResolvedSubject
	EmailHMAC        string
	DEK              []byte
	NIS2HoldAt       *time.Time
}

type jitElevationGrant struct {
	TenantID          string
	SubjectID         string
	ApprovalRequestID string
	DurationSeconds   int
	State             v1.JitGrantState
	ExpiresAt         time.Time
}

type blastChargeRecord struct {
	ChargedAt time.Time
	Units     int
}

type queuedEdgeTask struct {
	TenantID         string
	EdgeZone         string
	AgentExecutionID string
	RawTokenID       string
	MutationClass    string
	IdempotencyKey   string
	LeaseEpoch       uint64
	Envelope         *v1.EdgeTaskEnvelope
	LeasedUntil      time.Time
	Cancelled        bool
	Completed        bool
	Failed           bool
	LastBeat         time.Time
}

type workItemLinkRecord struct {
	TenantID string
	Link     *v1.WorkItemLink
}

// Explicit server-side MCP Tool Registry (replaces vulnerable substring classification).
// Any unregistered tool fails closed to `"destructive"`.
var registeredMCPToolClasses = map[string]string{
	"openmsp.discoverTopology":          "read_only",
	"prometheus.queryRange":             "read_only",
	"grafana.inspectSloBurn":            "read_only",
	"datadog.queryMetrics":              "read_only",
	"cloudevents.verifyEndpoint":        "read_only",
	"argocd.inspectAppDiff":             "read_only",
	"opentofu.inspectDrift":             "read_only",
	"k8s.discoverTopology":              "read_only",
	"k8s.describeWorkload":              "read_only",
	"k8s.getPodLogs":                    "read_only",
	"catalog.createRollbackPullRequest": "low_risk_catalog",
	"catalog.createRevertMergeRequest":  "low_risk_catalog",
	"catalog.provisionNamespace":        "low_risk_catalog",
	"catalog.grantTimeBoxedRole":        "low_risk_catalog",
	"k8s.deletePod":                     "low_risk_catalog",
	"argocd.rollbackToRevision":         "state_mutation",
	"k8s.scaleDeployment":               "state_mutation",
	"k8s.scaleWorkload":                 "state_mutation",
	"k8s.rolloutRestart":                "state_mutation",
	"k8s.rolloutUndo":                   "state_mutation",
	"k8s.deleteNamespace":               "destructive",
	"opentofu.destroyWorkspace":         "destructive",
}

func ClassifyRegisteredMCPTool(toolName string) string {
	if cls, ok := registeredMCPToolClasses[strings.TrimSpace(toolName)]; ok {
		return cls
	}
	// Fail-closed: unknown or unregistered MCP tools are treated as destructive!
	return "destructive"
}

// State coordinates the authoritative transactional store, embedded OPA Rego v1
// autonomy engine, CypherGuard SID topology engine, OpenBao-HMAC JCS audit
// ledger, AEAD Edge token sealer, single-use JTI capability authority, EdDSA/RS256
// OIDC JWT verifier, SPIFFE mTLS bundle, and bounded JetStream delta ring.
type browserCacheNonceEntry struct {
	nonce     string
	expiresAt time.Time
}

type State struct {
	mu                  sync.RWMutex
	Config              StateConfig
	Drivers             drivers.Config
	instanceID          string
	storeEpochID        string
	browserCacheMu      sync.Mutex
	browserCacheNonces  map[string]browserCacheNonceEntry
	idempotencyMu       sync.Mutex
	idempotencyLedger   map[idempotencyKeyComposite]*memIdempotencyEntry
	merkleSealMu        sync.Mutex
	merkleIdem          map[string]*v1.SealMerkleAnchorResponse
	jetstreamSeq        atomic.Uint64
	zedCounter          atomic.Uint64
	idCounter           atomic.Uint64
	metricsScrapeErrors atomic.Uint64
	latestZedToken      atomic.Value // string
	providerIDs         atomic.Pointer[[2]string]

	emailPepper    []byte
	KMS            kms.Provider
	Authz          authz.Engine
	PGStore        *postgres.Store
	StreamBus      *streaming.NATSStreamBus
	WALRelay       *streaming.WALRelay
	Neo4j          *graph.Neo4jRouter
	Projectors     []*streaming.Neo4jProjector
	Temporal       *temporal.Bridge
	Embedder       *rag.Embedder
	ObjectStore    storage.ObjectStore
	MemObjectStore *storage.MemoryObjectStore
	AuditLedger    *audit.Ledger
	Graph          *graph.Engine
	OPA            *policy.Engine
	CEL            *blueprint.Evaluator
	EdgeSealer     *crypto.EdgeTokenSealer
	Capabilities   *crypto.CapabilityAuthority
	TokenAuth      *crypto.TokenAuthority
	SpiffeDev      *crypto.EphemeralSpiffeBundle // populated in k3d-dev & unit tests

	AllowLoopbackWebhooksForTest bool

	provider                *v1.Provider
	tenants                 map[string]*v1.Tenant
	subUnits                map[string][]*v1.SubUnit
	teams                   map[string][]*v1.Team
	partyRoles              map[string][]*v1.PartyRole
	subjects                map[string]map[string]*subjectVaultEntry // tenantID -> pseudonymID -> entry
	jitGrants               map[string]*jitElevationGrant            // "tenantID|subjectID" -> grant
	blueprints              map[string]*v1.Blueprint
	overrides               map[string]*v1.TenantBlueprintOverride // "tenantID|key|major"
	calendars               map[string][]*v1.BusinessCalendar
	slaPolicies             map[string][]*v1.SlaPolicy
	maintWindows            map[string][]*v1.MaintenanceWindow
	knowledge               map[string]*v1.KnowledgeEntry
	knowledgeEmbeddings     map[string][]float32
	alarms                  map[string]*v1.Alarm
	alarmDedup              map[string]string // "tenantID|dedupFingerprint" -> alarmID
	workItems               map[string]*v1.WorkItem
	openingPriorities       map[string]int32
	workItemPins            map[string]blueprint.Pins
	timelines               map[string][]*v1.TimelineEntry // workItemID -> entries
	attachments             map[string]*v1.Attachment
	attachmentKeys          map[string]string                  // attachmentID -> objectStoreKey
	links                   map[string][]*workItemLinkRecord   // sourceWorkItemID -> tenant-scoped links
	swarmMasters            map[string]string                  // masterWorkItemID -> masterTenantID
	swarmChildren           map[string][]*v1.SwarmChildSummary // masterWorkItemID -> children
	agentExecs              map[string]*v1.AgentExecution
	execByIdemKey           map[string]string // "tenantID|idemKey" -> execID
	evalByIdemKey           map[string]*v1.EvaluateAgentActionResponse
	agentTraces             map[string][]*v1.AgentTraceFrame // agentExecutionID -> frames
	traceFrameSeen          map[string]map[string]struct{}
	approvals               map[string]*v1.ApprovalRequestSummary
	sealedApprovalCaps      map[string]string // "tenantID|approvalID" -> KMS-sealed capability token
	connectors              map[string]*v1.ConnectorBinding
	edgeTasks               map[string]*queuedEdgeTask // rawTokenID -> task
	edgeTaskByIdem          map[string]string          // "tenantID|idemKey" -> rawTokenID
	codecAuditDedup         map[string]time.Time       // "actorID|tenantID" -> lastAuditTime
	hubSubscriptions        map[string]*v1.HubSubscription
	hubSecretRefs           map[string]string
	hubSubCreatedSeq        map[string]uint64 // subID -> created_seq (B13)
	hubSubLastDispatchedSeq map[string]uint64 // subID -> last_dispatched_seq (B13)
	webhookDeliveries       map[string][]*v1.WebhookDeliveryRecord
	memWebhookQueue         []*memQueuedWebhook
	merkleAnchors           map[string][]*v1.MerkleAnchorView
	blastCharges            map[string][]blastChargeRecord // tenantID -> 1h sliding charges
	provenanceLog           map[string][]*v1.AssertionProvenanceRecord
	slaScanCursors          map[string]postgres.SLAScanCursor // tenantID -> active SLA scan cursor (B18)

	// v1.0.0 GA / v1.0.1 Hardening: SCIM 2.0, On-Call Rotations/Escalations & TMF635 Signed Usage Metering
	scimTokens              map[string][]*memScimTokenRecord
	scimExternalIds         map[string][]postgres.ScimExternalIdentityRecord
	scimGroupMappings       map[string][]*v1.ScimGroupRoleMapping
	oncallSchedules         map[string][]*v1.OnCallSchedule
	oncallOverrides         map[string][]*v1.OnCallOverride
	escalationPolicies      map[string][]*v1.EscalationPolicy
	incidentPages           map[string][]*v1.IncidentPage
	incidentPagePinnedSteps map[string][]*v1.EscalationStep                 // pageID -> pinned policy steps (K27)
	incidentPageLastOpID    map[string]string                               // pageID -> last applied operation_id (K26)
	oncallOutbox            map[string][]*postgres.OnCallNotificationRecord // pageID -> durable notifications (K25)
	usageStatements         map[string][]*v1.TenantUsageStatement
	resourcePresence        map[string][]*memResourcePresenceInterval // tenantID -> temporal presence intervals (B24)

	// Fixed-capacity circular buffers (`B14`) — zero full-slice copies on steady-state append!
	deltaLog                      []*v1.EntityDelta
	deltaHead                     int
	deltaCount                    int
	minRetainedSeq                uint64
	relayedLog                    []relayedRingItem
	relayedHead                   int
	relayedCount                  int
	minRelayedSeq                 uint64
	deltaWaitCh                   chan struct{}
	deltaWaiters                  int
	traceWaitCh                   chan struct{}
	webhookEventCh                chan webhookTriggerEvent
	webhookQueueMu                sync.Mutex
	webhookPendingQueue           []webhookTriggerEvent
	webhookNotifyCh               chan struct{}
	forceConsistentAuthzUntilNano atomic.Int64

	oidcClientCacheMu  sync.Mutex
	oidcClientCachedID string
	oidcClientCachedAt time.Time
	oidcClientInFlight chan struct{}
}

type relayedRingItem struct {
	Seq   uint64
	Event streaming.RelayedWALEvent
}

func firstNonEmptyString(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func NewState(ctx context.Context) (*State, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return NewStateWithConfig(ctx, cfg)
}

func NewStateWithConfig(ctx context.Context, cfg StateConfig) (*State, error) {
	if cfg.Profile == "" {
		cfg.Profile = "k3d-dev"
	}
	if cfg.Profile != "k3d-dev" && cfg.Profile != "production-ha" {
		return nil, fmt.Errorf("invalid OPENMSP_PROFILE %q: must be \"k3d-dev\" or \"production-ha\"", cfg.Profile)
	}
	if cfg.Domain == "" {
		cfg.Domain = "openmsp.local"
	}
	if cfg.TMFBasePath == "" {
		cfg.TMFBasePath = "/tmf-api"
	}
	if cfg.OIDCIssuer == "" {
		cfg.OIDCIssuer = "https://auth." + cfg.Domain
	}
	if cfg.OIDCAudience == "" {
		cfg.OIDCAudience = "openmsp-api"
	}
	isProd := cfg.Profile == "production-ha"

	var drvCfg drivers.Config
	if cfg.Drivers != nil {
		drvCfg = *cfg.Drivers
		if drvCfg.Profile == "" {
			drvCfg.Profile = cfg.Profile
		}
		if err := drvCfg.Validate(); err != nil {
			return nil, err
		}
		telemetry.Default().SetSamplingRatio(drvCfg.OTelSamplingRatio)
	} else {
		drvCfg = drivers.Config{
			Profile:             cfg.Profile,
			Storage:             drivers.StorageMemory,
			Stream:              drivers.StreamMemory,
			Authz:               drivers.AuthzEmbedded,
			KMS:                 drivers.KMSLocal,
			Graph:               drivers.GraphMemory,
			EdgeEnabled:         true,
			OTelSamplingRatio:   1.0,
			K8sConnectorEnabled: true,
			OPAMode:             "embedded",
			EmbeddingDimensions: rag.EmbeddingDimensions,
		}
		if isProd {
			if err := drvCfg.Validate(); err != nil {
				return nil, err
			}
		}
	}

	if mode := strings.TrimSpace(drvCfg.OPAMode); mode != "" && !strings.EqualFold(mode, "embedded") {
		return nil, fmt.Errorf("server: unsupported OPENMSP_OPA_MODE %q (only \"embedded\" is supported)", mode)
	}
	if drvCfg.EmbeddingDimensions != 0 && drvCfg.EmbeddingDimensions != rag.EmbeddingDimensions {
		return nil, fmt.Errorf("server: OPENMSP_EMBEDDING_DIMENSIONS=%d does not match rag.EmbeddingDimensions=%d", drvCfg.EmbeddingDimensions, rag.EmbeddingDimensions)
	}

	aeadKey, err := randomSecretOrEnv(cfg.EdgeTokenAEADKey, isProd, "OPENMSP_EDGE_TOKEN_AEAD_KEY")
	if err != nil {
		return nil, err
	}
	hmacKey, err := randomSecretOrEnv(cfg.TransitHMACKey, isProd && drvCfg.KMS != drivers.KMSOpenBao, "OPENMSP_TRANSIT_HMAC_KEY")
	if err != nil {
		return nil, err
	}
	cfg.TransitHMACKey = hmacKey
	capKey, err := randomSecretOrEnv(cfg.CapabilitySigningKey, isProd, "OPENMSP_CAPABILITY_SIGNING_KEY")
	if err != nil {
		return nil, err
	}
	pepper, err := randomSecretOrEnv(cfg.EmailPepper, isProd, "OPENMSP_EMAIL_PEPPER")
	if err != nil {
		return nil, err
	}

	var jwksClient *http.Client
	if caPath := strings.TrimSpace(drvCfg.InternalTLSCACertFile); caPath != "" {
		caPEM, rErr := os.ReadFile(caPath)
		if rErr != nil {
			return nil, fmt.Errorf("read internal TLS CA file %q for JWKS: %w", caPath, rErr)
		}
		pool, sysErr := x509.SystemCertPool()
		if sysErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("no valid PEM certificates in internal TLS CA file %q", caPath)
		}
		jwksClient = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		}
	}

	var tokenAuth *crypto.TokenAuthority
	var spiffeDev *crypto.EphemeralSpiffeBundle
	if isProd {
		if len(cfg.OIDCPublicKeyPEM) == 0 && strings.TrimSpace(cfg.OIDCJWKSURL) == "" {
			return nil, errors.New("OPENMSP_OIDC_PUBLIC_KEY_PEM, OPENMSP_OIDC_PUBLIC_KEY_FILE, or OPENMSP_OIDC_JWKS_URL is mandatory in production-ha")
		}
		tokenAuth, err = crypto.NewOIDCTokenAuthorityFromJWKS(cfg.OIDCIssuer, cfg.OIDCAudience, cfg.OIDCJWKSURL, cfg.OIDCPublicKeyPEM, jwksClient)
		if err != nil {
			return nil, err
		}
	} else {
		if len(cfg.OIDCPublicKeyPEM) > 0 || strings.TrimSpace(cfg.OIDCJWKSURL) != "" {
			tokenAuth, err = crypto.NewOIDCTokenAuthorityFromJWKS(cfg.OIDCIssuer, cfg.OIDCAudience, cfg.OIDCJWKSURL, cfg.OIDCPublicKeyPEM, jwksClient)
		} else {
			tokenAuth, err = crypto.NewDevTokenAuthority(cfg.OIDCIssuer, cfg.OIDCAudience)
		}
		if err != nil {
			return nil, err
		}
		spiffeDev, err = crypto.NewEphemeralSpiffeBundle(cfg.Domain)
		if err != nil {
			return nil, err
		}
	}

	var capAuth *crypto.CapabilityAuthority
	if strings.TrimSpace(cfg.CapabilityEd25519Key) != "" {
		edPriv, kErr := crypto.ParseEd25519PrivateKeySeedOrB64(cfg.CapabilityEd25519Key)
		if kErr != nil {
			return nil, fmt.Errorf("parse OPENMSP_CAPABILITY_ED25519_PRIVATE_KEY: %w", kErr)
		}
		capAuth, err = crypto.NewCapabilityAuthorityWithKeyRing(capKey, cfg.CapabilityKID, edPriv, nil)
		if err != nil {
			return nil, err
		}
	} else {
		capAuth = crypto.NewCapabilityAuthority(capKey)
	}

	opaEngine, err := policy.NewEngineFromSource(ctx, "agent_autonomy.rego", opaPolicy.AgentAutonomyRego)
	if err != nil {
		return nil, err
	}
	celEval, err := blueprint.NewEvaluator()
	if err != nil {
		return nil, err
	}
	edgeSealer, err := crypto.NewEdgeTokenSealer(aeadKey)
	if err != nil {
		return nil, err
	}

	var kmsProvider kms.Provider
	if drvCfg.KMS == drivers.KMSOpenBao {
		kmsProvider, err = kms.NewOpenBaoTransitProvider(kms.OpenBaoConfig{
			Addr:          drvCfg.OpenBaoAddr,
			Token:         drvCfg.OpenBaoToken,
			Namespace:     drvCfg.OpenBaoNamespace,
			TransitMount:  drvCfg.OpenBaoTransitMount,
			TLSCACertFile: drvCfg.InternalTLSCACertFile,
		})
		if err != nil {
			return nil, err
		}
	} else {
		kmsProvider = kms.NewLocalProvider(hmacKey)
	}

	var authzEngine authz.Engine
	if drvCfg.Authz == drivers.AuthzSpiceDB {
		authzEngine, err = authz.NewSpiceDBEngine(authz.SpiceDBConfig{
			Endpoint:      drvCfg.SpiceDBAddr,
			PresharedKey:  drvCfg.SpiceDBPresharedKey,
			Insecure:      drvCfg.SpiceDBInsecure,
			TLSCACertFile: firstNonEmptyString(drvCfg.SpiceDBTLSCACertFile, drvCfg.InternalTLSCACertFile),
		})
		if err != nil {
			return nil, err
		}
	} else {
		authzEngine = authz.NewEmbeddedEngine()
	}

	var pgStore *postgres.Store
	if drvCfg.Storage == drivers.StoragePostgres {
		pgStore, err = postgres.NewStore(ctx, drvCfg.PostgresAppDSN, kmsProvider)
		if err != nil {
			_ = authzEngine.Close()
			return nil, err
		}
	}

	var streamBus *streaming.NATSStreamBus
	if drvCfg.Stream == drivers.StreamNATS {
		natsReplicas := 1
		if isProd {
			natsReplicas = 3
		}
		streamBus, err = streaming.ConnectNATSStreamBusWithOptions(ctx, streaming.NATSBusConfig{
			URL:           drvCfg.NATSURL,
			Token:         drvCfg.NATSToken,
			CredsFile:     drvCfg.NATSCredsFile,
			TLSCACertFile: drvCfg.InternalTLSCACertFile,
			Replicas:      natsReplicas,
		})
		if err != nil {
			if pgStore != nil {
				pgStore.Close()
			}
			_ = authzEngine.Close()
			return nil, err
		}
	}
	if pgStore != nil && streamBus != nil {
		streamBus.SetPayloadResolver(pgStore.FetchWALRelayEventPayload)
	}

	holderID := id.NewV7()
	var walRelay *streaming.WALRelay
	if pgStore != nil && streamBus != nil && strings.TrimSpace(drvCfg.PostgresReplicationDSN) != "" {
		walRelay, err = streaming.NewWALRelay(streaming.WALRelayConfig{
			InstanceID:     "cp-wal-" + holderID,
			ReplicationDSN: drvCfg.PostgresReplicationDSN,
			SlotName:       drvCfg.WALReplicationSlot,
			Bus:            streamBus,
			AppStore:       pgStore,
		})
		if err != nil {
			streamBus.Close()
			pgStore.Close()
			_ = authzEngine.Close()
			return nil, err
		}
	}

	var neo4jRouter *graph.Neo4jRouter
	if drvCfg.Graph == drivers.GraphNeo4j {
		var wmFn graph.StreamWatermarkFunc
		if streamBus != nil {
			wmFn = streamBus.GraphAssertionWatermark
		}
		neo4jRouter, err = graph.NewNeo4jRouterWithTLS(
			drvCfg.Neo4jBoltURIs,
			drvCfg.Neo4jUsername,
			drvCfg.Neo4jPassword,
			drvCfg.InternalTLSCACertFile,
			drvCfg.Neo4jMaxReplicationLag,
			wmFn,
		)
		if err != nil {
			if streamBus != nil {
				streamBus.Close()
			}
			if pgStore != nil {
				pgStore.Close()
			}
			_ = authzEngine.Close()
			return nil, err
		}
	}

	var temporalBridge *temporal.Bridge
	if strings.TrimSpace(drvCfg.TemporalAddr) != "" {
		temporalBridge, err = temporal.NewBridge(temporal.BridgeConfig{
			HostPort:  drvCfg.TemporalAddr,
			Namespace: drvCfg.TemporalNamespace,
			KMS:       kmsProvider,
		})
		if err != nil {
			if neo4jRouter != nil {
				neo4jRouter.Close(ctx)
			}
			if streamBus != nil {
				streamBus.Close()
			}
			if pgStore != nil {
				pgStore.Close()
			}
			_ = authzEngine.Close()
			return nil, err
		}
	} else {
		temporalBridge = temporal.NewRecorderBridge(kmsProvider)
	}
	if pgStore != nil && temporalBridge != nil {
		temporalBridge.SetClaimCheckHydrator(pgStore.FetchWALRelayEventPayload)
		temporalBridge.SetEventDeduplicator(pgStore)
	}

	embedModel := strings.TrimSpace(drvCfg.EmbeddingModel)
	if embedModel == "" {
		embedModel = "BAAI/bge-m3"
	}
	embedder := rag.NewEmbedder(rag.EmbedderConfig{
		Endpoint:                drvCfg.EmbeddingEndpoint,
		Model:                   embedModel,
		APIKey:                  drvCfg.EmbeddingAPIKey,
		AllowDeterministicInDev: !isProd,
	})

	var objStore storage.ObjectStore
	var memObjStore *storage.MemoryObjectStore
	useS3 := strings.EqualFold(strings.TrimSpace(drvCfg.S3ObjectStoreDriver), "s3") ||
		(strings.TrimSpace(drvCfg.S3ObjectStoreDriver) == "" && strings.TrimSpace(drvCfg.S3InternalEndpoint) != "")
	if isProd && !useS3 {
		if neo4jRouter != nil {
			neo4jRouter.Close(ctx)
		}
		if streamBus != nil {
			streamBus.Close()
		}
		if pgStore != nil {
			pgStore.Close()
		}
		_ = authzEngine.Close()
		return nil, errors.New("server: S3 object storage is mandatory in production-ha (MemoryObjectStore is forbidden)")
	}
	if useS3 {
		pubEndpoint := strings.TrimSpace(drvCfg.S3PublicEndpoint)
		if pubEndpoint == "" {
			if isProd {
				pubEndpoint = "https://s3." + cfg.Domain
			} else {
				pubEndpoint = drvCfg.S3InternalEndpoint
			}
		}
		s3Client, s3Err := storage.NewS3Client(storage.S3Config{
			InternalEndpoint:   drvCfg.S3InternalEndpoint,
			PublicEndpoint:     pubEndpoint,
			Region:             drvCfg.S3Region,
			AccessKeyID:        drvCfg.S3AccessKey,
			SecretAccessKey:    drvCfg.S3SecretKey,
			AttachmentsBucket:  drvCfg.S3AttachmentsBucket,
			AuditWORMBucket:    drvCfg.S3AuditWORMBucket,
			MaxAttachmentBytes: drvCfg.S3MaxAttachmentBytes,
			InternalTLSCAFile:  drvCfg.InternalTLSCACertFile,
			AllowedCORSOrigins: cfg.CORSAllowedOrigins,
		})
		if s3Err != nil {
			if neo4jRouter != nil {
				neo4jRouter.Close(ctx)
			}
			if streamBus != nil {
				streamBus.Close()
			}
			if pgStore != nil {
				pgStore.Close()
			}
			_ = authzEngine.Close()
			return nil, s3Err
		}
		if bErr := s3Client.EnsureBuckets(ctx); bErr != nil {
			if isProd {
				if neo4jRouter != nil {
					neo4jRouter.Close(ctx)
				}
				if streamBus != nil {
					streamBus.Close()
				}
				if pgStore != nil {
					pgStore.Close()
				}
				_ = authzEngine.Close()
				return nil, fmt.Errorf("server: S3 EnsureBuckets failed closed in production-ha: %w", bErr)
			}
			slog.Warn("s3_ensure_buckets_warning", "error", bErr)
		}
		objStore = s3Client
	} else {
		memObjStore = storage.NewMemoryObjectStore("http://localhost:8080/dev-s3", drvCfg.S3MaxAttachmentBytes)
		objStore = memObjStore
	}

	if strings.TrimSpace(cfg.OIDCClientID) != "" {
		tokenAuth.SetAdditionalAudiences(cfg.OIDCClientID)
	}

	s := &State{
		Config:                  cfg,
		Drivers:                 drvCfg,
		instanceID:              holderID,
		storeEpochID:            id.DeterministicV5("epoch:openmsp-v03-primary"),
		browserCacheNonces:      make(map[string]browserCacheNonceEntry),
		idempotencyLedger:       make(map[idempotencyKeyComposite]*memIdempotencyEntry),
		emailPepper:             pepper,
		KMS:                     kmsProvider,
		Authz:                   authzEngine,
		PGStore:                 pgStore,
		StreamBus:               streamBus,
		WALRelay:                walRelay,
		Neo4j:                   neo4jRouter,
		Temporal:                temporalBridge,
		Embedder:                embedder,
		ObjectStore:             objStore,
		MemObjectStore:          memObjStore,
		AuditLedger:             audit.NewLedger(hmacKey),
		Graph:                   graph.NewEngine(id.DemoTenantSharedInfraID),
		OPA:                     opaEngine,
		CEL:                     celEval,
		EdgeSealer:              edgeSealer,
		Capabilities:            capAuth,
		TokenAuth:               tokenAuth,
		SpiffeDev:               spiffeDev,
		tenants:                 make(map[string]*v1.Tenant),
		subUnits:                make(map[string][]*v1.SubUnit),
		teams:                   make(map[string][]*v1.Team),
		partyRoles:              make(map[string][]*v1.PartyRole),
		subjects:                make(map[string]map[string]*subjectVaultEntry),
		jitGrants:               make(map[string]*jitElevationGrant),
		blueprints:              make(map[string]*v1.Blueprint),
		overrides:               make(map[string]*v1.TenantBlueprintOverride),
		calendars:               make(map[string][]*v1.BusinessCalendar),
		slaPolicies:             make(map[string][]*v1.SlaPolicy),
		maintWindows:            make(map[string][]*v1.MaintenanceWindow),
		knowledge:               make(map[string]*v1.KnowledgeEntry),
		knowledgeEmbeddings:     make(map[string][]float32),
		alarms:                  make(map[string]*v1.Alarm),
		alarmDedup:              make(map[string]string),
		workItems:               make(map[string]*v1.WorkItem),
		workItemPins:            make(map[string]blueprint.Pins),
		timelines:               make(map[string][]*v1.TimelineEntry),
		attachments:             make(map[string]*v1.Attachment),
		attachmentKeys:          make(map[string]string),
		links:                   make(map[string][]*workItemLinkRecord),
		swarmMasters:            make(map[string]string),
		swarmChildren:           make(map[string][]*v1.SwarmChildSummary),
		agentExecs:              make(map[string]*v1.AgentExecution),
		execByIdemKey:           make(map[string]string),
		evalByIdemKey:           make(map[string]*v1.EvaluateAgentActionResponse),
		agentTraces:             make(map[string][]*v1.AgentTraceFrame),
		traceFrameSeen:          make(map[string]map[string]struct{}),
		approvals:               make(map[string]*v1.ApprovalRequestSummary),
		sealedApprovalCaps:      make(map[string]string),
		connectors:              make(map[string]*v1.ConnectorBinding),
		edgeTasks:               make(map[string]*queuedEdgeTask),
		edgeTaskByIdem:          make(map[string]string),
		codecAuditDedup:         make(map[string]time.Time),
		hubSubscriptions:        make(map[string]*v1.HubSubscription),
		hubSecretRefs:           make(map[string]string),
		hubSubCreatedSeq:        make(map[string]uint64),
		hubSubLastDispatchedSeq: make(map[string]uint64),
		webhookDeliveries:       make(map[string][]*v1.WebhookDeliveryRecord),
		merkleAnchors:           make(map[string][]*v1.MerkleAnchorView),
		blastCharges:            make(map[string][]blastChargeRecord),
		provenanceLog:           make(map[string][]*v1.AssertionProvenanceRecord),
		slaScanCursors:          make(map[string]postgres.SLAScanCursor),
		scimTokens:              make(map[string][]*memScimTokenRecord),
		scimExternalIds:         make(map[string][]postgres.ScimExternalIdentityRecord),
		scimGroupMappings:       make(map[string][]*v1.ScimGroupRoleMapping),
		oncallSchedules:         make(map[string][]*v1.OnCallSchedule),
		oncallOverrides:         make(map[string][]*v1.OnCallOverride),
		escalationPolicies:      make(map[string][]*v1.EscalationPolicy),
		incidentPages:           make(map[string][]*v1.IncidentPage),
		incidentPagePinnedSteps: make(map[string][]*v1.EscalationStep),
		incidentPageLastOpID:    make(map[string]string),
		oncallOutbox:            make(map[string][]*postgres.OnCallNotificationRecord),
		usageStatements:         make(map[string][]*v1.TenantUsageStatement),
		resourcePresence:        make(map[string][]*memResourcePresenceInterval),
		deltaLog:                make([]*v1.EntityDelta, MaxDeltaRingSize),
		relayedLog:              make([]relayedRingItem, MaxDeltaRingSize),
		deltaWaitCh:             make(chan struct{}),
		traceWaitCh:             make(chan struct{}),
		webhookEventCh:          make(chan webhookTriggerEvent, 512),
		webhookNotifyCh:         make(chan struct{}, 1),
	}
	s.zedCounter.Store(100)
	s.idCounter.Store(5000)

	if pgStore != nil {
		if err := s.hydrateFromPostgres(ctx); err != nil {
			s.Close(ctx)
			return nil, fmt.Errorf("hydrate control-plane bootstrap metadata from PostgreSQL: %w", err)
		}
	} else {
		s.seedReferenceEnvironment()
	}

	if neo4jRouter != nil && streamBus != nil {
		var projectors []*streaming.Neo4jProjector
		for _, pod := range neo4jRouter.Pods {
			proj, pErr := streaming.NewNeo4jProjector(streaming.Neo4jProjectorConfig{
				InstanceID:   fmt.Sprintf("cp-proj-%d-%s", pod.Ordinal, holderID),
				StoreEpochID: s.storeEpochID,
				Pod:          pod,
				Bus:          streamBus,
				AppStore:     pgStore,
			})
			if pErr != nil {
				s.Close(ctx)
				return nil, pErr
			}
			projectors = append(projectors, proj)
		}
		s.Projectors = projectors
	}

	return s, nil
}

// StoreEpochID returns the immutable epoch identifier for the active store.
func (s *State) StoreEpochID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	ep := s.storeEpochID
	s.mu.RUnlock()
	return ep
}

// hydrateFromPostgres loads ONLY immutable bootstrap identity (`store_epoch_id` & `provider`).
// Mutable domain tables (`tenants`, `work_items`, `alarms`, `approvals`, `connectors`, `edge_tasks`, etc.)
// are NEVER cached in local pod RAM when `PGStore != nil`, guaranteeing 100% stateless multi-replica parity!
func (s *State) hydrateFromPostgres(ctx context.Context) error {
	if epoch, err := s.PGStore.GetStoreEpochID(ctx); err == nil && epoch != "" {
		s.storeEpochID = epoch
	}
	prov, err := s.PGStore.GetRootProvider(ctx)
	if err != nil {
		return err
	}
	s.provider = prov
	s.setProviderIDs(prov)
	if s.TokenAuth != nil && prov != nil {
		s.TokenAuth.SetAdditionalAudiences(prov.OidcWebClientId, prov.ZitadelProjectId)
	}
	if prov.RootInfraTenantId != "" {
		s.Graph = graph.NewEngine(prov.RootInfraTenantId)
	}
	return nil
}

func (s *State) subscribeDeltaWait() <-chan struct{} {
	s.mu.Lock()
	ch := s.subscribeDeltaWaitLocked()
	s.mu.Unlock()
	return ch
}

func (s *State) subscribeDeltaWaitLocked() <-chan struct{} {
	if s.deltaWaitCh == nil {
		s.deltaWaitCh = make(chan struct{})
	}
	s.deltaWaiters++
	return s.deltaWaitCh
}

func (s *State) notifyDeltaWaitersLocked() {
	if s.deltaWaiters > 0 && s.deltaWaitCh != nil {
		close(s.deltaWaitCh)
		s.deltaWaitCh = make(chan struct{})
		s.deltaWaiters = 0
	}
}

func (s *State) hasRelayedEntriesLocked() bool {
	return s.relayedCount > 0
}

func (s *State) readRelayedSinceLocked(afterSeq uint64) []relayedRingItem {
	n := s.relayedCount
	if n == 0 || len(s.relayedLog) == 0 {
		return nil
	}
	ringCap := len(s.relayedLog)
	startOffset := 0
	if afterSeq > 0 {
		startOffset = sort.Search(n, func(i int) bool {
			return s.relayedLog[(s.relayedHead+i)%ringCap].Seq > afterSeq
		})
	}
	if startOffset >= n {
		return nil
	}
	out := make([]relayedRingItem, n-startOffset)
	for i := startOffset; i < n; i++ {
		out[i-startOffset] = s.relayedLog[(s.relayedHead+i)%ringCap]
	}
	return out
}

func (s *State) readDeltasSinceLocked(afterSeq uint64) []*v1.EntityDelta {
	n := s.deltaCount
	if n == 0 || len(s.deltaLog) == 0 {
		return nil
	}
	ringCap := len(s.deltaLog)
	startOffset := 0
	if afterSeq > 0 {
		startOffset = sort.Search(n, func(i int) bool {
			return s.deltaLog[(s.deltaHead+i)%ringCap].JetstreamSeq > afterSeq
		})
	}
	if startOffset >= n {
		return nil
	}
	out := make([]*v1.EntityDelta, n-startOffset)
	for i := startOffset; i < n; i++ {
		out[i-startOffset] = s.deltaLog[(s.deltaHead+i)%ringCap]
	}
	return out
}

func (s *State) ingestRelayedWALEvent(seq uint64, ev streaming.RelayedWALEvent) {
	if ev.EntityType == "scope_tombstone" || strings.HasSuffix(ev.NATSSubject, ".control") || strings.HasSuffix(ev.NATSSubject, ".approvals") {
		s.forceConsistentAuthzUntilNano.Store(time.Now().Add(6 * time.Second).UnixNano())
	}
	s.mu.Lock()
	if len(s.relayedLog) != MaxDeltaRingSize {
		buf := make([]relayedRingItem, MaxDeltaRingSize)
		if s.relayedCount > 0 && len(s.relayedLog) > 0 {
			keep := min(s.relayedCount, MaxDeltaRingSize)
			start := s.relayedCount - keep
			oldCap := len(s.relayedLog)
			for i := 0; i < keep; i++ {
				buf[i] = s.relayedLog[(s.relayedHead+start+i)%oldCap]
			}
			s.relayedHead = 0
			s.relayedCount = keep
		} else {
			s.relayedHead = 0
			s.relayedCount = 0
		}
		s.relayedLog = buf
	}
	if s.relayedCount < MaxDeltaRingSize {
		writeIdx := (s.relayedHead + s.relayedCount) % MaxDeltaRingSize
		s.relayedLog[writeIdx] = relayedRingItem{Seq: seq, Event: ev}
		s.relayedCount++
		if s.minRelayedSeq == 0 {
			s.minRelayedSeq = seq
		}
	} else {
		s.relayedLog[s.relayedHead] = relayedRingItem{Seq: seq, Event: ev}
		s.relayedHead = (s.relayedHead + 1) % MaxDeltaRingSize
		s.minRelayedSeq = s.relayedLog[s.relayedHead].Seq
	}
	for {
		cur := s.jetstreamSeq.Load()
		if seq <= cur || s.jetstreamSeq.CompareAndSwap(cur, seq) {
			break
		}
	}
	s.notifyDeltaWaitersLocked()
	s.mu.Unlock()
	s.TriggerWebhookForWALEvent(seq, ev)
}

// StartBackgroundLoops launches the single-active NATS KV leader WALRelay, per-ordinal
// Neo4jProjector workers, and a single pod-level JetStream sync fan-out consumer (`Hardening-Q2`).
func (s *State) StartBackgroundLoops(ctx context.Context, logger *slog.Logger) func() {
	if logger == nil {
		logger = slog.Default()
	}
	loopCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup

	if s.PGStore != nil {
		wg.Go(func() { s.runCommandRecovery(loopCtx, logger) })
	}
	if s.WALRelay != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.WALRelay.Run(loopCtx); err != nil && !errors.Is(err, context.Canceled) {
				logger.Warn("wal_relay loop stopped", "error", err)
			}
		}()
	}
	for _, proj := range s.Projectors {
		p := proj
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.Run(loopCtx); err != nil && !errors.Is(err, context.Canceled) {
				logger.Warn("neo4j_projector loop stopped", "projector", p.LeaseKey(), "error", err)
			}
		}()
	}
	if s.StreamBus != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for loopCtx.Err() == nil {
				startSeq := s.jetstreamSeq.Load()
				err := s.StreamBus.RunPodSyncFanout(loopCtx, startSeq, func(seq uint64, ev streaming.RelayedWALEvent) {
					s.ingestRelayedWALEvent(seq, ev)
				})
				if loopCtx.Err() != nil || errors.Is(err, context.Canceled) {
					return
				}
				logger.Warn("pod_sync_fanout loop restarting", "error", err)
				select {
				case <-loopCtx.Done():
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
		}()
	}

	if s.StreamBus != nil && s.Temporal != nil && s.Temporal.IsLive() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for loopCtx.Err() == nil {
				err := s.Temporal.RunJetStreamDispatcher(loopCtx, s.StreamBus.JS, logger)
				if loopCtx.Err() != nil || errors.Is(err, context.Canceled) {
					return
				}
				logger.Warn("temporal_jetstream_dispatcher restarting", "error", err)
				select {
				case <-loopCtx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
			}
		}()
	}

	s.startMilestone3BackgroundLoops(loopCtx, &wg, logger)

	return func() {
		cancel()
		wg.Wait()
	}
}

func (s *State) Close(ctx context.Context) {
	if s == nil {
		return
	}
	if s.Temporal != nil {
		s.Temporal.Close()
	}
	if s.Neo4j != nil {
		s.Neo4j.Close(ctx)
	}
	if s.StreamBus != nil {
		s.StreamBus.Close()
	}
	if s.PGStore != nil {
		s.PGStore.Close()
	}
	if s.Authz != nil {
		_ = s.Authz.Close()
	}
}

func (s *State) RecordZedToken(tok string) {
	if trimmed := strings.TrimSpace(tok); trimmed != "" {
		s.latestZedToken.Store(trimmed)
	}
}

func (s *State) CurrentZedToken() string {
	if v, ok := s.latestZedToken.Load().(string); ok && v != "" {
		return v
	}
	if s.Authz != nil && s.Drivers.Authz == drivers.AuthzSpiceDB {
		if tok := strings.TrimSpace(s.Authz.LatestZedToken()); tok != "" {
			return tok
		}
		return ""
	}
	return fmt.Sprintf("zed-%d", s.zedCounter.Load())
}

func ExtractMinZedToken(h http.Header) string {
	if h == nil {
		return ""
	}
	return strings.TrimSpace(h.Get("X-OpenMSP-Min-Zed-Token"))
}

func clientRoleRank(role string) int {
	switch role {
	case "client_admin":
		return 4
	case "client_it_staff":
		return 3
	case "client_approver":
		return 2
	case "client_requester":
		return 1
	default:
		return 0
	}
}

func (s *State) resolveDynamicOIDCPrincipal(ctx context.Context, subjectID, hintRole, requestedTenantHdr string, now time.Time) (role string, boundTenantID string, err error) {
	if hintRole == "msp_lead" || hintRole == "msp_operator" || hintRole == "compliance_auditor" || hintRole == "system_temporal_worker" {
		return hintRole, "", nil
	}
	if s.Authz == nil {
		return "", "", errors.New("OIDC token missing role/tenant_id claims and Authz engine is unavailable")
	}

	// 1. Check provider-wide SpiceDB permissions when no explicit client_* hint was stamped
	if hintRole == "" {
		provID, _ := s.ProviderIDs()
		for _, cand := range []struct {
			perm string
			role string
		}{
			{"administer_platform", "msp_lead"},
			{"global_triage", "msp_operator"},
			{"audit_hash_chain_metadata", "compliance_auditor"},
		} {
			ok, zed, cErr := s.Authz.CheckPermission(ctx, authz.CheckRequest{
				ResourceType: authz.TypeProviderOrg,
				ResourceID:   provID,
				Permission:   cand.perm,
				SubjectType:  authz.TypeUser,
				SubjectID:    subjectID,
				Consistency:  authz.ConsistencyFullyConsistent,
				Now:          now,
			})
			if cErr != nil {
				return "", "", cErr
			}
			s.RecordZedToken(zed)
			if ok {
				return cand.role, "", nil
			}
		}
	}

	// 2. Resolve authorized client tenants from SpiceDB (`access_client_portal` covers SCIM team#membership & direct grants)
	tids, zed, lErr := s.Authz.LookupAuthorizedTenants(ctx, authz.TypeUser, subjectID, "access_client_portal", authz.ConsistencyFullyConsistent, "", now)
	if lErr != nil {
		return "", "", lErr
	}
	s.RecordZedToken(zed)

	var activeTIDs []string
	for _, tid := range tids {
		t, exists, _ := s.LookupTenantInternal(ctx, tid)
		if exists && t != nil && t.Status == v1.TenantStatus_TENANT_STATUS_ACTIVE && !t.IsProviderRootInfra {
			activeTIDs = append(activeTIDs, tid)
		}
	}
	if len(activeTIDs) == 0 {
		return "", "", errors.New("OIDC subject holds zero active provider or tenant role assignments")
	}
	sort.Strings(activeTIDs)

	selectedTID := activeTIDs[0]
	if trimmedReq := strings.TrimSpace(requestedTenantHdr); trimmedReq != "" {
		resolvedReq := s.ResolveTenantIDContext(ctx, trimmedReq)
		for _, tid := range activeTIDs {
			if tid == resolvedReq {
				selectedTID = tid
				break
			}
		}
	}

	spiceRole := "client_requester"
	for _, cand := range []struct {
		perm string
		role string
	}{
		{"manage_connectors", "client_admin"},
		{"triage_operations", "client_it_staff"},
		{"approve_client_only_remediation", "client_approver"},
	} {
		ok, cZed, cErr := s.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   selectedTID,
			Permission:   cand.perm,
			SubjectType:  authz.TypeUser,
			SubjectID:    subjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if cErr != nil {
			return "", "", cErr
		}
		s.RecordZedToken(cZed)
		if ok {
			spiceRole = cand.role
			break
		}
	}

	if hintRole != "" && clientRoleRank(hintRole) > 0 && clientRoleRank(hintRole) < clientRoleRank(spiceRole) {
		spiceRole = hintRole
	}
	return spiceRole, selectedTID, nil
}

// AuthenticateHeader verifies a signed `Authorization: Bearer <jwt>` header and
// canonicalizes the subject identifier to a deterministic UUID.
// Raw `X-OpenMSP-Actor-*` headers and static PSKs on `:8080` are NEVER trusted, and missing
// credentials fail closed with `CodeUnauthenticated`.
func (s *State) AuthenticateHeader(h http.Header) (CallerPrincipal, error) {
	return s.authenticateHeaderContext(context.Background(), h)
}

func (s *State) authenticateHeaderContext(ctx context.Context, h http.Header) (CallerPrincipal, error) {
	rawAuth := ""
	requestedTenantHdr := ""
	if h != nil {
		rawAuth = strings.TrimSpace(h.Get("Authorization"))
		requestedTenantHdr = strings.TrimSpace(h.Get("X-OpenMSP-Tenant-Id"))
	}
	now := time.Now().UTC()
	claims, err := s.TokenAuth.VerifyBearerHeaderAllowUnbound(rawAuth, now)
	if err != nil {
		return CallerPrincipal{}, connect.NewError(connect.CodeUnauthenticated, err)
	}
	if s.Config.Profile == "production-ha" && claims.Role == "system_temporal_worker" {
		return CallerPrincipal{}, connect.NewError(
			connect.CodeUnauthenticated,
			errors.New("system_temporal_worker Bearer tokens are forbidden on public :8080 in production-ha (use :8443 SPIFFE mTLS)"),
		)
	}
	subjectID := id.CanonicalOrV5("actor", claims.Subject)
	role := strings.TrimSpace(claims.Role)
	boundTenantID := strings.TrimSpace(claims.BoundTenantID)

	isClient := role == "client_admin" || role == "client_it_staff" || role == "client_approver" || role == "client_requester"
	if role == "" || (isClient && boundTenantID == "") {
		resolvedRole, resolvedTenantID, rErr := s.resolveDynamicOIDCPrincipal(ctx, subjectID, role, requestedTenantHdr, now)
		if rErr != nil {
			return CallerPrincipal{}, connect.NewError(connect.CodeUnauthenticated, rErr)
		}
		role = resolvedRole
		boundTenantID = resolvedTenantID
	}
	if s.Config.Profile == "production-ha" && role == "system_temporal_worker" {
		return CallerPrincipal{}, connect.NewError(
			connect.CodeUnauthenticated,
			errors.New("system_temporal_worker is forbidden on public :8080 in production-ha"),
		)
	}
	return CallerPrincipal{
		SubjectID:     subjectID,
		Role:          role,
		BoundTenantID: boundTenantID,
	}, nil
}

// AuthenticateRequest accepts either an in-process `:8443` SPIFFE mTLS `system_temporal_worker`
// context identity (when no Bearer header overrides it) OR a signed `Authorization: Bearer <jwt>`.
func (s *State) AuthenticateRequest(ctx context.Context, h http.Header) (CallerPrincipal, error) {
	if h != nil && strings.TrimSpace(h.Get("Authorization")) != "" {
		return s.authenticateHeaderContext(ctx, h)
	}
	if workerCaller, ok := CallerFromInternalWorkerContext(ctx); ok {
		return workerCaller, nil
	}
	return s.authenticateHeaderContext(ctx, h)
}

func (s *State) InstanceID() string {
	if s == nil || s.instanceID == "" {
		return "cp-singleton"
	}
	return s.instanceID
}

// AcquireShortLeaderLease acquires or renews a short-lived NATS KV lease using the per-pod
// `s.instanceID` (`M4-P0-05`), checking CAS `Update` errors so losing pods never run concurrently.
func (s *State) AcquireShortLeaderLease(ctx context.Context, leaseKey string) bool {
	if s == nil || s.StreamBus == nil || s.StreamBus.LeaderKV == nil {
		return true
	}
	holder := leaseKey + "-" + s.InstanceID()
	if _, kvErr := s.StreamBus.LeaderKV.Create(ctx, leaseKey, []byte(holder)); kvErr == nil {
		return true
	}
	entry, gErr := s.StreamBus.LeaderKV.Get(ctx, leaseKey)
	if gErr != nil || string(entry.Value()) != holder {
		return false
	}
	if _, uErr := s.StreamBus.LeaderKV.Update(ctx, leaseKey, []byte(holder), entry.Revision()); uErr != nil {
		return false
	}
	return true
}

const browserCacheNonceTTL = 12 * time.Hour

func browserCacheKVKey(subjectID string) string {
	clean := strings.TrimSpace(subjectID)
	var sb strings.Builder
	sb.WriteString("nonce.")
	for i := 0; i < len(clean); i++ {
		b := clean[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('_')
		}
	}
	return sb.String()
}

func (s *State) GetOrCreateBrowserCacheNonce(ctx context.Context, subjectID string) (string, error) {
	canonSub := id.CanonicalOrV5("actor", subjectID)
	kvKey := browserCacheKVKey(canonSub)
	if s.StreamBus != nil && s.StreamBus.BrowserCacheKV != nil {
		if entry, gErr := s.StreamBus.BrowserCacheKV.Get(ctx, kvKey); gErr == nil && len(entry.Value()) > 0 {
			return string(entry.Value()), nil
		}
		raw := make([]byte, 16)
		if _, rErr := io.ReadFull(rand.Reader, raw); rErr != nil {
			return "", rErr
		}
		cand := hex.EncodeToString(raw)
		if _, cErr := s.StreamBus.BrowserCacheKV.Create(ctx, kvKey, []byte(cand)); cErr == nil {
			return cand, nil
		}
		if entry, gErr := s.StreamBus.BrowserCacheKV.Get(ctx, kvKey); gErr == nil && len(entry.Value()) > 0 {
			return string(entry.Value()), nil
		}
		return cand, nil
	}

	now := time.Now().UTC()
	s.browserCacheMu.Lock()
	defer s.browserCacheMu.Unlock()
	if cur, ok := s.browserCacheNonces[canonSub]; ok && now.Before(cur.expiresAt) && cur.nonce != "" {
		return cur.nonce, nil
	}
	raw := make([]byte, 16)
	if _, rErr := io.ReadFull(rand.Reader, raw); rErr != nil {
		return "", rErr
	}
	cand := hex.EncodeToString(raw)
	s.browserCacheNonces[canonSub] = browserCacheNonceEntry{
		nonce:     cand,
		expiresAt: now.Add(browserCacheNonceTTL),
	}
	return cand, nil
}

func (s *State) RotateBrowserCacheNonce(ctx context.Context, subjectID string) {
	canonSub := id.CanonicalOrV5("actor", subjectID)
	if s.StreamBus != nil && s.StreamBus.BrowserCacheKV != nil {
		_ = s.StreamBus.BrowserCacheKV.Delete(ctx, browserCacheKVKey(canonSub))
	}
	s.browserCacheMu.Lock()
	delete(s.browserCacheNonces, canonSub)
	s.browserCacheMu.Unlock()
}

// DeriveBrowserCacheKey derives a deterministic 32-byte `AES-256-GCM` browser cache key per
// `(storeEpochID, subjectID, volatile 12h NATS KV nonce)` via OpenBao Transit HMAC + HKDF-SHA256
// (`M4-P0-09`), so sibling tabs and page reloads across any Control Plane pod share the exact
// same RAM-only key while `POST /auth/logout` or 12h expiry cryptographically shreds disk ciphertexts.
func (s *State) DeriveBrowserCacheKey(ctx context.Context, subjectID string) ([]byte, error) {
	canonSub := id.CanonicalOrV5("actor", subjectID)
	nonce, err := s.GetOrCreateBrowserCacheNonce(ctx, canonSub)
	if err != nil {
		return nil, err
	}
	ikmFrame := fmt.Sprintf("openmsp.browser-cache-ikm.v1|%s|%s|%s", s.storeEpochID, canonSub, nonce)
	var ikm []byte
	if s.KMS != nil {
		sig, kErr := s.KMS.SignAuditFrame(ctx, []byte(ikmFrame))
		if kErr != nil {
			return nil, kErr
		}
		ikm = []byte(sig)
	} else {
		ikm = []byte(ikmFrame)
	}
	// HKDF-SHA256 (RFC 5869) Extract + Expand (L = 32 bytes)
	extractMAC := hmac.New(sha256.New, []byte("openmsp.browser-cache-salt.v1|"+s.storeEpochID))
	_, _ = extractMAC.Write(ikm)
	prk := extractMAC.Sum(nil)

	expandMAC := hmac.New(sha256.New, prk)
	_, _ = expandMAC.Write([]byte("openmsp.browser-cache-aes256gcm.v1|" + canonSub))
	_, _ = expandMAC.Write([]byte{0x01})
	return expandMAC.Sum(nil), nil
}

// PurgeTenantS3Attachments deletes every S3 attachment object under `tenants/<tenantID>/attachments/`
// (plus any DB-tracked keys) fail-closed before marking a tenant `shredded` (`M4-P0-02`).
func (s *State) PurgeTenantS3Attachments(ctx context.Context, sess postgres.SessionContext, tenantID string) error {
	if s == nil || s.ObjectStore == nil {
		return errors.New("attachment storage unavailable")
	}
	keySet := make(map[string]bool)
	prefix := fmt.Sprintf("tenants/%s/attachments/", tenantID)
	listed, err := s.ObjectStore.ListObjects(ctx, s.ObjectStore.AttachmentsBucket(), prefix)
	if err != nil {
		return fmt.Errorf("list S3 attachments for tenant %s: %w", tenantID, err)
	}
	for _, item := range listed {
		if strings.TrimSpace(item.Key) != "" {
			keySet[item.Key] = true
		}
	}
	if s.PGStore != nil {
		dbKeys, kErr := s.PGStore.ListTenantAttachmentObjectKeys(ctx, sess, tenantID)
		if kErr != nil {
			return fmt.Errorf("query PostgreSQL attachment keys for tenant %s: %w", tenantID, kErr)
		}
		for _, k := range dbKeys {
			if strings.TrimSpace(k) != "" {
				keySet[k] = true
			}
		}
	}
	for k := range keySet {
		if !strings.HasPrefix(k, prefix) {
			return errors.New("attachment outside tenant prefix")
		}
		if dErr := s.ObjectStore.DeleteObject(ctx, s.ObjectStore.AttachmentsBucket(), k); dErr != nil {
			return fmt.Errorf("delete S3 attachment %s during tenant shred: %w", k, dErr)
		}
	}
	if s.PGStore != nil {
		if rErr := s.PGStore.DeleteTenantAttachmentRows(ctx, sess, tenantID); rErr != nil {
			return fmt.Errorf("delete PostgreSQL attachment rows for tenant %s: %w", tenantID, rErr)
		}
	}
	return nil
}

func (s *State) nextID(_ string) string {
	s.idCounter.Add(1)
	return id.NewV7()
}

func (s *State) setProviderIDs(prov *v1.Provider) {
	if prov == nil {
		return
	}
	pair := [2]string{prov.Id, prov.RootInfraTenantId}
	s.providerIDs.Store(&pair)
}

func (s *State) ProviderMetadata(ctx context.Context) (*v1.Provider, error) {
	if s.PGStore != nil {
		prov, err := s.PGStore.GetRootProvider(ctx)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.provider = prov
		s.mu.Unlock()
		s.setProviderIDs(prov)
		return proto.Clone(prov).(*v1.Provider), nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.provider == nil {
		return nil, errors.New("provider not initialized")
	}
	return proto.Clone(s.provider).(*v1.Provider), nil
}

func (s *State) ProviderIDs() (providerID, rootInfraTenantID string) {
	if pair := s.providerIDs.Load(); pair != nil && pair[0] != "" {
		return pair[0], pair[1]
	}
	return id.DemoProviderNordicCloudID, id.DemoTenantSharedInfraID
}

// ResolveTenantIDLocked resolves either a canonical tenant UUID or a tenant slug in memory mode.
func (s *State) ResolveTenantIDLocked(idOrSlug string) string {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return ""
	}
	if _, ok := s.tenants[trimmed]; ok {
		return trimmed
	}
	for tid, t := range s.tenants {
		if strings.EqualFold(t.Slug, trimmed) {
			return tid
		}
	}
	return trimmed
}

// LookupTenantInternal resolves a tenant record by UUID or slug from PostgreSQL (or memory mode)
// strictly for internal existence/shredded/governance checks BEFORE authorization returns data to callers.
func (s *State) LookupTenantInternal(ctx context.Context, idOrSlug string) (*v1.Tenant, bool, error) {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return nil, false, nil
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		t, err := s.PGStore.GetTenantByIDOrSlug(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		}, trimmed)
		if err != nil {
			return nil, false, nil
		}
		return t, true, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tid := s.ResolveTenantIDLocked(trimmed)
	t, ok := s.tenants[tid]
	if !ok {
		return nil, false, nil
	}
	return proto.Clone(t).(*v1.Tenant), true, nil
}

func (s *State) ResolveTenantIDContext(ctx context.Context, idOrSlug string) string {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return ""
	}
	if t, ok, _ := s.LookupTenantInternal(ctx, trimmed); ok && t != nil {
		return t.Id
	}
	return trimmed
}

// ResolveTeamIDLocked resolves a team UUID or slug within a tenant in memory mode.
func (s *State) ResolveTeamIDLocked(tenantID, teamIDOrSlug string) string {
	trimmed := strings.TrimSpace(teamIDOrSlug)
	if trimmed == "" {
		return ""
	}
	slugCandidate := strings.TrimPrefix(trimmed, "team-")
	for _, tm := range s.teams[tenantID] {
		if tm.Id == trimmed || strings.EqualFold(tm.Slug, trimmed) || strings.EqualFold(tm.Slug, slugCandidate) {
			return tm.Id
		}
	}
	return ""
}

func (s *State) ResolveTeamIDContext(ctx context.Context, sess postgres.SessionContext, tenantID, teamIDOrSlug string) string {
	trimmed := strings.TrimSpace(teamIDOrSlug)
	if trimmed == "" {
		return ""
	}
	if s.PGStore != nil {
		teams, err := s.PGStore.ListTeamsByTenant(ctx, sess, tenantID)
		if err != nil {
			return ""
		}
		slugCandidate := strings.TrimPrefix(trimmed, "team-")
		for _, tm := range teams {
			if tm.Id == trimmed || strings.EqualFold(tm.Slug, trimmed) || strings.EqualFold(tm.Slug, slugCandidate) {
				return tm.Id
			}
		}
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ResolveTeamIDLocked(tenantID, trimmed)
}

func (s *State) nextConsistency() *v1.ConsistencyMetadata {
	zed := s.zedCounter.Add(1)
	zedTok := s.CurrentZedToken()
	if zedTok == "" && s.Drivers.Authz != drivers.AuthzSpiceDB {
		zedTok = fmt.Sprintf("zed-%d", zed)
	}
	seq := s.jetstreamSeq.Load()
	return &v1.ConsistencyMetadata{
		StoreEpochId:    s.storeEpochID,
		SpicedbZedToken: zedTok,
		JetstreamSeq:    seq,
		TraceId:         fmt.Sprintf("tr-%d", zed),
	}
}

func (s *State) currentConsistency() *v1.ConsistencyMetadata {
	return &v1.ConsistencyMetadata{
		StoreEpochId:    s.storeEpochID,
		SpicedbZedToken: s.CurrentZedToken(),
		JetstreamSeq:    s.jetstreamSeq.Load(),
		TraceId:         fmt.Sprintf("tr-%d", s.zedCounter.Load()),
	}
}

func sessionFromAuthMap(caller CallerPrincipal, authTenants map[string]bool, providerID, writeTenantID string) postgres.SessionContext {
	scope := postgres.MapRoleToScopeMode(caller.Role)
	authList := make([]string, 0, len(authTenants)+1)
	seen := make(map[string]bool, len(authTenants)+1)
	for tid, ok := range authTenants {
		if ok && tid != "" && !seen[tid] {
			seen[tid] = true
			authList = append(authList, tid)
		}
	}
	if scope == "compliance_auditor" && writeTenantID != "" && !seen[writeTenantID] {
		authList = append(authList, writeTenantID)
	}
	sort.Strings(authList)
	if providerID == "" {
		providerID = id.DemoProviderNordicCloudID
	}
	return postgres.SessionContext{
		ScopeMode:           scope,
		ActorRole:           strings.TrimSpace(caller.Role),
		ActorPseudonymID:    id.CanonicalOrV5("actor", caller.SubjectID),
		ProviderID:          providerID,
		AuthorizedTenantIDs: authList,
		WriteTenantID:       writeTenantID,
	}
}

func (s *State) SessionForCallerLocked(caller CallerPrincipal, writeTenantID string) postgres.SessionContext {
	provID := id.DemoProviderNordicCloudID
	if s.provider != nil && s.provider.Id != "" {
		provID = s.provider.Id
	}
	return sessionFromAuthMap(caller, s.authorizedTenantMapLocked(caller), provID, writeTenantID)
}

func permToSpicePermission(perm Permission, caller CallerPrincipal) string {
	switch perm {
	case PermReadPortal, PermCreateTicketOrOrder:
		return "access_client_portal"
	case PermReadOperational:
		return "read_operational"
	case PermManageWorkItemOps:
		return "triage_operations"
	case PermManageTenantAdmin:
		return "manage_layer2_blueprint_overrides"
	case PermManageConnectors:
		return "manage_connectors"
	case PermAgentExecution:
		if caller.IsWorker() {
			return "execute_as_tenant_agent"
		}
		return "msp_operator"
	default:
		return "manage_layer2_blueprint_overrides"
	}
}

func callerSubjectType(caller CallerPrincipal) string {
	if caller.IsWorker() {
		return authz.TypeAgentPrincipal
	}
	return authz.TypeUser
}

// CheckPermissionContext verifies JWT tenant binding, rejects shredded/nonexistent tenants,
// and evaluates real SpiceDB Zanzibar (`at_least_as_fresh(zed_token)` on reads, `fully_consistent`
// on mutations) when `AuthzSpiceDB` is enabled — completely stateless across pods (`Hardening-Q1`/`Q6`).
func (s *State) CheckPermissionContext(ctx context.Context, caller CallerPrincipal, tenantID string, perm Permission, fullyConsistent bool, minZedTokens ...string) error {
	if strings.TrimSpace(tenantID) == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	// Hardening-Q6 role fence before external roundtrips:
	switch perm {
	case PermReadOperational:
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q cannot access operational telemetry, topology, alarms, or delta streams", caller.Role))
		}
	case PermManageWorkItemOps:
		if caller.Role == "client_requester" || caller.Role == "client_approver" || caller.Role == "compliance_auditor" {
			return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q cannot execute operator state transitions, topology assertions, or alarm mutations", caller.Role))
		}
	case PermManageTenantAdmin, PermManageConnectors:
		if !caller.IsMSP() && caller.Role != "client_admin" {
			return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not authorized for tenant administration", caller.Role))
		}
	case PermAgentExecution:
		if !caller.IsWorker() && !caller.IsMSP() {
			return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q cannot drive agent execution workflows", caller.Role))
		}
	case PermReadPortal, PermCreateTicketOrOrder:
		if caller.Role == "compliance_auditor" {
			return connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor is restricted to AuditService metadata verification"))
		}
	}

	if (caller.IsClientRole() || caller.Role == "agent_worker") && caller.BoundTenantID != tenantID {
		return connect.NewError(connect.CodePermissionDenied, errors.New("JWT tenant binding mismatch"))
	}
	if caller.Role == "system_temporal_worker" && caller.BoundTenantID != "" && caller.BoundTenantID != tenantID {
		return connect.NewError(connect.CodePermissionDenied, errors.New("system_temporal_worker JWT tenant binding mismatch"))
	}

	useSpice := s.Drivers.Authz == drivers.AuthzSpiceDB && s.Authz != nil
	if !useSpice && s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.CheckPermissionLocked(caller, tenantID, perm)
	}

	t, exists, _ := s.LookupTenantInternal(ctx, tenantID)
	if !exists || t == nil {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("tenant %q not found", tenantID))
	}
	if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("tenant %q has been cryptographically shredded", tenantID))
	}

	if !useSpice {
		return nil
	}

	minZed := ""
	for _, mz := range minZedTokens {
		if strings.TrimSpace(mz) != "" {
			minZed = strings.TrimSpace(mz)
			break
		}
	}
	if minZed == "" {
		minZed = s.CurrentZedToken()
	}
	mode := authz.ConsistencyAtLeastAsFresh
	if fullyConsistent || minZed == "" || s.forceConsistentAuthzUntilNano.Load() > time.Now().UnixNano() {
		mode = authz.ConsistencyFullyConsistent
	}
	spicePerm := permToSpicePermission(perm, caller)
	allowed, checkedZed, cErr := s.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   t.Id,
		Permission:   spicePerm,
		SubjectType:  callerSubjectType(caller),
		SubjectID:    caller.SubjectID,
		Consistency:  mode,
		MinZedToken:  minZed,
		Now:          time.Now().UTC(),
	})
	if cErr != nil {
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("SpiceDB authorization check failed closed: %w", cErr))
	}
	s.RecordZedToken(checkedZed)
	if !allowed {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("SpiceDB denied %s on tenant %q", spicePerm, t.Id))
	}
	return nil
}

// AuthorizedTenantMapContext evaluates SpiceDB `LookupAuthorizedTenants` (excluding shredded tenants)
// when `AuthzSpiceDB` is active, or falls back to in-memory `CanAccessTenantLocked` in memory mode.
func (s *State) AuthorizedTenantMapContext(ctx context.Context, caller CallerPrincipal, perm Permission, fullyConsistent bool, minZedToken string) (map[string]bool, error) {
	if perm == PermReadOperational && (caller.Role == "client_requester" || caller.Role == "compliance_auditor") {
		return map[string]bool{}, nil
	}
	useSpice := s.Drivers.Authz == drivers.AuthzSpiceDB && s.Authz != nil
	if !useSpice && s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.authorizedTenantMapLocked(caller), nil
	}

	out := make(map[string]bool)
	if useSpice {
		minZed := strings.TrimSpace(minZedToken)
		if minZed == "" {
			minZed = s.CurrentZedToken()
		}
		mode := authz.ConsistencyAtLeastAsFresh
		if fullyConsistent || minZed == "" || s.forceConsistentAuthzUntilNano.Load() > time.Now().UnixNano() {
			mode = authz.ConsistencyFullyConsistent
		}
		spicePerm := permToSpicePermission(perm, caller)
		if caller.Role == "compliance_auditor" {
			spicePerm = "read_audit_chain_metadata"
		}
		tids, zed, err := s.Authz.LookupAuthorizedTenants(ctx, callerSubjectType(caller), caller.SubjectID, spicePerm, mode, minZed, time.Now().UTC())
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("SpiceDB LookupAuthorizedTenants failed closed: %w", err))
		}
		s.RecordZedToken(zed)
		for _, tid := range tids {
			if (caller.IsClientRole() || caller.Role == "agent_worker") && caller.BoundTenantID != tid {
				continue
			}
			if caller.Role == "system_temporal_worker" && caller.BoundTenantID != "" && caller.BoundTenantID != tid {
				continue
			}
			out[tid] = true
		}
	} else if caller.BoundTenantID != "" {
		out[caller.BoundTenantID] = true
	}

	if s.PGStore != nil && len(out) > 0 {
		provID, _ := s.ProviderIDs()
		activeTenants, err := s.PGStore.ListTenants(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("verify active tenants failed closed: %w", err))
		}
		activeSet := make(map[string]bool, len(activeTenants))
		for _, t := range activeTenants {
			if t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
				activeSet[t.Id] = true
			}
		}
		for tid := range out {
			if !activeSet[tid] {
				delete(out, tid)
			}
		}
	}
	return out, nil
}

// SessionForCallerContext constructs a transaction-scoped PostgreSQL RLS `SessionContext`
// populated purely from live SpiceDB `LookupAuthorizedTenants` (never from stale pod RAM!).
func (s *State) SessionForCallerContext(ctx context.Context, caller CallerPrincipal, perm Permission, writeTenantID string, fullyConsistent bool, minZedTokens ...string) (postgres.SessionContext, error) {
	minZed := ""
	for _, mz := range minZedTokens {
		if strings.TrimSpace(mz) != "" {
			minZed = strings.TrimSpace(mz)
			break
		}
	}
	authMap, err := s.AuthorizedTenantMapContext(ctx, caller, perm, fullyConsistent, minZed)
	if err != nil {
		return postgres.SessionContext{}, err
	}
	provID, _ := s.ProviderIDs()
	sess := sessionFromAuthMap(caller, authMap, provID, writeTenantID)

	if caller.Role == "client_requester" && s.Authz != nil {
		mode := authz.ConsistencyAtLeastAsFresh
		tok := minZed
		if tok == "" {
			tok = s.CurrentZedToken()
		}
		if fullyConsistent || tok == "" || s.forceConsistentAuthzUntilNano.Load() > time.Now().UnixNano() {
			mode = authz.ConsistencyFullyConsistent
		}
		if wiIDs, zed, lErr := s.Authz.LookupAuthorizedResources(ctx, authz.TypeWorkItem, authz.TypeUser, caller.SubjectID, "view", mode, tok, time.Now().UTC()); lErr == nil {
			s.RecordZedToken(zed)
			sess.RequesterVisibleWorkItemIDs = wiIDs
		}
	}
	return sess, nil
}

// SyncWorkItemAuthzTuples keeps SpiceDB `work_item` relationships synchronized with PostgreSQL / memory mutations.
func (s *State) SyncWorkItemAuthzTuples(ctx context.Context, wi *v1.WorkItem) error {
	if s.Authz == nil || wi == nil || wi.Id == "" || wi.TenantId == "" {
		return nil
	}
	rels := []authz.Relationship{
		{ResourceType: authz.TypeWorkItem, ResourceID: wi.Id, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: wi.TenantId},
	}
	if reqID := strings.TrimSpace(wi.RequesterPseudonymId); reqID != "" {
		rels = append(rels, authz.Relationship{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Relation:     "requester",
			SubjectType:  authz.TypeUser,
			SubjectID:    id.CanonicalOrV5("actor", reqID),
		})
	}
	if suID := strings.TrimSpace(wi.SubUnitId); suID != "" && id.IsUUID(suID) {
		rels = append(rels, authz.Relationship{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Relation:     "sub_unit",
			SubjectType:  authz.TypeSubUnit,
			SubjectID:    suID,
		})
	}
	if teamID := strings.TrimSpace(wi.AssignedTeamId); teamID != "" && id.IsUUID(teamID) {
		rels = append(rels, authz.Relationship{
			ResourceType:    authz.TypeWorkItem,
			ResourceID:      wi.Id,
			Relation:        "assigned_team",
			SubjectType:     authz.TypeTeam,
			SubjectID:       teamID,
			SubjectRelation: "membership",
		})
	}
	if assigneeID := strings.TrimSpace(wi.AssigneePseudonymId); assigneeID != "" {
		rels = append(rels, authz.Relationship{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Relation:     "assignee",
			SubjectType:  authz.TypeUser,
			SubjectID:    id.CanonicalOrV5("actor", assigneeID),
		})
	}
	return s.updateRelationships(ctx, wi.TenantId, rels, false)
}

// CanCallerViewWorkItem enforces both vertical `VisibilityTier` boundaries AND `Hardening-Q6`
// horizontal requester isolation (`client_requester` can ONLY read `PUBLIC_REQUESTER` work items
// where they are the `requester_pseudonym_id` or hold an explicit SpiceDB `work_item#view` grant).
func (s *State) CanCallerViewWorkItem(ctx context.Context, caller CallerPrincipal, wi *v1.WorkItem) bool {
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return false
	}
	if caller.Role != "client_requester" {
		return true
	}
	if wi.Visibility != v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER || caller.BoundTenantID != wi.TenantId {
		return false
	}
	if id.CanonicalOrV5("actor", wi.RequesterPseudonymId) == caller.SubjectID {
		return true
	}
	if s.Authz != nil {
		mode := authz.ConsistencyAtLeastAsFresh
		minZed := s.CurrentZedToken()
		if minZed == "" || s.forceConsistentAuthzUntilNano.Load() > time.Now().UnixNano() {
			mode = authz.ConsistencyFullyConsistent
		}
		allowed, zed, err := s.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeWorkItem,
			ResourceID:   wi.Id,
			Permission:   "view",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  mode,
			MinZedToken:  minZed,
			Now:          time.Now().UTC(),
		})
		if err == nil {
			s.RecordZedToken(zed)
			return allowed
		}
	}
	return false
}

// ComputeBlastRadiusContext routes `TEMPLATE B` to a caught-up Active-Standby Neo4j 5.26 pod
// when `Graph == GraphNeo4j`, failing closed (`TargetIsStale = true`, `HasStaleTopologyHop = true`)
// onto PostgreSQL `graph_snapshots` if all Neo4j pods are down or lagging (**M2-Q5** / **Hardening-Q4**).
func (s *State) ComputeBlastRadiusContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	targetTenantID string,
	targetURIs []string,
	authTenants map[string]bool,
	now time.Time,
) graph.BlastRadiusReport {
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		rep, err := s.Neo4j.ComputeBlastRadius(ctx, targetTenantID, targetURIs, authTenants, now)
		if err == nil {
			return rep
		}
		if s.PGStore != nil {
			provID, _ := s.ProviderIDs()
			sess := sessionFromAuthMap(caller, authTenants, provID, "")
			if fbRep, fbErr := s.PGStore.ComputeFallbackBlastRadius(ctx, sess, rootInfraID, targetTenantID, targetURIs, now); fbErr == nil {
				return fbRep
			}
		}
		return graph.ForceStaleBlastRadiusReport(s.Graph.ComputeBlastRadius(targetTenantID, targetURIs, authTenants, now))
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		if fbRep, fbErr := s.PGStore.ComputeFallbackBlastRadius(ctx, sess, rootInfraID, targetTenantID, targetURIs, now); fbErr == nil {
			return fbRep
		}
	}
	return s.Graph.ComputeBlastRadius(targetTenantID, targetURIs, authTenants, now)
}

// CorrelateRecentChangesContext routes `TEMPLATE C` to Neo4j 5.26 when enabled, with
// automatic fallback to PostgreSQL `graph_snapshots`.
func (s *State) CorrelateRecentChangesContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	tenantID string,
	originURI string,
	authTenants map[string]bool,
	lookback time.Duration,
	maxHops int,
	now time.Time,
) []graph.CorrelatedChange {
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		changes, err := s.Neo4j.CorrelateRecentChanges(ctx, tenantID, originURI, authTenants, lookback, maxHops, now)
		if err == nil {
			return changes
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		if fb, fbErr := s.PGStore.CorrelateFallbackRecentChanges(ctx, sess, rootInfraID, tenantID, originURI, lookback, maxHops, now); fbErr == nil {
			return fb
		}
	}
	return s.Graph.CorrelateRecentChanges(tenantID, originURI, authTenants, lookback, maxHops, now)
}

// SubgraphForURIsContext serves subgraph nodes/edges from Neo4j 5.26 with automatic fallback
// to PostgreSQL `graph_snapshots` (`Hardening-Q4`).
func (s *State) SubgraphForURIsContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	authTenants map[string]bool,
	uris []string,
	now time.Time,
) ([]graph.NodeSnapshot, []graph.EdgeSnapshot) {
	if len(uris) == 0 {
		return nil, nil
	}
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		if nodes, edges, err := s.Neo4j.SubgraphForURIs(ctx, authTenants, uris); err == nil {
			return nodes, edges
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		if nodes, edges, err := s.PGStore.SubgraphForURIsFallback(ctx, sess, rootInfraID, uris, now); err == nil {
			return nodes, edges
		}
	}
	return s.Graph.SubgraphForURIs(authTenants, uris)
}

// SubgraphFromRootContext serves `TopologyService.GetServiceSubgraph` from Neo4j 5.26 with
// automatic fallback to PostgreSQL `graph_snapshots` (`Hardening-Q4`).
func (s *State) SubgraphFromRootContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	tenantID string,
	rootURI string,
	authTenants map[string]bool,
	maxDepth int,
	now time.Time,
) ([]graph.NodeSnapshot, []graph.EdgeSnapshot) {
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		if nodes, edges, err := s.Neo4j.SubgraphFromRoot(ctx, tenantID, rootURI, authTenants, maxDepth); err == nil {
			return nodes, edges
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		if nodes, edges, err := s.PGStore.SubgraphFromRootFallback(ctx, sess, rootInfraID, tenantID, rootURI, maxDepth, now); err == nil {
			return nodes, edges
		}
	}
	return s.Graph.SubgraphFromRoot(tenantID, rootURI, authTenants, maxDepth)
}

func (s *State) BuildAuditInput(tenantID string, caller CallerPrincipal, action, targetURI string, payload any) postgres.AuditAppendInput {
	zedNum := s.zedCounter.Add(1)
	zedTok := s.CurrentZedToken()
	if zedTok == "" && s.Drivers.Authz != drivers.AuthzSpiceDB {
		zedTok = fmt.Sprintf("zed-%d", zedNum)
	}
	return postgres.AuditAppendInput{
		TenantID:         tenantID,
		ActorPseudonymID: caller.SubjectID,
		ActorKind:        caller.Role,
		Action:           action,
		TargetURI:        targetURI,
		SpiceDBZedToken:  zedTok,
		OPADecisionID:    fmt.Sprintf("opa-%d", zedNum),
		TraceID:          fmt.Sprintf("trace-%d", zedNum),
		ForensicPayload:  payload,
	}
}

// AppendAuditContext seals an immutable chain-bound OpenBao-HMAC JCS audit record in PostgreSQL
// when `PGStore != nil` (failing closed on DB/KMS errors, never falling back to local RAM!).
func (s *State) AppendAuditContext(ctx context.Context, sess postgres.SessionContext, tenantID string, caller CallerPrincipal, action, targetURI string, payload any) (*v1.AuditSeal, error) {
	in := s.BuildAuditInput(tenantID, caller, action, targetURI, payload)
	if s.PGStore != nil {
		pEntry, err := s.PGStore.AppendAuditEntry(ctx, sess, in)
		if err != nil {
			return nil, fmt.Errorf("seal audit entry in PostgreSQL: %w", err)
		}
		return auditEntryToProto(pEntry), nil
	}
	entry, err := s.AuditLedger.Append(audit.AppendInput{
		TenantID:         in.TenantID,
		ActorPseudonymID: in.ActorPseudonymID,
		ActorKind:        in.ActorKind,
		Action:           in.Action,
		TargetURI:        in.TargetURI,
		SpiceDBZedToken:  in.SpiceDBZedToken,
		OPADecisionID:    in.OPADecisionID,
		TraceID:          in.TraceID,
		ForensicPayload:  in.ForensicPayload,
	})
	if err != nil {
		return nil, err
	}
	return auditEntryToProto(entry), nil
}

func (s *State) appendAuditLocked(tenantID string, caller CallerPrincipal, action, targetURI string, payload any) *v1.AuditSeal {
	zedNum := s.zedCounter.Add(1)
	zedTok := s.CurrentZedToken()
	if zedTok == "" {
		zedTok = fmt.Sprintf("zed-%d", zedNum)
	}
	if s.PGStore != nil {
		sess := s.SessionForCallerLocked(caller, tenantID)
		pEntry, pErr := s.PGStore.AppendAuditEntry(context.Background(), sess, postgres.AuditAppendInput{
			TenantID:         tenantID,
			ActorPseudonymID: caller.SubjectID,
			ActorKind:        caller.Role,
			Action:           action,
			TargetURI:        targetURI,
			SpiceDBZedToken:  zedTok,
			OPADecisionID:    fmt.Sprintf("opa-%d", zedNum),
			TraceID:          fmt.Sprintf("trace-%d", zedNum),
			ForensicPayload:  payload,
		})
		if pErr == nil {
			return auditEntryToProto(pEntry)
		}
		return nil
	}
	entry, err := s.AuditLedger.Append(audit.AppendInput{
		TenantID:         tenantID,
		ActorPseudonymID: caller.SubjectID,
		ActorKind:        caller.Role,
		Action:           action,
		TargetURI:        targetURI,
		SpiceDBZedToken:  zedTok,
		OPADecisionID:    "opa-" + zedTok,
		TraceID:          "trace-" + zedTok,
		ForensicPayload:  payload,
	})
	if err != nil {
		return nil
	}
	return auditEntryToProto(entry)
}

func auditEntryToProto(e audit.Entry) *v1.AuditSeal {
	return &v1.AuditSeal{
		TenantId:            e.TenantID,
		TenantSeq:           e.TenantSeq,
		ActorPseudonymId:    e.ActorPseudonymID,
		ActorKind:           e.ActorKind,
		Action:              e.Action,
		TargetUri:           e.TargetURI,
		JcsPayloadSha256:    e.JCSPayloadSHA256,
		StoredPayloadSha256: e.StoredPayloadSHA256,
		OpenbaoTransitHmac:  e.OpenBaoTransitHMAC,
		OccurredEpochUs:     e.OccurredEpochUS,
		PrevHash:            e.PrevHash,
		EntryHash:           e.EntryHash,
		TraceId:             e.TraceID,
	}
}

func (s *State) emitDeltaLocked(tenantID string, coll v1.SyncCollection, entityID string, version int64, kind v1.DeltaKind, payload any) uint64 {
	seq := s.jetstreamSeq.Add(1)
	t := s.tenants[tenantID]
	ramOnly := t != nil && t.GetAutonomyGovernance().GetRequireJitForMsp()

	d := &v1.EntityDelta{
		JetstreamSeq:     seq,
		TenantId:         tenantID,
		Collection:       coll,
		EntityId:         entityID,
		EntityVersion:    version,
		Kind:             kind,
		EphemeralRamOnly: ramOnly,
		EmittedAt:        timestamppb.Now(),
	}
	switch p := payload.(type) {
	case *v1.WorkItem:
		d.Payload = &v1.EntityDelta_WorkItem{WorkItem: proto.Clone(p).(*v1.WorkItem)}
		d.EnvelopeKind = v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL
	case *v1.Alarm:
		d.Payload = &v1.EntityDelta_Alarm{Alarm: proto.Clone(p).(*v1.Alarm)}
		d.EnvelopeKind = v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL
	case *v1.ApprovalRequestSummary:
		d.Payload = &v1.EntityDelta_Approval{Approval: proto.Clone(p).(*v1.ApprovalRequestSummary)}
		d.EnvelopeKind = v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL
	case *v1.CfsHealthSummary:
		d.Payload = &v1.EntityDelta_CfsHealth{CfsHealth: proto.Clone(p).(*v1.CfsHealthSummary)}
		d.EnvelopeKind = v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL
	case []*v1.SlaTimerSnapshot:
		clonedTimers := make([]*v1.SlaTimerSnapshot, 0, len(p))
		for _, tm := range p {
			if tm != nil {
				clonedTimers = append(clonedTimers, proto.Clone(tm).(*v1.SlaTimerSnapshot))
			}
		}
		d.SlaTimers = clonedTimers
		d.EnvelopeKind = v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_SLA_TIMER_UPDATE
	}
	if len(s.deltaLog) != MaxDeltaRingSize {
		buf := make([]*v1.EntityDelta, MaxDeltaRingSize)
		if s.deltaCount > 0 && len(s.deltaLog) > 0 {
			keep := min(s.deltaCount, MaxDeltaRingSize)
			start := s.deltaCount - keep
			oldCap := len(s.deltaLog)
			for i := 0; i < keep; i++ {
				buf[i] = s.deltaLog[(s.deltaHead+start+i)%oldCap]
			}
			s.deltaHead = 0
			s.deltaCount = keep
		} else {
			s.deltaHead = 0
			s.deltaCount = 0
		}
		s.deltaLog = buf
	}
	if s.deltaCount < MaxDeltaRingSize {
		writeIdx := (s.deltaHead + s.deltaCount) % MaxDeltaRingSize
		s.deltaLog[writeIdx] = d
		s.deltaCount++
		if s.minRetainedSeq == 0 {
			s.minRetainedSeq = d.JetstreamSeq
		}
	} else {
		s.deltaLog[s.deltaHead] = d
		s.deltaHead = (s.deltaHead + 1) % MaxDeltaRingSize
		s.minRetainedSeq = s.deltaLog[s.deltaHead].JetstreamSeq
	}
	s.notifyDeltaWaitersLocked()
	if msg, ok := payload.(proto.Message); ok {
		s.TriggerWebhookForMemoryDeltaLocked(tenantID, coll, seq, msg)
	}
	return seq
}

// CanAccessTenantLocked enforces SpiceDB operational data-plane boundaries in memory mode.
func (s *State) CanAccessTenantLocked(caller CallerPrincipal, tenantID string) bool {
	t, exists := s.tenants[tenantID]
	if !exists || t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return false
	}
	if caller.IsClientRole() {
		return caller.BoundTenantID != "" && caller.BoundTenantID == tenantID
	}
	if caller.Role == "agent_worker" {
		return caller.BoundTenantID != "" && caller.BoundTenantID == tenantID
	}
	if caller.Role == "system_temporal_worker" {
		if caller.BoundTenantID != "" && caller.BoundTenantID != tenantID {
			return false
		}
		if !t.GetAutonomyGovernance().GetRequireJitForMsp() {
			return true
		}
		for _, pr := range s.partyRoles[tenantID] {
			if pr != nil && pr.Status != "REVOKED" && pr.SpicedbRelation == "active_agent" && id.CanonicalOrV5("actor", pr.EngagedSubjectId) == caller.SubjectID {
				return true
			}
		}
		return false
	}
	if caller.IsMSP() {
		if t.GetAutonomyGovernance().GetRequireJitForMsp() {
			gk := tenantID + "|" + caller.SubjectID
			g, ok := s.jitGrants[gk]
			if !ok || g.State != v1.JitGrantState_JIT_GRANT_STATE_ACTIVE || time.Now().UTC().After(g.ExpiresAt) {
				return false
			}
		}
		return true
	}
	return false
}

// CheckPermissionLocked enforces fine-grained action authorization aligned 1:1
// with `schemas/spicedb/schema.zed` in memory mode.
func (s *State) CheckPermissionLocked(caller CallerPrincipal, tenantID string, perm Permission) error {
	if tenantID == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if _, ok := s.tenants[tenantID]; !ok {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("tenant %q not found", tenantID))
	}
	if !s.CanAccessTenantLocked(caller, tenantID) {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("access denied for tenant %q (check tenant scope or active JIT break-glass elevation)", tenantID))
	}

	switch perm {
	case PermReadPortal, PermCreateTicketOrOrder:
		return nil
	case PermReadOperational:
		if caller.Role == "client_requester" {
			return connect.NewError(connect.CodePermissionDenied, errors.New("client_requester cannot access operational telemetry, topology, alarms, or delta streams"))
		}
		return nil
	case PermManageWorkItemOps:
		if caller.Role == "client_requester" || caller.Role == "client_approver" {
			return connect.NewError(connect.CodePermissionDenied, errors.New("role cannot execute operator state transitions or alarm mutations"))
		}
		return nil
	case PermManageTenantAdmin:
		if caller.IsMSP() || caller.Role == "client_admin" {
			return nil
		}
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not authorized for tenant administration", caller.Role))
	case PermManageConnectors:
		if caller.IsMSP() || caller.Role == "client_admin" {
			return nil
		}
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q cannot mutate connector bindings", caller.Role))
	case PermAgentExecution:
		if caller.IsWorker() || caller.IsMSP() {
			return nil
		}
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q cannot drive agent execution workflows", caller.Role))
	default:
		return connect.NewError(connect.CodePermissionDenied, errors.New("unknown permission"))
	}
}

func CanViewVisibility(caller CallerPrincipal, vis v1.VisibilityTier) bool {
	switch vis {
	case v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL:
		return caller.IsMSP()
	case v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL:
		return caller.IsMSP() || caller.Role == "client_admin" || caller.Role == "client_it_staff" || caller.Role == "client_approver" || caller.IsWorker()
	default:
		return caller.IsMSP() || caller.IsClientRole() || caller.IsWorker()
	}
}

func CanWriteVisibility(caller CallerPrincipal, vis v1.VisibilityTier) bool {
	return CanViewVisibility(caller, vis)
}

func CloneSlice[T proto.Message](in []T) []T {
	if len(in) == 0 {
		return nil
	}
	out := make([]T, len(in))
	for i, item := range in {
		out[i] = proto.Clone(item).(T)
	}
	return out
}

func (s *State) authorizedTenantMapLocked(caller CallerPrincipal) map[string]bool {
	m := make(map[string]bool)
	for id := range s.tenants {
		if s.CanAccessTenantLocked(caller, id) {
			m[id] = true
		}
	}
	return m
}

func (s *State) tokenizeTextLocked(tenantID, text string) string {
	return crypto.TokenizeInlinePII(text, func(email string) (string, []byte, error) {
		blind := crypto.BlindEmailHMAC(s.emailPepper, tenantID, email)
		for _, entry := range s.subjects[tenantID] {
			if entry.EmailHMAC == blind && !entry.Resolved.IsShredded {
				return entry.Resolved.SubjectPseudonymId, entry.DEK, nil
			}
		}
		return "", nil, fmt.Errorf("not registered")
	})
}

func (s *State) TokenizeTextContext(ctx context.Context, sess postgres.SessionContext, tenantID, text string) string {
	if s.PGStore != nil {
		return crypto.TokenizeInlinePII(text, func(email string) (string, []byte, error) {
			blind := crypto.BlindEmailHMAC(s.emailPepper, tenantID, email)
			return s.PGStore.ResolveOrCreateSubjectDEKByEmail(ctx, sess, tenantID, blind, email)
		})
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tokenizeTextLocked(tenantID, text)
}

// ConsumeCapabilitySingleUseContext verifies HMAC signature, tool/payload JCS digest binding,
// and expiry, then atomically consumes the JTI strictly once (no retry reuse).
func (s *State) ConsumeCapabilitySingleUseContext(ctx context.Context, tenantID, token, mcpTool, inputJCSSHA256 string, now time.Time) (crypto.CapabilityClaims, error) {
	return s.consumeCapabilityContextInternal(ctx, tenantID, "", "", token, mcpTool, inputJCSSHA256, now, false)
}

// ConsumeCapabilityIdempotentContext verifies signature, tool/payload JCS digest, `agent_execution_id`,
// and `connector_binding_id` BEFORE burning the JTI (`M3H-Q9`), and permits idempotent Temporal activity
// retries from the exact same `(tenant_id, jti, agent_execution_id)` while rejecting any cross-execution replay.
func (s *State) ConsumeCapabilityIdempotentContext(
	ctx context.Context,
	tenantID, expectedAgentExecID, expectedConnectorID, token, mcpTool, inputJCSSHA256 string,
	now time.Time,
) (crypto.CapabilityClaims, error) {
	return s.consumeCapabilityContextInternal(ctx, tenantID, expectedAgentExecID, expectedConnectorID, token, mcpTool, inputJCSSHA256, now, true)
}

func (s *State) consumeCapabilityContextInternal(
	ctx context.Context,
	tenantID, expectedAgentExecID, expectedConnectorID, token, mcpTool, inputJCSSHA256 string,
	now time.Time,
	allowSameExecRetry bool,
) (crypto.CapabilityClaims, error) {
	claims, err := s.Capabilities.VerifySignatureAndClaims(token, tenantID, mcpTool, inputJCSSHA256, now)
	if err != nil {
		return crypto.CapabilityClaims{}, err
	}
	expectedExec := strings.TrimSpace(expectedAgentExecID)
	if claims.AgentExecutionID != "" && expectedExec == "" {
		return crypto.CapabilityClaims{}, errors.New("agent_execution_id is required when consuming an execution-bound capability token")
	}
	if expectedExec != "" && claims.AgentExecutionID != "" && claims.AgentExecutionID != expectedExec {
		return crypto.CapabilityClaims{}, errors.New("capability token agent_execution_id mismatch")
	}
	expectedConn := strings.TrimSpace(expectedConnectorID)
	if expectedConn != "" && claims.ConnectorBindingID != "" && claims.ConnectorBindingID != expectedConn {
		return crypto.CapabilityClaims{}, errors.New("capability token connector_binding_id mismatch")
	}

	effectiveExec := firstNonEmptyString(expectedExec, claims.AgentExecutionID)
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sysSess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
		consumed, dbErr := s.PGStore.ConsumeCapabilityJTIIdempotent(
			ctx,
			sysSess,
			tenantID,
			claims.JTI,
			effectiveExec,
			time.Unix(claims.ExpiresAtUnix, 0).UTC(),
			allowSameExecRetry,
		)
		if dbErr != nil {
			return crypto.CapabilityClaims{}, fmt.Errorf("consume capability JTI in PostgreSQL: %w", dbErr)
		}
		if !consumed {
			return crypto.CapabilityClaims{}, errors.New("capability token JTI already consumed (replay rejected)")
		}
		return claims, nil
	}
	if allowSameExecRetry {
		return s.Capabilities.VerifyAndConsumeIdempotent(token, tenantID, effectiveExec, expectedConn, mcpTool, inputJCSSHA256, now)
	}
	return s.Capabilities.VerifyAndConsumeSingleUse(token, tenantID, mcpTool, inputJCSSHA256, now)
}

func (s *State) hourlyBlastUnitsUsedLocked(tenantID string, now time.Time) int {
	cutoff := now.Add(-1 * time.Hour)
	records := s.blastCharges[tenantID]
	kept := records[:0]
	total := 0
	for _, r := range records {
		if r.ChargedAt.After(cutoff) {
			kept = append(kept, r)
			total += r.Units
		}
	}
	s.blastCharges[tenantID] = kept
	return total
}

func (s *State) recordBlastChargeLocked(tenantID string, units int, now time.Time) {
	if units <= 0 {
		return
	}
	s.blastCharges[tenantID] = append(s.blastCharges[tenantID], blastChargeRecord{
		ChargedAt: now,
		Units:     units,
	})
}

func (s *State) seedReferenceEnvironment() {
	now := time.Now().UTC()
	tsNow := timestamppb.New(now)

	tShared := id.DemoTenantSharedInfraID
	tFjord := id.DemoTenantFjordBankID
	tOslo := id.DemoTenantOsloLogisticsID
	tBergen := id.DemoTenantBergenEnergyID
	tDefense := id.DemoTenantNordicDefenseID

	s.provider = &v1.Provider{
		Id:                id.DemoProviderNordicCloudID,
		Slug:              "nordiccloud-msp",
		DisplayName:       "NordicCloud Managed Operations",
		ZitadelInstanceId: "zitadel-eu-north-1",
		RootInfraTenantId: tShared,
		CreatedAt:         tsNow,
		UpdatedAt:         tsNow,
	}
	s.setProviderIDs(s.provider)

	s.tenants[tShared] = &v1.Tenant{
		Id:                    tShared,
		ProviderId:            s.provider.Id,
		Slug:                  "msp-shared-infra",
		DisplayName:           "NordicCloud Shared Core Platform",
		IsProviderRootInfra:   true,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-shared-001",
		OpenbaoTransitKekName: "tenant-kek-" + tShared,
		DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED,
		LlmRoutingPolicy:      &v1.LlmRoutingPolicy{AllowedProviders: []string{"ollama-eu-north", "vertex-europe-north1"}, PiiRedaction: true, ResidencyRegion: "eu-north-1"},
		AutonomyGovernance: &v1.AutonomyGovernancePolicy{
			DeniedMcpTools:                 []string{"opentofu.destroyWorkspace"},
			ProtectedResourceUris:          []string{"sid:resource:core:bgp-border-router-01"},
			Tier2MaxImpactedCfs:            1,
			Tier3MaxImpactedCfsPerCall:     2,
			Tier3HourlyCfsBlastBudget:      4,
			MinAutoConfidence:              0.88,
			MinTier3Confidence:             0.94,
			RequireClientProductionSignoff: false,
		},
		WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "NordicCloud Core", CustomDomain: "ops.nordiccloud.no", PrimaryColorHex: "#0F766E"},
		Version:          1,
		CreatedAt:        tsNow,
		UpdatedAt:        tsNow,
	}

	s.tenants[tFjord] = &v1.Tenant{
		Id:                    tFjord,
		ProviderId:            s.provider.Id,
		Slug:                  "fjordbank-asa",
		DisplayName:           "FjordBank ASA",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-fjordbank-101",
		OpenbaoTransitKekName: "tenant-kek-" + tFjord,
		DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED,
		LlmRoutingPolicy:      &v1.LlmRoutingPolicy{AllowedProviders: []string{"ollama-eu-north"}, PiiRedaction: true, ResidencyRegion: "eu-north-1"},
		AutonomyGovernance: &v1.AutonomyGovernancePolicy{
			DeniedMcpTools:                 []string{"k8s.deleteNamespace", "opentofu.destroyWorkspace"},
			ProtectedResourceUris:          []string{"sid:resource:k8s:statefulset/core-ledger-pg"},
			Tier2MaxImpactedCfs:            1,
			Tier3MaxImpactedCfsPerCall:     2,
			Tier3HourlyCfsBlastBudget:      4,
			MinAutoConfidence:              0.90,
			MinTier3Confidence:             0.95,
			RequireClientProductionSignoff: true,
			RequireJitForMsp:               false,
		},
		WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "FjordBank Service Hub", CustomDomain: "service.fjordbank.no", PrimaryColorHex: "#1D4ED8"},
		Version:          3,
		CreatedAt:        tsNow,
		UpdatedAt:        tsNow,
	}

	s.tenants[tOslo] = &v1.Tenant{
		Id:                    tOslo,
		ProviderId:            s.provider.Id,
		Slug:                  "oslo-logistics",
		DisplayName:           "Oslo Logistics AS",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-oslolog-102",
		OpenbaoTransitKekName: "tenant-kek-" + tOslo,
		DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
		LlmRoutingPolicy:      &v1.LlmRoutingPolicy{AllowedProviders: []string{"ollama-eu-north", "vertex-europe-north1"}, PiiRedaction: true, ResidencyRegion: "eu-north-1"},
		AutonomyGovernance: &v1.AutonomyGovernancePolicy{
			DeniedMcpTools:             []string{"opentofu.destroyWorkspace"},
			Tier2MaxImpactedCfs:        1,
			Tier3MaxImpactedCfsPerCall: 3,
			Tier3HourlyCfsBlastBudget:  5,
			MinAutoConfidence:          0.85,
			MinTier3Confidence:         0.92,
		},
		WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "Oslo Logistics IT Portal", CustomDomain: "it.oslologistics.no", PrimaryColorHex: "#0369A1"},
		Version:          2,
		CreatedAt:        tsNow,
		UpdatedAt:        tsNow,
	}

	s.tenants[tBergen] = &v1.Tenant{
		Id:                    tBergen,
		ProviderId:            s.provider.Id,
		Slug:                  "bergen-energy",
		DisplayName:           "Bergen Energy Grid",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-bergen-103",
		OpenbaoTransitKekName: "tenant-kek-" + tBergen,
		DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS,
		LlmRoutingPolicy:      &v1.LlmRoutingPolicy{AllowedProviders: []string{"ollama-eu-north"}, PiiRedaction: true, ResidencyRegion: "eu-north-1"},
		AutonomyGovernance: &v1.AutonomyGovernancePolicy{
			DeniedMcpTools:             []string{"opentofu.destroyWorkspace"},
			Tier2MaxImpactedCfs:        2,
			Tier3MaxImpactedCfsPerCall: 3,
			Tier3HourlyCfsBlastBudget:  6,
			MinAutoConfidence:          0.85,
			MinTier3Confidence:         0.92,
		},
		WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "Bergen Grid Operations", CustomDomain: "support.bergengrid.no", PrimaryColorHex: "#15803D"},
		Version:          1,
		CreatedAt:        tsNow,
		UpdatedAt:        tsNow,
	}

	s.tenants[tDefense] = &v1.Tenant{
		Id:                    tDefense,
		ProviderId:            s.provider.Id,
		Slug:                  "nordic-defense",
		DisplayName:           "Nordic Defense Systems",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-ndef-104",
		OpenbaoTransitKekName: "tenant-kek-" + tDefense,
		DefaultAutonomyTier:   v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE,
		LlmRoutingPolicy:      &v1.LlmRoutingPolicy{AllowedProviders: []string{"ollama-airgap-local"}, PiiRedaction: true, ResidencyRegion: "no-oslo-sovereign"},
		AutonomyGovernance: &v1.AutonomyGovernancePolicy{
			DeniedMcpTools:                 []string{"argocd.rollbackToRevision", "opentofu.destroyWorkspace"},
			Tier2MaxImpactedCfs:            0,
			Tier3MaxImpactedCfsPerCall:     0,
			Tier3HourlyCfsBlastBudget:      0,
			MinAutoConfidence:              0.99,
			MinTier3Confidence:             0.99,
			RequireClientProductionSignoff: true,
			RequireJitForMsp:               true,
			JitApprovalMode:                v1.JitApprovalMode_JIT_APPROVAL_MODE_SELF_SERVICE_TICKET_VERIFIED,
			MaxJitDurationSecs:             3600,
		},
		WhiteLabelConfig: &v1.WhiteLabelConfig{BrandName: "Nordic Defense Support", CustomDomain: "portal.nordicdefense.no", PrimaryColorHex: "#334155"},
		Version:          1,
		CreatedAt:        tsNow,
		UpdatedAt:        tsNow,
	}

	fjordK8sTeamID := id.DeterministicV5("team:fjordbank:platform-k8s")
	s.teams[tFjord] = []*v1.Team{
		{Id: id.DemoTeamSrePaymentsID, TenantId: tFjord, Slug: "sre-payments", DisplayName: "Payments Reliability Squad", PagingWebhook: "https://alert.nordiccloud.no/hooks/payments", CreatedAt: tsNow},
		{Id: fjordK8sTeamID, TenantId: tFjord, Slug: "platform-k8s", DisplayName: "Kubernetes Platform Engineering", PagingWebhook: "https://alert.nordiccloud.no/hooks/k8s", CreatedAt: tsNow},
	}
	s.teams[tOslo] = []*v1.Team{
		{Id: id.DemoTeamPlatformK8sID, TenantId: tOslo, Slug: "platform-k8s", DisplayName: "Oslo Platform Kubernetes Squad", PagingWebhook: "https://alert.nordiccloud.no/hooks/oslo-k8s", CreatedAt: tsNow},
	}
	s.teams[tDefense] = []*v1.Team{
		{Id: id.DemoTeamSreSovereignID, TenantId: tDefense, Slug: "sre-sovereign", DisplayName: "Sovereign Airgap Operations", PagingWebhook: "https://alert.nordiccloud.no/hooks/sovereign", CreatedAt: tsNow},
	}

	s.subjects[tFjord] = map[string]*subjectVaultEntry{
		id.DemoActorAstridID: {
			Resolved:  &v1.ResolvedSubject{SubjectPseudonymId: id.DemoActorAstridID, DisplayName: "Astrid Lindqvist (MSP Lead SRE)", Email: "astrid@nordiccloud.no"},
			EmailHMAC: crypto.BlindEmailHMAC(s.emailPepper, tFjord, "astrid@nordiccloud.no"),
			DEK:       []byte("dek-astrid-fjordbank-01"),
		},
		id.DemoActorErikID: {
			Resolved:  &v1.ResolvedSubject{SubjectPseudonymId: id.DemoActorErikID, DisplayName: "Erik Nygaard (MSP Peer SRE)", Email: "erik@nordiccloud.no"},
			EmailHMAC: crypto.BlindEmailHMAC(s.emailPepper, tFjord, "erik@nordiccloud.no"),
			DEK:       []byte("dek-erik-fjordbank-03"),
		},
		id.DemoActorHenrikID: {
			Resolved:  &v1.ResolvedSubject{SubjectPseudonymId: id.DemoActorHenrikID, DisplayName: "Henrik Solberg (FjordBank Prod Owner)", Email: "henrik.solberg@fjordbank.no"},
			EmailHMAC: crypto.BlindEmailHMAC(s.emailPepper, tFjord, "henrik.solberg@fjordbank.no"),
			DEK:       []byte("dek-henrik-fjordbank-02"),
		},
	}
	for _, entry := range s.subjects[tFjord] {
		entry.keyHistory.record(now, true)
	}
	s.partyRoles[tFjord] = []*v1.PartyRole{
		{Id: id.DeterministicV5("party-role:" + tFjord + ":astrid-sre"), TenantId: tFjord, RoleName: "Astrid Lindqvist (Lead SRE)", EngagedSubjectId: id.DemoActorAstridID, SpicedbRelation: "eligible_jit_operator", Status: "approved", CreatedAt: tsNow},
		{Id: id.DeterministicV5("party-role:" + tFjord + ":erik-sre"), TenantId: tFjord, RoleName: "Erik Nygaard (Peer SRE)", EngagedSubjectId: id.DemoActorErikID, SpicedbRelation: "eligible_jit_operator", Status: "approved", CreatedAt: tsNow},
		{Id: id.DeterministicV5("party-role:" + tFjord + ":henrik-approver"), TenantId: tFjord, RoleName: "Henrik Solberg (Client Prod Approver)", EngagedSubjectId: id.DemoActorHenrikID, SpicedbRelation: "client_approver", Status: "approved", CreatedAt: tsNow},
	}
	s.partyRoles[tOslo] = []*v1.PartyRole{
		{Id: id.DeterministicV5("party-role:" + tOslo + ":astrid-sre"), TenantId: tOslo, RoleName: "Astrid Lindqvist (Lead SRE)", EngagedSubjectId: id.DemoActorAstridID, SpicedbRelation: "eligible_jit_operator", Status: "approved", CreatedAt: tsNow},
	}

	demoSchedID := id.DeterministicV5("oncall-schedule:" + tFjord + ":payments-24x7-primary")
	s.oncallSchedules[tFjord] = []*v1.OnCallSchedule{
		{
			Id:           demoSchedID,
			TenantId:     tFjord,
			TeamId:       id.DemoTeamSrePaymentsID,
			Name:         "Payments 24x7 Primary Rotation",
			IanaTimezone: "Europe/Oslo",
			Layers: []*v1.OnCallRotationLayer{
				{
					Name:                    "L1 Primary SRE",
					ParticipantPseudonymIds: []string{id.DemoActorAstridID, id.DemoActorHenrikID},
					RotationIntervalHours:   168,
					HandoffHourLocal:        9,
					EffectiveFrom:           timestamppb.New(time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)),
				},
			},
			Version:   1,
			UpdatedAt: tsNow,
		},
	}
	s.escalationPolicies[tFjord] = []*v1.EscalationPolicy{
		{
			Id:       id.DeterministicV5("escalation-policy:" + tFjord + ":payments-multi-step"),
			TenantId: tFjord,
			TeamId:   id.DemoTeamSrePaymentsID,
			Name:     "Payments Multi-Step Escalation",
			Steps: []*v1.EscalationStep{
				{StepNumber: 1, DelaySeconds: 300, TargetKind: "schedule", TargetId: demoSchedID},
				{StepNumber: 2, DelaySeconds: 600, TargetKind: "team_lead", TargetId: id.DemoTeamSrePaymentsID},
			},
			RepeatCycles:           1,
			AutoTriggerMaxPriority: 0,
			TriggerOnSlaWarning:    false,
			Version:                1,
			UpdatedAt:              tsNow,
		},
	}

	seedAssertions := []graph.Assertion{
		{
			TenantID: tShared, Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:shared:eu-north-envoy-mesh", SubjectSubtype: "EnvoyGatewayCluster",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "EU-North Shared Envoy Gateway", "environment": "production", "region": "eu-north-1"},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "party",
			SubjectURI: "sid:party:fjordbank-retail", SubjectSubtype: "OrganizationDivision",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "FjordBank Retail Banking", "is_vip": true},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "agreement",
			SubjectURI: "sid:agreement:sla-platinum-24x7", SubjectSubtype: "SlaAgreement",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Platinum 24x7 Banking SLA", "tier_code": "platinum"},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:fjordbank:instant-payments", SubjectSubtype: "PaymentProcessingCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{
				"display_name":               "Vipps & SEPA Instant Checkout",
				"environment":                "production",
				"business_criticality":       "mission_critical",
				"require_client_prod_cosign": true,
			},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "resource_facing_service",
			SubjectURI: "sid:rfs:fjordbank:payment-gateway", SubjectSubtype: "MicroserviceMeshRFS",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Payment Gateway RFS", "environment": "production", "namespace": "prod-payments"},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", SubjectSubtype: "KubernetesDeployment",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{
				"display_name": "deploy/checkout-api (prod-payments)",
				"environment":  "production",
				"image":        "ghcr.io/fjordbank/checkout-api:2026.12.21-a81f2c9",
				"replicas":     "6/6 crashing (502 upstream pool exhaustion)",
			},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:rds:payments-pg-primary", SubjectSubtype: "CloudNativePGCluster",
			SourceConnector: "opentofu", SourcePriority: 85, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "cnpg/payments-pg-primary", "environment": "production", "max_connections": 200},
		},
		{
			TenantID: tFjord, Kind: "node_upsert", SubjectLayer: "change_event",
			SubjectURI: "sid:change:argocd:sync-a81f2c9", SubjectSubtype: "ArgoCdSync",
			SourceConnector: "argocd", SourcePriority: 95, CallerIsMSP: true, Now: now.Add(-7 * time.Minute),
			Attributes: map[string]any{
				"display_name": "ArgoCD Sync #a81f2c9 (bump DB pool 25 -> 60 per pod)",
				"external_ref": "a81f2c9",
				"repo_url":     "https://github.com/fjordbank/payments-gitops",
				"rollback_ref": "7f3d901",
				"author_uri":   "sid:identity:github:dev-release-bot",
			},
		},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "party", SubjectURI: "sid:party:fjordbank-retail", Predicate: "SUBSCRIBES_TO", ObjectLayer: "customer_facing_service", ObjectURI: "sid:cfs:fjordbank:instant-payments", SourceConnector: "human-attestation", FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", Predicate: "GOVERNED_BY", ObjectLayer: "agreement", ObjectURI: "sid:agreement:sla-platinum-24x7", SourceConnector: "human-attestation", FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", Predicate: "REALIZED_BY", ObjectLayer: "resource_facing_service", ObjectURI: "sid:rfs:fjordbank:payment-gateway", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "resource", SubjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:rds:payments-pg-primary", SourceConnector: "opentofu", CallerIsMSP: true, Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", Predicate: "DEPENDS_ON", ObjectTenantID: tShared, ObjectLayer: "resource", ObjectURI: "sid:resource:shared:eu-north-envoy-mesh", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{TenantID: tFjord, Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: "sid:change:argocd:sync-a81f2c9", Predicate: "MODIFIED", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api", SourceConnector: "argocd", CallerIsMSP: true, Now: now.Add(-7 * time.Minute)},
		{
			TenantID: tOslo, Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:oslologistics:fleet-routing", SubjectSubtype: "LogisticsTelemetryCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Nordic Fleet Dispatch API", "environment": "staging", "business_criticality": "medium"},
		},
		{
			TenantID: tOslo, Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:k8s:ns/staging-dispatch", SubjectSubtype: "KubernetesNamespace",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "ns/staging-dispatch", "environment": "staging"},
		},
		{TenantID: tOslo, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:oslologistics:fleet-routing", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:ns/staging-dispatch", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{
			TenantID: tBergen, Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:bergenenergy:scada-telemetry", SubjectSubtype: "TelemetryIngestionCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Hydro Substation Telemetry Stream", "environment": "staging", "business_criticality": "medium"},
		},
		{
			TenantID: tBergen, Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:k8s:bergen-stage:telemetry/deploy/telemetry-buffer", SubjectSubtype: "KubernetesDeployment",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "deploy/telemetry-buffer", "environment": "staging"},
		},
		{TenantID: tBergen, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:bergenenergy:scada-telemetry", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:bergen-stage:telemetry/deploy/telemetry-buffer", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{
			TenantID: tDefense, Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:nordicdefense:airgap-command", SubjectSubtype: "SovereignRelayCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Sovereign Airgap Telemetry Relay", "environment": "production", "business_criticality": "mission_critical", "require_client_prod_cosign": true},
		},
		{
			TenantID: tDefense, Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:nordicdefense:wireguard-gw-01", SubjectSubtype: "SovereignGateway",
			SourceConnector: "opentofu", SourcePriority: 95, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "wireguard-gw-01 (no-oslo-sovereign)", "environment": "production"},
		},
		{TenantID: tDefense, Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:nordicdefense:airgap-command", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:nordicdefense:wireguard-gw-01", SourceConnector: "opentofu", CallerIsMSP: true, Now: now},
	}
	for _, a := range seedAssertions {
		_ = s.Graph.ApplyAssertion(a)
		if a.Kind == "node_upsert" {
			s.recordMemoryResourcePresenceLocked(a.TenantID, a.SubjectURI, a.SubjectLayer, a.Now, false)
		} else if a.Kind == "node_retire" {
			s.recordMemoryResourcePresenceLocked(a.TenantID, a.SubjectURI, a.SubjectLayer, a.Now, true)
		}
	}
	s.Graph.UpsertAlias(tFjord, "prom://prod-payments/deployment/checkout-api", "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api")

	bpK8sID := id.DemoBlueprintK8sNamespaceID
	bpArgoID := id.DemoBlueprintArgoCdRollbackID
	bpJitID := id.DemoBlueprintJitRoleAccessID

	s.blueprints[bpK8sID] = &v1.Blueprint{
		Id:                      bpK8sID,
		ProviderId:              s.provider.Id,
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
		CreatedAt:               tsNow,
	}
	s.blueprints[bpArgoID] = &v1.Blueprint{
		Id:                      bpArgoID,
		ProviderId:              s.provider.Id,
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
		CreatedAt:               tsNow,
	}
	s.blueprints[bpJitID] = &v1.Blueprint{
		Id:                      bpJitID,
		ProviderId:              s.provider.Id,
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
		CreatedAt:               tsNow,
	}

	slaPlatinumID := id.DeterministicV5("sla:fjordbank-platinum")
	s.slaPolicies[tFjord] = []*v1.SlaPolicy{
		{
			Id:            slaPlatinumID,
			TenantId:      tFjord,
			Name:          "Platinum 24x7 Core Banking",
			TierCode:      "platinum",
			PauseOnStates: []string{"AWAITING_CLIENT_INFO", "AWAITING_CLIENT_SIGN_OFF"},
			TargetRules: []*v1.SlaTargetRule{
				{Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, Priority: 1, ResponseTargetSecs: 300, ResolutionTargetSecs: 1800},
				{Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, Priority: 2, ResponseTargetSecs: 900, ResolutionTargetSecs: 7200},
			},
			Version: 1,
		},
	}

	kbPoolID := id.DeterministicV5("kb:pg-pool-exhaustion")
	s.knowledge[kbPoolID] = &v1.KnowledgeEntry{
		Id:                    kbPoolID,
		ProviderId:            s.provider.Id,
		TenantId:              tFjord,
		EntryKind:             "VERIFIED_RUNBOOK",
		Visibility:            v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Title:                 "CloudNativePG Connection Saturation After Replica Pool Increase",
		BodyTokenizedMarkdown: "When `max_pool_size * pod_replicas` exceeds `cnpg.max_connections` (200), `checkout-api` returns HTTP 502 with `FATAL: sorry, too many clients already`. Revert the ArgoCD sync revision immediately before scaling PgBouncer.",
		RelatedCfsUris:        []string{"sid:cfs:fjordbank:instant-payments"},
		Version:               2,
		UpdatedAt:             tsNow,
	}

	wi1 := &v1.WorkItem{
		Id:                     id.DemoWorkItemFjordBank1042ID,
		TenantId:               tFjord,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:             "FB-INC-1042",
		Title:                  "Checkout API HTTP 5xx Surge (38.4%): PG Connection Pool Exhausted",
		DescriptionTokenizedMd: "Prometheus alert `HighErrorRate5xx` fired in `prod-payments` 7m after ArgoCD sync `a81f2c9` raised per-pod pool size from 25 to 60 across 6 replicas (360 > 200 max_connections).",
		LifecycleState:         "IN_PROGRESS",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		Priority:               1,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId:   id.DemoActorHenrikID,
		AssignedTeamId:         id.DemoTeamSrePaymentsID,
		AssigneePseudonymId:    id.DemoActorAstridID,
		PrimaryResourceUri:     "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
		ImpactedCfsUris:        []string{"sid:cfs:fjordbank:instant-payments"},
		BlueprintId:            bpArgoID,
		SlaPolicyId:            slaPlatinumID,
		TemporalWorkflowId:     temporal.IncidentWorkflowID(tFjord, id.DemoWorkItemFjordBank1042ID),
		SlaTimers: []*v1.SlaTimerSnapshot{
			{
				MetricKind:            "FIRST_RESPONSE",
				TargetDurationSecs:    300,
				AccumulatedActiveSecs: 42,
				ClockRunning:          false,
				CompletedAt:           timestamppb.New(now.Add(-5 * time.Minute)),
			},
			{
				MetricKind:            "RESOLUTION",
				TargetDurationSecs:    1800,
				AccumulatedActiveSecs: 390,
				ClockRunning:          true,
				LastResumedAt:         timestamppb.New(now.Add(-6 * time.Minute)),
				ProjectedBreachAt:     timestamppb.New(now.Add(23 * time.Minute)),
			},
		},
		Version:   2,
		CreatedAt: timestamppb.New(now.Add(-6 * time.Minute)),
		UpdatedAt: tsNow,
	}
	s.addWorkItemLocked(wi1)

	wi2 := &v1.WorkItem{
		Id:                     id.DemoWorkItemOsloOrder2018ID,
		TenantId:               tOslo,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		DisplayKey:             "OL-ORD-2018",
		Title:                  "Provision Staging Namespace & Telemetry Role for Route-Optimizer v3",
		DescriptionTokenizedMd: "Multi-item TMF641 Service Order submitted from Oslo Logistics Portal; eligible for Tier-2 Catalog Autopilot.",
		LifecycleState:         "IN_PROGRESS",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:               3,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId:   id.DemoActorMajaID,
		AssignedTeamId:         id.DemoTeamPlatformK8sID,
		PrimaryResourceUri:     "sid:resource:k8s:ns/staging-dispatch",
		ImpactedCfsUris:        []string{"sid:cfs:oslologistics:fleet-routing"},
		BlueprintId:            bpK8sID,
		CustomFieldsJson:       `{"namespace_slug":"route-opt-stg","environment":"staging","cpu_quota_cores":16,"cost_center":"CC-4410"}`,
		OrderItems: []*v1.ServiceOrderItem{
			{
				Id:                         id.DeterministicV5("order_item:OL-ORD-2018:1"),
				ItemCode:                   "ns-route-opt-stg",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				ItemState:                  "COMPLETED",
				BlueprintId:                bpK8sID,
				TargetCfsUri:               "sid:cfs:oslologistics:fleet-routing",
				ServiceCharacteristicsJson: `{"namespace_slug":"route-opt-stg","environment":"staging","cpu_quota_cores":16,"cost_center":"CC-4410"}`,
				CreatedAt:                  timestamppb.New(now.Add(-18 * time.Minute)),
				UpdatedAt:                  timestamppb.New(now.Add(-12 * time.Minute)),
			},
			{
				Id:                         id.DeterministicV5("order_item:OL-ORD-2018:2"),
				ItemCode:                   "iam-route-opt-logs",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				ItemState:                  "IN_PROGRESS",
				BlueprintId:                bpJitID,
				TargetCfsUri:               "sid:cfs:oslologistics:fleet-routing",
				ServiceCharacteristicsJson: `{"role_slug":"logs-investigator","duration_hours":12,"business_reason":"Staging rollout validation"}`,
				ReliesOnItemCodes:          []string{"ns-route-opt-stg"},
				CreatedAt:                  timestamppb.New(now.Add(-18 * time.Minute)),
				UpdatedAt:                  tsNow,
			},
		},
		SlaTimers: []*v1.SlaTimerSnapshot{
			{MetricKind: "RESOLUTION", TargetDurationSecs: 7200, AccumulatedActiveSecs: 1080, ClockRunning: true, ProjectedBreachAt: timestamppb.New(now.Add(102 * time.Minute))},
		},
		Version:   1,
		CreatedAt: timestamppb.New(now.Add(-18 * time.Minute)),
		UpdatedAt: tsNow,
	}
	s.addWorkItemLocked(wi2)
	for _, wi := range []*v1.WorkItem{wi1, wi2} {
		pins := blueprint.Pins{wi.BlueprintId: blueprint.Capture(s.blueprints[wi.BlueprintId], nil)}
		for _, item := range wi.OrderItems {
			pins[item.BlueprintId] = blueprint.Capture(s.blueprints[item.BlueprintId], nil)
		}
		s.workItemPins[wi.Id] = pins
	}

	wi3 := &v1.WorkItem{
		Id:                     id.DemoWorkItemBergen3009ID,
		TenantId:               tBergen,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:             "BE-INC-3009",
		Title:                  "Staging SCADA Telemetry Buffer Consumer Lag > 15s",
		DescriptionTokenizedMd: "Tier-3 Autonomous remediation scaled consumer partition workers within sliding hourly blast budget (1/6 units used).",
		LifecycleState:         "RESOLVED",
		StatusChangeReason:     "Auto-remediated via Tier-3 state_mutation within non-VIP staging envelope",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_WARNING,
		Priority:               3,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		RequesterPseudonymId:   id.DemoActorSystemID,
		PrimaryResourceUri:     "sid:resource:k8s:bergen-stage:telemetry/deploy/telemetry-buffer",
		ImpactedCfsUris:        []string{"sid:cfs:bergenenergy:scada-telemetry"},
		SlaTimers: []*v1.SlaTimerSnapshot{
			{MetricKind: "RESOLUTION", TargetDurationSecs: 3600, AccumulatedActiveSecs: 94, ClockRunning: false, CompletedAt: timestamppb.New(now.Add(-22 * time.Minute))},
		},
		Version:    2,
		CreatedAt:  timestamppb.New(now.Add(-24 * time.Minute)),
		UpdatedAt:  timestamppb.New(now.Add(-22 * time.Minute)),
		ResolvedAt: timestamppb.New(now.Add(-22 * time.Minute)),
	}
	s.addWorkItemLocked(wi3)

	// Active sovereign security incident inside JIT-locked Nordic Defense:
	// Invisible prior to JIT break-glass, while allowing ticket-verified elevation for `ND-SEC-881`!
	wi4 := &v1.WorkItem{
		Id:                     id.DemoWorkItemNordicSec881ID,
		TenantId:               tDefense,
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:             "ND-SEC-881",
		Title:                  "Sovereign WireGuard Tunnel Keepalive Jitter on wireguard-gw-01",
		DescriptionTokenizedMd: "Edge mTLS probe detected packet loss > 4.2% on sovereign relay `wireguard-gw-01`. Tier-0 Observe-Only policy blocked automated tunnel bounce; paged SOC with sanitized ticket key `ND-SEC-881`.",
		LifecycleState:         "OPEN",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Priority:               1,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		RequesterPseudonymId:   id.DemoActorSystemID,
		AssignedTeamId:         id.DemoTeamSreSovereignID,
		PrimaryResourceUri:     "sid:resource:nordicdefense:wireguard-gw-01",
		ImpactedCfsUris:        []string{"sid:cfs:nordicdefense:airgap-command"},
		SlaTimers: []*v1.SlaTimerSnapshot{
			{MetricKind: "RESOLUTION", TargetDurationSecs: 1800, AccumulatedActiveSecs: 180, ClockRunning: true, ProjectedBreachAt: timestamppb.New(now.Add(27 * time.Minute))},
		},
		Version:   1,
		CreatedAt: timestamppb.New(now.Add(-3 * time.Minute)),
		UpdatedAt: tsNow,
	}
	s.addWorkItemLocked(wi4)

	connFbPromID := id.DemoConnectorFjordBankPromID
	connFbOtelID := id.DeterministicV5("connector:fb-otel")
	connFbArgoID := id.DemoConnectorFjordBankArgoID
	connFbGithubID := id.DeterministicV5("connector:fb-github")
	connFbTofuID := id.DeterministicV5("connector:fb-opentofu")
	connOlDatadogID := id.DeterministicV5("connector:ol-datadog")
	connBeCeID := id.DemoConnectorBergenEdgeArgoID

	alm1 := &v1.Alarm{
		Id:                       id.DemoAlarm9001ID,
		TenantId:                 tFjord,
		SourceConnectorBindingId: connFbPromID,
		ExternalAlarmId:          "alertmanager-88120a",
		DedupFingerprint:         "fp-fb-checkout-5xx",
		AlarmType:                "QualityOfServiceAlarm",
		PerceivedSeverity:        v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		AlarmState:               v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		AckState:                 v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED,
		AckActorPseudonymId:      id.DemoActorAstridID,
		AckAt:                    timestamppb.New(now.Add(-5 * time.Minute)),
		ProbableCause:            "ConnectionPoolExhausted",
		SpecificProblem:          "HTTP 5xx error ratio 38.4% on deploy/checkout-api (threshold 2.0%)",
		IsRootCause:              true,
		CorrelatedAlarmIds:       []string{id.DemoAlarm9002ID},
		AffectedResourceUri:      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
		ProposedRepair:           "Revert ArgoCD Application payments-checkout from a81f2c9 to 7f3d901",
		WorkItemId:               wi1.Id,
		RaisedAt:                 timestamppb.New(now.Add(-6 * time.Minute)),
		UpdatedAt:                tsNow,
	}
	s.alarms[alm1.Id] = alm1
	s.alarmDedup[alm1.TenantId+"|"+alm1.DedupFingerprint] = alm1.Id

	alm2 := &v1.Alarm{
		Id:                       id.DemoAlarm9002ID,
		TenantId:                 tFjord,
		SourceConnectorBindingId: connFbOtelID,
		ExternalAlarmId:          "tempo-slo-burn-991",
		DedupFingerprint:         "fp-fb-vipps-slo-burn",
		AlarmType:                "ProcessingErrorAlarm",
		PerceivedSeverity:        v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		AlarmState:               v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		AckState:                 v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED,
		ProbableCause:            "UpstreamDependencyFailure",
		SpecificProblem:          "Vipps & SEPA Instant Checkout fast-burn SLO budget > 14.4x",
		IsRootCause:              false,
		AffectedResourceUri:      "sid:rfs:fjordbank:payment-gateway",
		WorkItemId:               wi1.Id,
		RaisedAt:                 timestamppb.New(now.Add(-5 * time.Minute)),
		UpdatedAt:                tsNow,
	}
	s.alarms[alm2.Id] = alm2
	s.alarmDedup[alm2.TenantId+"|"+alm2.DedupFingerprint] = alm2.Id

	alm3 := &v1.Alarm{
		Id:                  id.DemoAlarm9081ID,
		TenantId:            tDefense,
		ExternalAlarmId:     "siem-nd-881",
		DedupFingerprint:    "fp-nd-wireguard-loss",
		AlarmType:           "CommunicationsAlarm",
		PerceivedSeverity:   v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		AlarmState:          v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		AckState:            v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED,
		ProbableCause:       "LinkKeepaliveJitter",
		SpecificProblem:     "WireGuard packet loss > 4.2% on wireguard-gw-01",
		IsRootCause:         true,
		AffectedResourceUri: "sid:resource:nordicdefense:wireguard-gw-01",
		WorkItemId:          wi4.Id,
		RaisedAt:            timestamppb.New(now.Add(-3 * time.Minute)),
		UpdatedAt:           tsNow,
	}
	s.alarms[alm3.Id] = alm3
	s.alarmDedup[alm3.TenantId+"|"+alm3.DedupFingerprint] = alm3.Id

	s.timelines[wi1.Id] = []*v1.TimelineEntry{
		{
			Id:                id.DeterministicV5("timeline:FB-INC-1042:1"),
			TenantId:          tFjord,
			WorkItemId:        wi1.Id,
			EntryType:         "ALARM_CORRELATED",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			AuthorPseudonymId: id.DemoActorSystemID,
			AuthorKind:        "system",
			BodyTokenizedMd:   "Correlated 2 alarms (`HighErrorRate5xx`, `VippsFastBurnSLO`) impacting **Vipps & SEPA Instant Checkout** (`Platinum 24x7`).",
			CreatedAt:         timestamppb.New(now.Add(-6 * time.Minute)),
		},
		{
			Id:                id.DeterministicV5("timeline:FB-INC-1042:2"),
			TenantId:          tFjord,
			WorkItemId:        wi1.Id,
			EntryType:         "INTERNAL_SRE_NOTE",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
			AuthorPseudonymId: id.DemoActorAstridID,
			AuthorKind:        "msp_operator",
			BodyTokenizedMd:   "MSP internal check: Shared EU-North Envoy Gateway (`msp-shared-infra`) is healthy at 0.01% error rate; fault is isolated to FjordBank `cnpg/payments-pg-primary` saturation.",
			CreatedAt:         timestamppb.New(now.Add(-5 * time.Minute)),
		},
		{
			Id:                id.DeterministicV5("timeline:FB-INC-1042:3"),
			TenantId:          tFjord,
			WorkItemId:        wi1.Id,
			EntryType:         "AGENT_PROPOSAL",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
			AuthorPseudonymId: id.DemoActorAgentID,
			AuthorKind:        "agent",
			BodyTokenizedMd:   "Root-cause match (0.96 confidence): ArgoCD sync `a81f2c9` modified `deploy/checkout-api` 7m ago. Proposed `argocd.rollbackToRevision` -> `7f3d901`. Blocked by OPA Tier-1 Supervised + Client Production Co-Sign.",
			CreatedAt:         timestamppb.New(now.Add(-4 * time.Minute)),
		},
	}

	rollbackPayload := `{"application":"payments-checkout","target_sid_uri":"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api","target_revision":"7f3d901","expected_current_revision":"a81f2c9"}`
	_, rollbackJCSHash, _ := audit.CanonicalizeJCS(json.RawMessage(rollbackPayload))

	exec1 := &v1.AgentExecution{
		Id:                      id.DemoAgentExec701ID,
		TenantId:                tFjord,
		WorkItemId:              wi1.Id,
		TemporalWorkflowId:      temporal.IncidentWorkflowID(tFjord, wi1.Id),
		TemporalRunId:           "run-98c12e4f",
		EffectiveTier:           v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED,
		TaintedUntrustedInput:   false,
		LlmProviderModel:        "ollama-eu-north/qwen2.5-coder:32b",
		Status:                  "AWAITING_HUMAN_QUORUM",
		RootCauseTokenizedMd:    "ArgoCD commit `a81f2c9` increased `DB_POOL_MAX` to 60 across 6 pods, exhausting `cnpg/payments-pg-primary` (`max_connections=200`).",
		BlastRadiusSnapshotJson: `{"impacted_cfs":["sid:cfs:fjordbank:instant-payments"],"sla_tier":"platinum","vip_subscriber":true}`,
		CreatedAt:               timestamppb.New(now.Add(-5 * time.Minute)),
	}
	s.agentExecs[exec1.Id] = exec1

	s.agentTraces[exec1.Id] = []*v1.AgentTraceFrame{
		{StepIndex: 1, Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "Queried Prometheus MCP (`prometheus.queryRange`) & CloudNativePG active backend count (199/200 active).", TokenizedDetailJson: `{"tool":"prometheus.queryRange","http_5xx_ratio":0.384,"pg_backends":199}`, Timestamp: timestamppb.New(now.Add(-5 * time.Minute))},
		{StepIndex: 2, Phase: v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE, Summary: "CypherGuard traversal matched ChangeEvent `sid:change:argocd:sync-a81f2c9` (1 hop, -7m) and Runbook `CloudNativePG Connection Saturation`.", TokenizedDetailJson: `{"change_uri":"sid:change:argocd:sync-a81f2c9","rollback_ref":"7f3d901","impacted_cfs_count":1}`, Timestamp: timestamppb.New(now.Add(-4*time.Minute - 40*time.Second))},
		{StepIndex: 3, Phase: v1.TracePhase_TRACE_PHASE_OPA_GATE, Summary: "OPA Rego v1 evaluated `argocd.rollbackToRevision` -> `REQUIRE_HUMAN_APPROVAL` (`tier_1_supervised`, `require_client_prod_cosign=true`).", TokenizedDetailJson: `{"outcome":"REQUIRE_HUMAN_APPROVAL","effective_tier":"tier_1_supervised","jcs_sha256":"` + rollbackJCSHash + `"}`, Timestamp: timestamppb.New(now.Add(-4*time.Minute - 20*time.Second))},
		{StepIndex: 4, Phase: v1.TracePhase_TRACE_PHASE_AWAITING_APPROVAL, Summary: "Temporal workflow paused on durable signal `openmsp.approval." + id.DemoApprovalApr501ID + "` awaiting MSP SRE + FjordBank Production Owner co-sign.", TokenizedDetailJson: `{"approval_request_id":"` + id.DemoApprovalApr501ID + `","enforce_four_eyes":true}`, Timestamp: timestamppb.New(now.Add(-4 * time.Minute))},
	}

	apr1 := &v1.ApprovalRequestSummary{
		Id:                      id.DemoApprovalApr501ID,
		TenantId:                tFjord,
		SubjectKind:             "AGENT_MCP_ACTION",
		WorkItemId:              wi1.Id,
		AgentExecutionId:        exec1.Id,
		RequesterPseudonymId:    id.DemoActorAgentID,
		McpToolName:             "argocd.rollbackToRevision",
		CurrentPayloadJson:      rollbackPayload,
		CurrentPayloadJcsSha256: rollbackJCSHash,
		TargetResourceUris:      []string{"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api"},
		BlastRadiusReportJson:   `{"authorized_impacted_services":[{"cfs_uri":"sid:cfs:fjordbank:instant-payments","cfs_name":"Vipps & SEPA Instant Checkout","environment":"production","sla_tier":"platinum","vip_subscriber":true}]}`,
		OpaDecisionTraceJson:    `{"outcome":"REQUIRE_HUMAN_APPROVAL","effective_tier":"tier_1_supervised","reason":"Tier 1 Supervised + VIP Platinum Production CFS requires MSP & Client Co-Sign"}`,
		Quorum: &v1.RequiredApprovalQuorum{
			AllProductionCfsUris:    []string{"sid:cfs:fjordbank:instant-payments"},
			SatisfiedCfsUris:        []string{},
			RequireClientProdCosign: true,
			FallbackSpicedbRelation: "tenant_org#approve_client_only_remediation",
			EnforceFourEyes:         true,
		},
		Status:    "PENDING",
		ExpiresAt: timestamppb.New(now.Add(45 * time.Minute)),
		CreatedAt: timestamppb.New(now.Add(-4 * time.Minute)),
	}
	s.approvals[apr1.Id] = apr1

	day1Connectors := []*v1.ConnectorBinding{
		{Id: connFbPromID, TenantId: tFjord, ConnectorType: "observability.prometheus-alertmanager", Name: "Prometheus & Alertmanager (prod-payments)", MaxSourcePrio: 80, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "edge-secret://prom-prod-payments", InboundHmacRef: "openbao://tenants/" + tFjord + "/hmac-prom", ConfigPayloadJson: `{"url":"https://prom.internal.fjordbank.no"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: connFbOtelID, TenantId: tFjord, ConnectorType: "observability.grafana-otel", Name: "Grafana LGTM / OTel Collector", MaxSourcePrio: 80, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tFjord + "/grafana", ConfigPayloadJson: `{"otlp_endpoint":"https://otel.nordiccloud.no"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: connFbArgoID, TenantId: tFjord, ConnectorType: "gitops.argocd", Name: "ArgoCD Production Mesh", MaxSourcePrio: 95, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "edge-secret://argocd-prod-mesh", ConfigPayloadJson: `{"url":"https://argocd.internal.fjordbank.no","server":"https://argocd.internal.fjordbank.no","grpc_web":true}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: connFbGithubID, TenantId: tFjord, ConnectorType: "gitops.github", Name: "GitHub App (fjordbank/payments-gitops)", MaxSourcePrio: 90, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tFjord + "/github-app", ConfigPayloadJson: `{"org":"fjordbank","repo":"payments-gitops"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: connFbTofuID, TenantId: tFjord, ConnectorType: "gitops.opentofu", Name: "OpenTofu State & Drift Inspector", MaxSourcePrio: 85, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "edge-secret://opentofu-prod-state", ConfigPayloadJson: `{"workspace":"fjordbank-prod-eu-north"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: connOlDatadogID, TenantId: tOslo, ConnectorType: "observability.datadog", Name: "Datadog EU Telemetry Webhook", MaxSourcePrio: 80, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tOslo + "/datadog", ConfigPayloadJson: `{"site":"datadoghq.eu"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: connBeCeID, TenantId: tBergen, ConnectorType: "observability.cloudevents", Name: "CloudEvents v1.0 SCADA Gateway", MaxSourcePrio: 80, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-bergen-hydro1", SecretRefUri: "edge-secret://scada-cloudevents", ConfigPayloadJson: `{"specversion":"1.0"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
	}
	for _, cb := range day1Connectors {
		s.connectors[cb.Id] = cb
	}

	caller := CallerPrincipal{SubjectID: id.DemoActorSystemID, Role: "msp_lead"}
	for _, wi := range []*v1.WorkItem{wi1, wi2, wi3, wi4} {
		s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
		s.appendAuditLocked(wi.TenantId, caller, "work_item.seeded", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"display_key": wi.DisplayKey, "state": wi.LifecycleState})
	}
	for _, al := range []*v1.Alarm{alm1, alm2, alm3} {
		s.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	}
	s.emitDeltaLocked(apr1.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr1.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, apr1)

	_, _, _ = s.SealTenantMerkleAnchorContext(context.Background(), tFjord, DefaultMerkleBatchSize)
}

// SortedWorkItemsLocked returns authorized work items ordered by Priority ASC, DisplayKey ASC in memory mode.
func (s *State) SortedWorkItemsLocked(caller CallerPrincipal, filterTenants []string) []*v1.WorkItem {
	allowedFilter := make(map[string]bool, len(filterTenants))
	for _, tid := range filterTenants {
		if tid != "" {
			allowedFilter[tid] = true
		}
	}
	var out []*v1.WorkItem
	for _, wi := range s.workItems {
		if len(allowedFilter) > 0 && !allowedFilter[wi.TenantId] {
			continue
		}
		if !s.CanAccessTenantLocked(caller, wi.TenantId) {
			continue
		}
		if !s.CanCallerViewWorkItem(context.Background(), caller, wi) {
			continue
		}
		out = append(out, proto.Clone(wi).(*v1.WorkItem))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].DisplayKey < out[j].DisplayKey
	})
	return out
}

// SortedWorkItemsContext queries PostgreSQL 17 under FORCE RLS + horizontal requester isolation
// when `PGStore != nil` (failing closed on DB/SpiceDB errors), or falls back to `SortedWorkItemsLocked` in memory mode.
func (s *State) SortedWorkItemsContext(ctx context.Context, caller CallerPrincipal, filterTenants []string, minZedTokens ...string) ([]*v1.WorkItem, error) {
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor cannot access operational WorkItems"))
	}
	if s.PGStore != nil {
		sess, err := s.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZedTokens...)
		if err != nil {
			return nil, err
		}
		if len(sess.AuthorizedTenantIDs) == 0 {
			return nil, nil
		}
		items, err := s.PGStore.ListWorkItems(ctx, sess)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		allowedFilter := make(map[string]bool, len(filterTenants))
		for _, tid := range filterTenants {
			if resolved := s.ResolveTenantIDContext(ctx, tid); resolved != "" {
				allowedFilter[resolved] = true
			}
		}
		out := make([]*v1.WorkItem, 0, len(items))
		for _, wi := range items {
			if len(allowedFilter) > 0 && !allowedFilter[wi.TenantId] {
				continue
			}
			if !s.CanCallerViewWorkItem(ctx, caller, wi) {
				continue
			}
			out = append(out, wi)
		}
		return out, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.SortedWorkItemsLocked(caller, filterTenants), nil
}
