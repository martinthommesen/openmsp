package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/policy"
	opaPolicy "github.com/martinthommesen/openmsp/policies/opa"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const MaxDeltaRingSize = 4096

// CallerPrincipal represents the cryptographically verified OIDC JWT principal.
type CallerPrincipal struct {
	SubjectID     string
	Role          string // "msp_operator", "msp_lead", "client_admin", "client_it_staff", "client_approver", "client_requester", "compliance_auditor", "agent_worker"
	BoundTenantID string // mandatory for client_* and agent_worker tokens
}

func (c CallerPrincipal) IsMSP() bool {
	return c.Role == "msp_operator" || c.Role == "msp_lead"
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

type Permission int

const (
	PermReadOperational Permission = iota + 1
	PermCreateTicketOrOrder
	PermManageWorkItemOps
	PermManageTenantAdmin
	PermManageConnectors
	PermAgentExecution
)

type StateConfig struct {
	Profile              string
	Domain               string
	TMFEnabled           bool
	TMFBasePath          string
	CORSAllowedOrigins   []string
	EdgeTokenAEADKey     []byte
	TransitHMACKey       []byte
	CapabilitySigningKey []byte
	EmailPepper          []byte
	OIDCIssuer           string
	OIDCAudience         string
	OIDCPublicKeyPEM     []byte
}

func ConfigFromEnv() (StateConfig, error) {
	profile := strings.TrimSpace(os.Getenv("OPENMSP_PROFILE"))
	if profile == "" {
		profile = "k3d-dev"
	}
	if profile != "k3d-dev" && profile != "production-ha" {
		return StateConfig{}, fmt.Errorf("invalid OPENMSP_PROFILE %q (must be k3d-dev or production-ha)", profile)
	}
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

	return StateConfig{
		Profile:              profile,
		Domain:               domain,
		TMFEnabled:           tmfEnabled,
		TMFBasePath:          tmfBase,
		CORSAllowedOrigins:   allowedOrigins,
		EdgeTokenAEADKey:     []byte(os.Getenv("OPENMSP_EDGE_TOKEN_AEAD_KEY")),
		TransitHMACKey:       []byte(os.Getenv("OPENMSP_TRANSIT_HMAC_KEY")),
		CapabilitySigningKey: []byte(os.Getenv("OPENMSP_CAPABILITY_SIGNING_KEY")),
		EmailPepper:          []byte(os.Getenv("OPENMSP_EMAIL_PEPPER")),
		OIDCIssuer:           issuer,
		OIDCAudience:         aud,
		OIDCPublicKeyPEM:     pubPEM,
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
	Resolved   *v1.ResolvedSubject
	EmailHMAC  string
	DEK        []byte
	NIS2HoldAt *time.Time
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
	Envelope         *v1.EdgeTaskEnvelope
	LeasedUntil      time.Time
	Cancelled        bool
	Completed        bool
	LastBeat         time.Time
}

type workItemLinkRecord struct {
	TenantID string
	Link     *v1.WorkItemLink
}

// Explicit server-side MCP Tool Registry (replaces vulnerable substring classification).
// Any unregistered tool fails closed to `"destructive"`.
var registeredMCPToolClasses = map[string]string{
	"prometheus.queryRange":             "read_only",
	"grafana.inspectSloBurn":            "read_only",
	"argocd.inspectAppDiff":             "read_only",
	"opentofu.inspectDrift":             "read_only",
	"catalog.createRollbackPullRequest": "low_risk_catalog",
	"catalog.createRevertMergeRequest":  "low_risk_catalog",
	"catalog.provisionNamespace":        "low_risk_catalog",
	"catalog.grantTimeBoxedRole":        "low_risk_catalog",
	"argocd.rollbackToRevision":         "state_mutation",
	"k8s.scaleDeployment":               "state_mutation",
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
type State struct {
	mu           sync.RWMutex
	Config       StateConfig
	storeEpochID string
	jetstreamSeq atomic.Uint64
	zedCounter   atomic.Uint64
	idCounter    atomic.Uint64

	emailPepper  []byte
	AuditLedger  *audit.Ledger
	Graph        *graph.Engine
	OPA          *policy.Engine
	CEL          *blueprint.Evaluator
	EdgeSealer   *crypto.EdgeTokenSealer
	Capabilities *crypto.CapabilityAuthority
	TokenAuth    *crypto.TokenAuthority
	SpiffeDev    *crypto.EphemeralSpiffeBundle // populated in k3d-dev & unit tests

	provider          *v1.Provider
	tenants           map[string]*v1.Tenant
	subUnits          map[string][]*v1.SubUnit
	teams             map[string][]*v1.Team
	partyRoles        map[string][]*v1.PartyRole
	subjects          map[string]map[string]*subjectVaultEntry // tenantID -> pseudonymID -> entry
	jitGrants         map[string]*jitElevationGrant            // "tenantID|subjectID" -> grant
	blueprints        map[string]*v1.Blueprint
	overrides         map[string]*v1.TenantBlueprintOverride // "tenantID|key|major"
	calendars         map[string][]*v1.BusinessCalendar
	slaPolicies       map[string][]*v1.SlaPolicy
	maintWindows      map[string][]*v1.MaintenanceWindow
	knowledge         map[string]*v1.KnowledgeEntry
	alarms            map[string]*v1.Alarm
	alarmDedup        map[string]string // "tenantID|dedupFingerprint" -> alarmID
	workItems         map[string]*v1.WorkItem
	timelines         map[string][]*v1.TimelineEntry // workItemID -> entries
	attachments       map[string]*v1.Attachment
	links             map[string][]*workItemLinkRecord   // sourceWorkItemID -> tenant-scoped links
	swarmMasters      map[string]string                  // masterWorkItemID -> masterTenantID
	swarmChildren     map[string][]*v1.SwarmChildSummary // masterWorkItemID -> children
	agentExecs        map[string]*v1.AgentExecution
	execByIdemKey     map[string]string // "tenantID|idemKey" -> execID
	evalByIdemKey     map[string]*v1.EvaluateAgentActionResponse
	agentTraces       map[string][]*v1.AgentTraceFrame // agentExecutionID -> frames
	approvals         map[string]*v1.ApprovalRequestSummary
	connectors        map[string]*v1.ConnectorBinding
	edgeTasks         map[string]*queuedEdgeTask // rawTokenID -> task
	hubSubscriptions  map[string]*v1.HubSubscription
	webhookDeliveries map[string][]*v1.WebhookDeliveryRecord
	merkleAnchors     map[string][]*v1.MerkleAnchorView
	blastCharges      map[string][]blastChargeRecord // tenantID -> 1h sliding charges
	provenanceLog     map[string][]*v1.AssertionProvenanceRecord

	deltaLog       []*v1.EntityDelta
	minRetainedSeq uint64
	deltaWaitCh    chan struct{}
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

	aeadKey, err := randomSecretOrEnv(cfg.EdgeTokenAEADKey, isProd, "OPENMSP_EDGE_TOKEN_AEAD_KEY")
	if err != nil {
		return nil, err
	}
	hmacKey, err := randomSecretOrEnv(cfg.TransitHMACKey, isProd, "OPENMSP_TRANSIT_HMAC_KEY")
	if err != nil {
		return nil, err
	}
	capKey, err := randomSecretOrEnv(cfg.CapabilitySigningKey, isProd, "OPENMSP_CAPABILITY_SIGNING_KEY")
	if err != nil {
		return nil, err
	}
	pepper, err := randomSecretOrEnv(cfg.EmailPepper, isProd, "OPENMSP_EMAIL_PEPPER")
	if err != nil {
		return nil, err
	}

	var tokenAuth *crypto.TokenAuthority
	var spiffeDev *crypto.EphemeralSpiffeBundle
	if isProd {
		if len(cfg.OIDCPublicKeyPEM) == 0 {
			return nil, errors.New("OPENMSP_OIDC_PUBLIC_KEY_PEM or OPENMSP_OIDC_PUBLIC_KEY_FILE is mandatory in production-ha")
		}
		tokenAuth, err = crypto.NewOIDCTokenAuthorityFromPEM(cfg.OIDCIssuer, cfg.OIDCAudience, cfg.OIDCPublicKeyPEM)
		if err != nil {
			return nil, err
		}
	} else {
		if len(cfg.OIDCPublicKeyPEM) > 0 {
			tokenAuth, err = crypto.NewOIDCTokenAuthorityFromPEM(cfg.OIDCIssuer, cfg.OIDCAudience, cfg.OIDCPublicKeyPEM)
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

	s := &State{
		Config:            cfg,
		storeEpochID:      "epoch-openmsp-v03-primary",
		emailPepper:       pepper,
		AuditLedger:       audit.NewLedger(hmacKey),
		Graph:             graph.NewEngine("tenant-msp-shared-infra"),
		OPA:               opaEngine,
		CEL:               celEval,
		EdgeSealer:        edgeSealer,
		Capabilities:      crypto.NewCapabilityAuthority(capKey),
		TokenAuth:         tokenAuth,
		SpiffeDev:         spiffeDev,
		tenants:           make(map[string]*v1.Tenant),
		subUnits:          make(map[string][]*v1.SubUnit),
		teams:             make(map[string][]*v1.Team),
		partyRoles:        make(map[string][]*v1.PartyRole),
		subjects:          make(map[string]map[string]*subjectVaultEntry),
		jitGrants:         make(map[string]*jitElevationGrant),
		blueprints:        make(map[string]*v1.Blueprint),
		overrides:         make(map[string]*v1.TenantBlueprintOverride),
		calendars:         make(map[string][]*v1.BusinessCalendar),
		slaPolicies:       make(map[string][]*v1.SlaPolicy),
		maintWindows:      make(map[string][]*v1.MaintenanceWindow),
		knowledge:         make(map[string]*v1.KnowledgeEntry),
		alarms:            make(map[string]*v1.Alarm),
		alarmDedup:        make(map[string]string),
		workItems:         make(map[string]*v1.WorkItem),
		timelines:         make(map[string][]*v1.TimelineEntry),
		attachments:       make(map[string]*v1.Attachment),
		links:             make(map[string][]*workItemLinkRecord),
		swarmMasters:      make(map[string]string),
		swarmChildren:     make(map[string][]*v1.SwarmChildSummary),
		agentExecs:        make(map[string]*v1.AgentExecution),
		execByIdemKey:     make(map[string]string),
		evalByIdemKey:     make(map[string]*v1.EvaluateAgentActionResponse),
		agentTraces:       make(map[string][]*v1.AgentTraceFrame),
		approvals:         make(map[string]*v1.ApprovalRequestSummary),
		connectors:        make(map[string]*v1.ConnectorBinding),
		edgeTasks:         make(map[string]*queuedEdgeTask),
		hubSubscriptions:  make(map[string]*v1.HubSubscription),
		webhookDeliveries: make(map[string][]*v1.WebhookDeliveryRecord),
		merkleAnchors:     make(map[string][]*v1.MerkleAnchorView),
		blastCharges:      make(map[string][]blastChargeRecord),
		provenanceLog:     make(map[string][]*v1.AssertionProvenanceRecord),
		deltaWaitCh:       make(chan struct{}),
	}
	s.zedCounter.Store(100)
	s.idCounter.Store(5000)
	s.seedReferenceEnvironment()
	return s, nil
}

// AuthenticateHeader verifies a signed `Authorization: Bearer <jwt>` header.
// Raw `X-OpenMSP-Actor-*` headers are NEVER trusted, and missing credentials
// fail closed with `CodeUnauthenticated`.
func (s *State) AuthenticateHeader(h http.Header) (CallerPrincipal, error) {
	claims, err := s.TokenAuth.VerifyBearerHeader(h.Get("Authorization"), time.Now().UTC())
	if err != nil {
		return CallerPrincipal{}, connect.NewError(connect.CodeUnauthenticated, err)
	}
	return CallerPrincipal{
		SubjectID:     claims.Subject,
		Role:          claims.Role,
		BoundTenantID: claims.BoundTenantID,
	}, nil
}

func (s *State) nextID(prefix string) string {
	n := s.idCounter.Add(1)
	return fmt.Sprintf("%s-%d", prefix, n)
}

func (s *State) nextConsistency() *v1.ConsistencyMetadata {
	zed := s.zedCounter.Add(1)
	seq := s.jetstreamSeq.Load()
	return &v1.ConsistencyMetadata{
		StoreEpochId:    s.storeEpochID,
		SpicedbZedToken: fmt.Sprintf("zed-%d", zed),
		JetstreamSeq:    seq,
		TraceId:         fmt.Sprintf("tr-%d", zed),
	}
}

func (s *State) currentConsistency() *v1.ConsistencyMetadata {
	return &v1.ConsistencyMetadata{
		StoreEpochId:    s.storeEpochID,
		SpicedbZedToken: fmt.Sprintf("zed-%d", s.zedCounter.Load()),
		JetstreamSeq:    s.jetstreamSeq.Load(),
		TraceId:         fmt.Sprintf("tr-%d", s.zedCounter.Load()),
	}
}

func (s *State) appendAuditLocked(tenantID string, caller CallerPrincipal, action, targetURI string, payload any) *v1.AuditSeal {
	zedTok := fmt.Sprintf("zed-%d", s.zedCounter.Add(1))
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
	case *v1.Alarm:
		d.Payload = &v1.EntityDelta_Alarm{Alarm: proto.Clone(p).(*v1.Alarm)}
	case *v1.ApprovalRequestSummary:
		d.Payload = &v1.EntityDelta_Approval{Approval: proto.Clone(p).(*v1.ApprovalRequestSummary)}
	case *v1.CfsHealthSummary:
		d.Payload = &v1.EntityDelta_CfsHealth{CfsHealth: proto.Clone(p).(*v1.CfsHealthSummary)}
	}
	s.deltaLog = append(s.deltaLog, d)
	if len(s.deltaLog) > MaxDeltaRingSize {
		drop := len(s.deltaLog) - MaxDeltaRingSize
		s.deltaLog = append([]*v1.EntityDelta(nil), s.deltaLog[drop:]...)
		s.minRetainedSeq = s.deltaLog[0].JetstreamSeq
	} else if s.minRetainedSeq == 0 {
		s.minRetainedSeq = d.JetstreamSeq
	}
	close(s.deltaWaitCh)
	s.deltaWaitCh = make(chan struct{})
	return seq
}

// CanAccessTenantLocked enforces SpiceDB operational data-plane boundaries,
// including JIT Customer Lockbox restrictions and strict tenant binding.
// Note: `compliance_auditor` NEVER receives operational data-plane access here;
// auditors are restricted strictly to metadata-only `AuditService` verification.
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
// with `schemas/spicedb/schema.zed`.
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
	case PermReadOperational:
		return nil
	case PermCreateTicketOrOrder:
		return nil
	case PermManageWorkItemOps:
		if caller.Role == "client_requester" {
			return connect.NewError(connect.CodePermissionDenied, errors.New("client_requester cannot execute operator state transitions or alarm mutations"))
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
		if caller.Role == "agent_worker" || caller.IsMSP() {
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
		return caller.IsMSP() || caller.Role == "client_admin" || caller.Role == "client_it_staff" || caller.Role == "client_approver" || caller.Role == "agent_worker"
	default:
		return caller.IsMSP() || caller.IsClientRole() || caller.Role == "agent_worker"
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

	s.provider = &v1.Provider{
		Id:                "prov-nordiccloud",
		Slug:              "nordiccloud-msp",
		DisplayName:       "NordicCloud Managed Operations",
		ZitadelInstanceId: "zitadel-eu-north-1",
		RootInfraTenantId: "tenant-msp-shared-infra",
		CreatedAt:         tsNow,
		UpdatedAt:         tsNow,
	}

	s.tenants["tenant-msp-shared-infra"] = &v1.Tenant{
		Id:                    "tenant-msp-shared-infra",
		ProviderId:            s.provider.Id,
		Slug:                  "msp-shared-infra",
		DisplayName:           "NordicCloud Shared Core Platform",
		IsProviderRootInfra:   true,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-shared-001",
		OpenbaoTransitKekName: "kek-msp-shared-infra",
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

	s.tenants["tenant-fjordbank"] = &v1.Tenant{
		Id:                    "tenant-fjordbank",
		ProviderId:            s.provider.Id,
		Slug:                  "fjordbank-asa",
		DisplayName:           "FjordBank ASA",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-fjordbank-101",
		OpenbaoTransitKekName: "kek-fjordbank-asa",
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

	s.tenants["tenant-oslologistics"] = &v1.Tenant{
		Id:                    "tenant-oslologistics",
		ProviderId:            s.provider.Id,
		Slug:                  "oslo-logistics",
		DisplayName:           "Oslo Logistics AS",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-oslolog-102",
		OpenbaoTransitKekName: "kek-oslo-logistics",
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

	s.tenants["tenant-bergenenergy"] = &v1.Tenant{
		Id:                    "tenant-bergenenergy",
		ProviderId:            s.provider.Id,
		Slug:                  "bergen-energy",
		DisplayName:           "Bergen Energy Grid",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-bergen-103",
		OpenbaoTransitKekName: "kek-bergen-energy",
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

	s.tenants["tenant-nordicdefense"] = &v1.Tenant{
		Id:                    "tenant-nordicdefense",
		ProviderId:            s.provider.Id,
		Slug:                  "nordic-defense",
		DisplayName:           "Nordic Defense Systems",
		IsProviderRootInfra:   false,
		Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
		ZitadelOrgId:          "zorg-ndef-104",
		OpenbaoTransitKekName: "kek-nordic-defense",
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

	s.teams["tenant-fjordbank"] = []*v1.Team{
		{Id: "team-sre-payments", TenantId: "tenant-fjordbank", Slug: "sre-payments", DisplayName: "Payments Reliability Squad", PagingWebhook: "https://alert.nordiccloud.no/hooks/payments", CreatedAt: tsNow},
		{Id: "team-platform-k8s", TenantId: "tenant-fjordbank", Slug: "platform-k8s", DisplayName: "Kubernetes Platform Engineering", PagingWebhook: "https://alert.nordiccloud.no/hooks/k8s", CreatedAt: tsNow},
	}
	s.subjects["tenant-fjordbank"] = map[string]*subjectVaultEntry{
		"sub-astrid-lindqvist": {
			Resolved:  &v1.ResolvedSubject{SubjectPseudonymId: "sub-astrid-lindqvist", DisplayName: "Astrid Lindqvist (MSP Lead SRE)", Email: "astrid@nordiccloud.no"},
			EmailHMAC: crypto.BlindEmailHMAC(s.emailPepper, "tenant-fjordbank", "astrid@nordiccloud.no"),
			DEK:       []byte("dek-astrid-fjordbank-01"),
		},
		"sub-henrik-solberg": {
			Resolved:  &v1.ResolvedSubject{SubjectPseudonymId: "sub-henrik-solberg", DisplayName: "Henrik Solberg (FjordBank Prod Owner)", Email: "henrik.solberg@fjordbank.no"},
			EmailHMAC: crypto.BlindEmailHMAC(s.emailPepper, "tenant-fjordbank", "henrik.solberg@fjordbank.no"),
			DEK:       []byte("dek-henrik-fjordbank-02"),
		},
	}

	seedAssertions := []graph.Assertion{
		{
			TenantID: "tenant-msp-shared-infra", Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:shared:eu-north-envoy-mesh", SubjectSubtype: "EnvoyGatewayCluster",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "EU-North Shared Envoy Gateway", "environment": "production", "region": "eu-north-1"},
		},
		{
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "party",
			SubjectURI: "sid:party:fjordbank-retail", SubjectSubtype: "OrganizationDivision",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "FjordBank Retail Banking", "is_vip": true},
		},
		{
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "agreement",
			SubjectURI: "sid:agreement:sla-platinum-24x7", SubjectSubtype: "SlaAgreement",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Platinum 24x7 Banking SLA", "tier_code": "platinum"},
		},
		{
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "customer_facing_service",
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
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "resource_facing_service",
			SubjectURI: "sid:rfs:fjordbank:payment-gateway", SubjectSubtype: "MicroserviceMeshRFS",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Payment Gateway RFS", "environment": "production", "namespace": "prod-payments"},
		},
		{
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:k8s:deploy/checkout-api", SubjectSubtype: "KubernetesDeployment",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{
				"display_name": "deploy/checkout-api (prod-payments)",
				"environment":  "production",
				"image":        "ghcr.io/fjordbank/checkout-api:2026.12.21-a81f2c9",
				"replicas":     "6/6 crashing (502 upstream pool exhaustion)",
			},
		},
		{
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:rds:payments-pg-primary", SubjectSubtype: "CloudNativePGCluster",
			SourceConnector: "opentofu", SourcePriority: 85, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "cnpg/payments-pg-primary", "environment": "production", "max_connections": 200},
		},
		{
			TenantID: "tenant-fjordbank", Kind: "node_upsert", SubjectLayer: "change_event",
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
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "party", SubjectURI: "sid:party:fjordbank-retail", Predicate: "SUBSCRIBES_TO", ObjectLayer: "customer_facing_service", ObjectURI: "sid:cfs:fjordbank:instant-payments", SourceConnector: "human-attestation", FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now},
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", Predicate: "GOVERNED_BY", ObjectLayer: "agreement", ObjectURI: "sid:agreement:sla-platinum-24x7", SourceConnector: "human-attestation", FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now},
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:fjordbank:instant-payments", Predicate: "REALIZED_BY", ObjectLayer: "resource_facing_service", ObjectURI: "sid:rfs:fjordbank:payment-gateway", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:deploy/checkout-api", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "resource", SubjectURI: "sid:resource:k8s:deploy/checkout-api", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:rds:payments-pg-primary", SourceConnector: "opentofu", CallerIsMSP: true, Now: now},
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "resource_facing_service", SubjectURI: "sid:rfs:fjordbank:payment-gateway", Predicate: "DEPENDS_ON", ObjectTenantID: "tenant-msp-shared-infra", ObjectLayer: "resource", ObjectURI: "sid:resource:shared:eu-north-envoy-mesh", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{TenantID: "tenant-fjordbank", Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: "sid:change:argocd:sync-a81f2c9", Predicate: "MODIFIED", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:deploy/checkout-api", SourceConnector: "argocd", CallerIsMSP: true, Now: now.Add(-7 * time.Minute)},
		{
			TenantID: "tenant-oslologistics", Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:oslologistics:fleet-routing", SubjectSubtype: "LogisticsTelemetryCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Nordic Fleet Dispatch API", "environment": "staging", "business_criticality": "medium"},
		},
		{
			TenantID: "tenant-oslologistics", Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:k8s:ns/staging-dispatch", SubjectSubtype: "KubernetesNamespace",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "ns/staging-dispatch", "environment": "staging"},
		},
		{TenantID: "tenant-oslologistics", Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:oslologistics:fleet-routing", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:ns/staging-dispatch", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{
			TenantID: "tenant-bergenenergy", Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:bergenenergy:scada-telemetry", SubjectSubtype: "TelemetryIngestionCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Hydro Substation Telemetry Stream", "environment": "staging", "business_criticality": "medium"},
		},
		{
			TenantID: "tenant-bergenenergy", Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:k8s:deploy/telemetry-buffer", SubjectSubtype: "KubernetesDeployment",
			SourceConnector: "argocd", SourcePriority: 90, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "deploy/telemetry-buffer", "environment": "staging"},
		},
		{TenantID: "tenant-bergenenergy", Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:bergenenergy:scada-telemetry", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:k8s:deploy/telemetry-buffer", SourceConnector: "argocd", CallerIsMSP: true, Now: now},
		{
			TenantID: "tenant-nordicdefense", Kind: "node_upsert", SubjectLayer: "customer_facing_service",
			SubjectURI: "sid:cfs:nordicdefense:airgap-command", SubjectSubtype: "SovereignRelayCFS",
			SourceConnector: "human-attestation", SourcePriority: 100, FreshnessPolicy: "human_attested", CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "Sovereign Airgap Telemetry Relay", "environment": "production", "business_criticality": "mission_critical", "require_client_prod_cosign": true},
		},
		{
			TenantID: "tenant-nordicdefense", Kind: "node_upsert", SubjectLayer: "resource",
			SubjectURI: "sid:resource:nordicdefense:wireguard-gw-01", SubjectSubtype: "SovereignGateway",
			SourceConnector: "opentofu", SourcePriority: 95, CallerIsMSP: true, Now: now,
			Attributes: map[string]any{"display_name": "wireguard-gw-01 (no-oslo-sovereign)", "environment": "production"},
		},
		{TenantID: "tenant-nordicdefense", Kind: "edge_upsert", SubjectLayer: "customer_facing_service", SubjectURI: "sid:cfs:nordicdefense:airgap-command", Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:nordicdefense:wireguard-gw-01", SourceConnector: "opentofu", CallerIsMSP: true, Now: now},
	}
	for _, a := range seedAssertions {
		_ = s.Graph.ApplyAssertion(a)
	}
	s.Graph.UpsertAlias("tenant-fjordbank", "prom://prod-payments/deployment/checkout-api", "sid:resource:k8s:deploy/checkout-api")

	s.blueprints["bp-k8s-namespace"] = &v1.Blueprint{
		Id:                      "bp-k8s-namespace",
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
		CelRules:                &v1.BlueprintCelRules{TransitionGuardExpr: `to_state != "RESOLVED" || fields["namespace_slug"] != ""`, TeamRoutingExpr: `environment == "production" ? "team-platform-k8s" : "team-sre-payments"`},
		FulfillmentWorkflowName: "provisionK8sNamespaceWorkflow",
		MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
		GitopsSourceRef:         "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/k8s-namespace@v1.2.0",
		CreatedAt:               tsNow,
	}
	s.blueprints["bp-argocd-rollback"] = &v1.Blueprint{
		Id:                      "bp-argocd-rollback",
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
		CelRules:                &v1.BlueprintCelRules{TransitionGuardExpr: `to_state != "CLOSED" || from_state == "RESOLVED"`, TeamRoutingExpr: `"team-sre-payments"`},
		FulfillmentWorkflowName: "argoCdRollbackRemediationWorkflow",
		MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS,
		GitopsSourceRef:         "git::https://github.com/nordiccloud/openmsp-blueprints//runbooks/argocd-rollback@v1.0.0",
		CreatedAt:               tsNow,
	}
	s.blueprints["bp-jit-role-access"] = &v1.Blueprint{
		Id:                      "bp-jit-role-access",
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
		CelRules:                &v1.BlueprintCelRules{TransitionGuardExpr: `true`, TeamRoutingExpr: `"team-platform-k8s"`},
		FulfillmentWorkflowName: "grantTimeBoxedRoleWorkflow",
		MaxAutonomyTier:         v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
		GitopsSourceRef:         "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/jit-role@v1.1.0",
		CreatedAt:               tsNow,
	}

	s.slaPolicies["tenant-fjordbank"] = []*v1.SlaPolicy{
		{
			Id:            "sla-fjordbank-platinum",
			TenantId:      "tenant-fjordbank",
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

	s.knowledge["kb-pg-pool-exhaustion"] = &v1.KnowledgeEntry{
		Id:                    "kb-pg-pool-exhaustion",
		ProviderId:            s.provider.Id,
		TenantId:              "tenant-fjordbank",
		EntryKind:             "VERIFIED_RUNBOOK",
		Visibility:            v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Title:                 "CloudNativePG Connection Saturation After Replica Pool Increase",
		BodyTokenizedMarkdown: "When `max_pool_size * pod_replicas` exceeds `cnpg.max_connections` (200), `checkout-api` returns HTTP 502 with `FATAL: sorry, too many clients already`. Revert the ArgoCD sync revision immediately before scaling PgBouncer.",
		RelatedCfsUris:        []string{"sid:cfs:fjordbank:instant-payments"},
		Version:               2,
		UpdatedAt:             tsNow,
	}

	wi1 := &v1.WorkItem{
		Id:                     "wi-fb-1042",
		TenantId:               "tenant-fjordbank",
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:             "FB-INC-1042",
		Title:                  "Checkout API HTTP 5xx Surge (38.4%): PG Connection Pool Exhausted",
		DescriptionTokenizedMd: "Prometheus alert `HighErrorRate5xx` fired in `prod-payments` 7m after ArgoCD sync `a81f2c9` raised per-pod pool size from 25 to 60 across 6 replicas (360 > 200 max_connections).",
		LifecycleState:         "IN_PROGRESS",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		Priority:               1,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		RequesterPseudonymId:   "sub-henrik-solberg",
		AssignedTeamId:         "team-sre-payments",
		AssigneePseudonymId:    "sub-astrid-lindqvist",
		PrimaryResourceUri:     "sid:resource:k8s:deploy/checkout-api",
		ImpactedCfsUris:        []string{"sid:cfs:fjordbank:instant-payments"},
		BlueprintId:            "bp-argocd-rollback",
		SlaPolicyId:            "sla-fjordbank-platinum",
		TemporalWorkflowId:     "wf-triage-wi-fb-1042",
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
	s.workItems[wi1.Id] = wi1

	wi2 := &v1.WorkItem{
		Id:                     "wi-ol-2018",
		TenantId:               "tenant-oslologistics",
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		DisplayKey:             "OL-ORD-2018",
		Title:                  "Provision Staging Namespace & Telemetry Role for Route-Optimizer v3",
		DescriptionTokenizedMd: "Multi-item TMF641 Service Order submitted from Oslo Logistics Portal; eligible for Tier-2 Catalog Autopilot.",
		LifecycleState:         "IN_PROGRESS",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:               3,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		AssignedTeamId:         "team-platform-k8s",
		PrimaryResourceUri:     "sid:resource:k8s:ns/staging-dispatch",
		ImpactedCfsUris:        []string{"sid:cfs:oslologistics:fleet-routing"},
		BlueprintId:            "bp-k8s-namespace",
		CustomFieldsJson:       `{"namespace_slug":"route-opt-stg","environment":"staging","cpu_quota_cores":16,"cost_center":"CC-4410"}`,
		OrderItems: []*v1.ServiceOrderItem{
			{
				Id:                         "soi-1",
				ItemCode:                   "ns-route-opt-stg",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				ItemState:                  "COMPLETED",
				BlueprintId:                "bp-k8s-namespace",
				TargetCfsUri:               "sid:cfs:oslologistics:fleet-routing",
				ServiceCharacteristicsJson: `{"namespace_slug":"route-opt-stg","environment":"staging","cpu_quota_cores":16,"cost_center":"CC-4410"}`,
				CreatedAt:                  timestamppb.New(now.Add(-18 * time.Minute)),
				UpdatedAt:                  timestamppb.New(now.Add(-12 * time.Minute)),
			},
			{
				Id:                         "soi-2",
				ItemCode:                   "iam-route-opt-logs",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				ItemState:                  "IN_PROGRESS",
				BlueprintId:                "bp-jit-role-access",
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
	s.workItems[wi2.Id] = wi2

	wi3 := &v1.WorkItem{
		Id:                     "wi-be-3009",
		TenantId:               "tenant-bergenenergy",
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:             "BE-INC-3009",
		Title:                  "Staging SCADA Telemetry Buffer Consumer Lag > 15s",
		DescriptionTokenizedMd: "Tier-3 Autonomous remediation scaled consumer partition workers within sliding hourly blast budget (1/6 units used).",
		LifecycleState:         "RESOLVED",
		StatusChangeReason:     "Auto-remediated via Tier-3 state_mutation within non-VIP staging envelope",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_WARNING,
		Priority:               3,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		PrimaryResourceUri:     "sid:resource:k8s:deploy/telemetry-buffer",
		ImpactedCfsUris:        []string{"sid:cfs:bergenenergy:scada-telemetry"},
		SlaTimers: []*v1.SlaTimerSnapshot{
			{MetricKind: "RESOLUTION", TargetDurationSecs: 3600, AccumulatedActiveSecs: 94, ClockRunning: false, CompletedAt: timestamppb.New(now.Add(-22 * time.Minute))},
		},
		Version:    2,
		CreatedAt:  timestamppb.New(now.Add(-24 * time.Minute)),
		UpdatedAt:  timestamppb.New(now.Add(-22 * time.Minute)),
		ResolvedAt: timestamppb.New(now.Add(-22 * time.Minute)),
	}
	s.workItems[wi3.Id] = wi3

	// Active sovereign security incident inside JIT-locked `tenant-nordicdefense`:
	// Invisible prior to JIT break-glass, while allowing ticket-verified elevation for `ND-SEC-881`!
	wi4 := &v1.WorkItem{
		Id:                     "wi-nd-881",
		TenantId:               "tenant-nordicdefense",
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		DisplayKey:             "ND-SEC-881",
		Title:                  "Sovereign WireGuard Tunnel Keepalive Jitter on wireguard-gw-01",
		DescriptionTokenizedMd: "Edge mTLS probe detected packet loss > 4.2% on sovereign relay `wireguard-gw-01`. Tier-0 Observe-Only policy blocked automated tunnel bounce; paged SOC with sanitized ticket key `ND-SEC-881`.",
		LifecycleState:         "OPEN",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Priority:               1,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		PrimaryResourceUri:     "sid:resource:nordicdefense:wireguard-gw-01",
		ImpactedCfsUris:        []string{"sid:cfs:nordicdefense:airgap-command"},
		SlaTimers: []*v1.SlaTimerSnapshot{
			{MetricKind: "RESOLUTION", TargetDurationSecs: 1800, AccumulatedActiveSecs: 180, ClockRunning: true, ProjectedBreachAt: timestamppb.New(now.Add(27 * time.Minute))},
		},
		Version:   1,
		CreatedAt: timestamppb.New(now.Add(-3 * time.Minute)),
		UpdatedAt: tsNow,
	}
	s.workItems[wi4.Id] = wi4

	alm1 := &v1.Alarm{
		Id:                  "alm-9001",
		TenantId:            "tenant-fjordbank",
		ConnectorBindingId:  "conn-fb-prom",
		ExternalAlarmId:     "alertmanager-88120a",
		DedupFingerprint:    "fp-fb-checkout-5xx",
		AlarmType:           "QualityOfServiceAlarm",
		PerceivedSeverity:   v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		AlarmState:          v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		AckState:            v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED,
		AckActorPseudonymId: "sub-astrid-lindqvist",
		AckAt:               timestamppb.New(now.Add(-5 * time.Minute)),
		ProbableCause:       "ConnectionPoolExhausted",
		SpecificProblem:     "HTTP 5xx error ratio 38.4% on deploy/checkout-api (threshold 2.0%)",
		IsRootCause:         true,
		CorrelatedAlarmIds:  []string{"alm-9002"},
		AffectedResourceUri: "sid:resource:k8s:deploy/checkout-api",
		ProposedRepair:      "Revert ArgoCD Application payments-checkout from a81f2c9 to 7f3d901",
		WorkItemId:          wi1.Id,
		RaisedAt:            timestamppb.New(now.Add(-6 * time.Minute)),
		UpdatedAt:           tsNow,
	}
	s.alarms[alm1.Id] = alm1
	s.alarmDedup[alm1.TenantId+"|"+alm1.DedupFingerprint] = alm1.Id

	alm2 := &v1.Alarm{
		Id:                  "alm-9002",
		TenantId:            "tenant-fjordbank",
		ConnectorBindingId:  "conn-fb-otel",
		ExternalAlarmId:     "tempo-slo-burn-991",
		DedupFingerprint:    "fp-fb-vipps-slo-burn",
		AlarmType:           "ProcessingErrorAlarm",
		PerceivedSeverity:   v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		AlarmState:          v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		AckState:            v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED,
		ProbableCause:       "UpstreamDependencyFailure",
		SpecificProblem:     "Vipps & SEPA Instant Checkout fast-burn SLO budget > 14.4x",
		IsRootCause:         false,
		AffectedResourceUri: "sid:rfs:fjordbank:payment-gateway",
		WorkItemId:          wi1.Id,
		RaisedAt:            timestamppb.New(now.Add(-5 * time.Minute)),
		UpdatedAt:           tsNow,
	}
	s.alarms[alm2.Id] = alm2
	s.alarmDedup[alm2.TenantId+"|"+alm2.DedupFingerprint] = alm2.Id

	alm3 := &v1.Alarm{
		Id:                  "alm-9081",
		TenantId:            "tenant-nordicdefense",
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
			Id:                "tle-101",
			TenantId:          "tenant-fjordbank",
			WorkItemId:        wi1.Id,
			EntryType:         "ALARM_CORRELATED",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			AuthorPseudonymId: "sys-event-correlator",
			AuthorKind:        "system",
			BodyTokenizedMd:   "Correlated 2 alarms (`HighErrorRate5xx`, `VippsFastBurnSLO`) impacting **Vipps & SEPA Instant Checkout** (`Platinum 24x7`).",
			CreatedAt:         timestamppb.New(now.Add(-6 * time.Minute)),
		},
		{
			Id:                "tle-102",
			TenantId:          "tenant-fjordbank",
			WorkItemId:        wi1.Id,
			EntryType:         "INTERNAL_SRE_NOTE",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
			AuthorPseudonymId: "sub-astrid-lindqvist",
			AuthorKind:        "msp_operator",
			BodyTokenizedMd:   "MSP internal check: Shared EU-North Envoy Gateway (`tenant-msp-shared-infra`) is healthy at 0.01% error rate; fault is isolated to FjordBank `cnpg/payments-pg-primary` saturation.",
			CreatedAt:         timestamppb.New(now.Add(-5 * time.Minute)),
		},
		{
			Id:                "tle-103",
			TenantId:          "tenant-fjordbank",
			WorkItemId:        wi1.Id,
			EntryType:         "AGENT_PROPOSAL",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
			AuthorPseudonymId: "agent-triage-v1",
			AuthorKind:        "agent",
			BodyTokenizedMd:   "Root-cause match (0.96 confidence): ArgoCD sync `a81f2c9` modified `deploy/checkout-api` 7m ago. Proposed `argocd.rollbackToRevision` -> `7f3d901`. Blocked by OPA Tier-1 Supervised + Client Production Co-Sign (`APR-501`).",
			CreatedAt:         timestamppb.New(now.Add(-4 * time.Minute)),
		},
	}

	rollbackPayload := `{"application":"payments-checkout","target_sid_uri":"sid:resource:k8s:deploy/checkout-api","target_revision":"7f3d901","expected_current_revision":"a81f2c9"}`
	_, rollbackJCSHash, _ := audit.CanonicalizeJCS(json.RawMessage(rollbackPayload))

	exec1 := &v1.AgentExecution{
		Id:                      "agt-exec-701",
		TenantId:                "tenant-fjordbank",
		WorkItemId:              wi1.Id,
		TemporalWorkflowId:      "wf-triage-wi-fb-1042",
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
		{StepIndex: 2, Phase: v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE, Summary: "CypherGuard traversal matched ChangeEvent `sid:change:argocd:sync-a81f2c9` (1 hop, -7m) and Runbook `kb-pg-pool-exhaustion`.", TokenizedDetailJson: `{"change_uri":"sid:change:argocd:sync-a81f2c9","rollback_ref":"7f3d901","impacted_cfs_count":1}`, Timestamp: timestamppb.New(now.Add(-4*time.Minute - 40*time.Second))},
		{StepIndex: 3, Phase: v1.TracePhase_TRACE_PHASE_OPA_GATE, Summary: "OPA Rego v1 evaluated `argocd.rollbackToRevision` -> `REQUIRE_HUMAN_APPROVAL` (`tier_1_supervised`, `require_client_prod_cosign=true`).", TokenizedDetailJson: `{"outcome":"REQUIRE_HUMAN_APPROVAL","effective_tier":"tier_1_supervised","jcs_sha256":"` + rollbackJCSHash + `"}`, Timestamp: timestamppb.New(now.Add(-4*time.Minute - 20*time.Second))},
		{StepIndex: 4, Phase: v1.TracePhase_TRACE_PHASE_AWAITING_APPROVAL, Summary: "Temporal workflow paused on durable signal `openmsp.approval.apr-501` awaiting MSP SRE + FjordBank Production Owner co-sign.", TokenizedDetailJson: `{"approval_request_id":"apr-501","enforce_four_eyes":true}`, Timestamp: timestamppb.New(now.Add(-4 * time.Minute))},
	}

	apr1 := &v1.ApprovalRequestSummary{
		Id:                      "apr-501",
		TenantId:                "tenant-fjordbank",
		SubjectKind:             "AGENT_MCP_ACTION",
		WorkItemId:              wi1.Id,
		AgentExecutionId:        exec1.Id,
		RequesterPseudonymId:    "agent-triage-v1",
		McpToolName:             "argocd.rollbackToRevision",
		CurrentPayloadJson:      rollbackPayload,
		CurrentPayloadJcsSha256: rollbackJCSHash,
		TargetResourceUris:      []string{"sid:resource:k8s:deploy/checkout-api"},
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
		{Id: "conn-fb-prom", TenantId: "tenant-fjordbank", ConnectorType: "observability.prometheus-alertmanager", Name: "Prometheus & Alertmanager (prod-payments)", MaxSourcePrio: 80, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "openbao://kv/tenant-fjordbank/prom", InboundHmacRef: "openbao://transit/hmac-fb-prom", ConfigPayloadJson: `{"url":"https://prom.internal.fjordbank.no"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: "conn-fb-otel", TenantId: "tenant-fjordbank", ConnectorType: "observability.grafana-otel", Name: "Grafana LGTM / OTel Collector", MaxSourcePrio: 80, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://kv/tenant-fjordbank/grafana", ConfigPayloadJson: `{"otlp_endpoint":"https://otel.nordiccloud.no"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: "conn-fb-argocd", TenantId: "tenant-fjordbank", ConnectorType: "gitops.argocd", Name: "ArgoCD Production Mesh", MaxSourcePrio: 95, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "openbao://kv/tenant-fjordbank/argocd", ConfigPayloadJson: `{"server":"argocd.internal.fjordbank.no","grpc_web":true}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: "conn-fb-github", TenantId: "tenant-fjordbank", ConnectorType: "gitops.github", Name: "GitHub App (fjordbank/payments-gitops)", MaxSourcePrio: 90, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://kv/tenant-fjordbank/github-app", ConfigPayloadJson: `{"org":"fjordbank","repo":"payments-gitops"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: "conn-fb-opentofu", TenantId: "tenant-fjordbank", ConnectorType: "gitops.opentofu", Name: "OpenTofu State & Drift Inspector", MaxSourcePrio: 85, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-oslo-dc1", SecretRefUri: "openbao://kv/tenant-fjordbank/opentofu", ConfigPayloadJson: `{"workspace":"fjordbank-prod-eu-north"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: "conn-ol-datadog", TenantId: "tenant-oslologistics", ConnectorType: "observability.datadog", Name: "Datadog EU Telemetry Webhook", MaxSourcePrio: 80, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://kv/tenant-oslologistics/datadog", ConfigPayloadJson: `{"site":"datadoghq.eu"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
		{Id: "conn-be-cloudevents", TenantId: "tenant-bergenenergy", ConnectorType: "observability.cloudevents", Name: "CloudEvents v1.0 SCADA Gateway", MaxSourcePrio: 80, ExecutionPlane: "EDGE_MTLS", EdgeZone: "no-bergen-hydro1", SecretRefUri: "openbao://kv/tenant-bergenenergy/ce", ConfigPayloadJson: `{"specversion":"1.0"}`, Enabled: true, Version: 1, CreatedAt: tsNow, UpdatedAt: tsNow},
	}
	for _, cb := range day1Connectors {
		s.connectors[cb.Id] = cb
	}

	caller := CallerPrincipal{SubjectID: "sys-bootstrap", Role: "msp_lead"}
	for _, wi := range []*v1.WorkItem{wi1, wi2, wi3, wi4} {
		s.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
		s.appendAuditLocked(wi.TenantId, caller, "work_item.seeded", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"display_key": wi.DisplayKey, "state": wi.LifecycleState})
	}
	for _, al := range []*v1.Alarm{alm1, alm2, alm3} {
		s.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	}
	s.emitDeltaLocked(apr1.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr1.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, apr1)

	entries := s.AuditLedger.List("tenant-fjordbank", 0, 0)
	if len(entries) > 0 {
		s.merkleAnchors["tenant-fjordbank"] = []*v1.MerkleAnchorView{
			{
				Id:                1,
				TenantId:          "tenant-fjordbank",
				FromSeq:           1,
				ToSeq:             entries[len(entries)-1].TenantSeq,
				MerkleRootSha256:  entries[len(entries)-1].EntryHash,
				OpenbaoTransitSig: "vault:v1:hmac-sha256:" + entries[len(entries)-1].OpenBaoTransitHMAC[:32],
				WormObjectUri:     "s3://openmsp-audit-worm-eu-north/tenant-fjordbank/anchor-000001.json",
				AnchoredAt:        tsNow,
			},
		}
	}
}

// SortedWorkItemsLocked returns authorized work items ordered by Priority ASC, DisplayKey ASC.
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
		if !CanViewVisibility(caller, wi.Visibility) {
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
