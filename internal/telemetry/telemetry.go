package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
)

// DefaultHistogramBuckets defines latency buckets (in seconds) for ConnectRPC & TMF v5 handlers.
var DefaultHistogramBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0}

// allowedConnectProcedures is the closed compile-time allowlist of all registered ConnectRPC
// procedures across `:8080`, `:8443`, and `:8444`. Any unrecognized path collapses to `"/unmatched"`
// so unauthenticated path-spraying attacks can NEVER inflate Prometheus label cardinality (`M5-P0-13`).
var allowedConnectProcedures = map[string]bool{
	// PartyService
	openmspv1connect.PartyServiceGetProviderProcedure:                true,
	openmspv1connect.PartyServiceUpdateProviderProcedure:             true,
	openmspv1connect.PartyServiceGetTenantProcedure:                  true,
	openmspv1connect.PartyServiceListAuthorizedTenantsProcedure:      true,
	openmspv1connect.PartyServiceCreateTenantProcedure:               true,
	openmspv1connect.PartyServiceUpdateTenantProcedure:               true,
	openmspv1connect.PartyServiceInitiateTenantOffboardingProcedure:  true,
	openmspv1connect.PartyServiceUpsertSubUnitProcedure:              true,
	openmspv1connect.PartyServiceListSubUnitsProcedure:               true,
	openmspv1connect.PartyServiceDeleteSubUnitProcedure:              true,
	openmspv1connect.PartyServiceUpsertTeamProcedure:                 true,
	openmspv1connect.PartyServiceListTeamsProcedure:                  true,
	openmspv1connect.PartyServiceDeleteTeamProcedure:                 true,
	openmspv1connect.PartyServiceSetTeamMemberProcedure:              true,
	openmspv1connect.PartyServiceUpsertPartyRoleProcedure:            true,
	openmspv1connect.PartyServiceListPartyRolesProcedure:             true,
	openmspv1connect.PartyServiceRevokePartyRoleProcedure:            true,
	openmspv1connect.PartyServiceUpsertSubjectProcedure:              true,
	openmspv1connect.PartyServiceBatchResolveSubjectsProcedure:       true,
	openmspv1connect.PartyServiceEraseSubjectPiiProcedure:            true,
	openmspv1connect.PartyServiceRequestJitElevationProcedure:        true,
	openmspv1connect.PartyServiceRevokeJitElevationProcedure:         true,
	openmspv1connect.PartyServiceCreateScimTokenProcedure:            true,
	openmspv1connect.PartyServiceListScimTokensProcedure:             true,
	openmspv1connect.PartyServiceRevokeScimTokenProcedure:            true,
	openmspv1connect.PartyServiceUpsertScimGroupRoleMappingProcedure: true,
	openmspv1connect.PartyServiceListScimGroupRoleMappingsProcedure:  true,
	openmspv1connect.PartyServiceDeleteScimGroupRoleMappingProcedure: true,

	// TopologyService
	openmspv1connect.TopologyServiceUpsertEntityAliasesProcedure:    true,
	openmspv1connect.TopologyServiceListEntityAliasesProcedure:      true,
	openmspv1connect.TopologyServiceDeleteEntityAliasProcedure:      true,
	openmspv1connect.TopologyServiceIngestAssertionsProcedure:       true,
	openmspv1connect.TopologyServiceListNodeAssertionsProcedure:     true,
	openmspv1connect.TopologyServiceGetNodeProcedure:                true,
	openmspv1connect.TopologyServiceListNodesProcedure:              true,
	openmspv1connect.TopologyServiceGetBlastRadiusProcedure:         true,
	openmspv1connect.TopologyServiceCorrelateRecentChangesProcedure: true,
	openmspv1connect.TopologyServiceGetServiceSubgraphProcedure:     true,

	// OperationsService
	openmspv1connect.OperationsServiceIngestAlarmProcedure:                  true,
	openmspv1connect.OperationsServiceGetAlarmProcedure:                     true,
	openmspv1connect.OperationsServiceListAlarmsProcedure:                   true,
	openmspv1connect.OperationsServiceAcknowledgeAlarmProcedure:             true,
	openmspv1connect.OperationsServiceClearAlarmProcedure:                   true,
	openmspv1connect.OperationsServiceCreateWorkItemProcedure:               true,
	openmspv1connect.OperationsServiceGetWorkItemProcedure:                  true,
	openmspv1connect.OperationsServiceUpdateWorkItemProcedure:               true,
	openmspv1connect.OperationsServiceTransitionWorkItemProcedure:           true,
	openmspv1connect.OperationsServiceTransitionServiceOrderItemProcedure:   true,
	openmspv1connect.OperationsServiceListWorkItemsProcedure:                true,
	openmspv1connect.OperationsServiceAppendTimelineEntryProcedure:          true,
	openmspv1connect.OperationsServiceListTimelineEntriesProcedure:          true,
	openmspv1connect.OperationsServiceCreateAttachmentUploadUrlProcedure:    true,
	openmspv1connect.OperationsServiceConfirmAttachmentUploadProcedure:      true,
	openmspv1connect.OperationsServiceCreateAttachmentDownloadUrlProcedure:  true,
	openmspv1connect.OperationsServiceListAttachmentsProcedure:              true,
	openmspv1connect.OperationsServiceDeleteAttachmentProcedure:             true,
	openmspv1connect.OperationsServiceLinkWorkItemsProcedure:                true,
	openmspv1connect.OperationsServiceUnlinkWorkItemsProcedure:              true,
	openmspv1connect.OperationsServiceListWorkItemLinksProcedure:            true,
	openmspv1connect.OperationsServiceAttachToMajorIncidentSwarmProcedure:   true,
	openmspv1connect.OperationsServiceDetachFromMajorIncidentSwarmProcedure: true,
	openmspv1connect.OperationsServiceListSwarmChildrenProcedure:            true,
	openmspv1connect.OperationsServiceBroadcastSwarmUpdateProcedure:         true,
	openmspv1connect.OperationsServiceUpsertOnCallScheduleProcedure:         true,
	openmspv1connect.OperationsServiceListOnCallSchedulesProcedure:          true,
	openmspv1connect.OperationsServiceDeleteOnCallScheduleProcedure:         true,
	openmspv1connect.OperationsServiceCreateOnCallOverrideProcedure:         true,
	openmspv1connect.OperationsServiceListOnCallOverridesProcedure:          true,
	openmspv1connect.OperationsServiceDeleteOnCallOverrideProcedure:         true,
	openmspv1connect.OperationsServiceResolveCurrentOnCallProcedure:         true,
	openmspv1connect.OperationsServiceUpsertEscalationPolicyProcedure:       true,
	openmspv1connect.OperationsServiceListEscalationPoliciesProcedure:       true,
	openmspv1connect.OperationsServiceDeleteEscalationPolicyProcedure:       true,
	openmspv1connect.OperationsServiceTriggerIncidentPageProcedure:          true,
	openmspv1connect.OperationsServiceAcknowledgeIncidentPageProcedure:      true,
	openmspv1connect.OperationsServiceListIncidentPagesProcedure:            true,

	// CatalogService
	openmspv1connect.CatalogServiceApplyBlueprintProcedure:                true,
	openmspv1connect.CatalogServiceGetBlueprintProcedure:                  true,
	openmspv1connect.CatalogServiceListBlueprintsProcedure:                true,
	openmspv1connect.CatalogServiceApplyTenantBlueprintOverrideProcedure:  true,
	openmspv1connect.CatalogServiceGetTenantBlueprintOverrideProcedure:    true,
	openmspv1connect.CatalogServiceListTenantBlueprintOverridesProcedure:  true,
	openmspv1connect.CatalogServiceDeleteTenantBlueprintOverrideProcedure: true,
	openmspv1connect.CatalogServiceResolveEffectiveCatalogProcedure:       true,
	openmspv1connect.CatalogServiceUpsertBusinessCalendarProcedure:        true,
	openmspv1connect.CatalogServiceListBusinessCalendarsProcedure:         true,
	openmspv1connect.CatalogServiceDeleteBusinessCalendarProcedure:        true,
	openmspv1connect.CatalogServiceUpsertSlaPolicyProcedure:               true,
	openmspv1connect.CatalogServiceGetSlaPolicyProcedure:                  true,
	openmspv1connect.CatalogServiceListSlaPoliciesProcedure:               true,
	openmspv1connect.CatalogServiceDeleteSlaPolicyProcedure:               true,
	openmspv1connect.CatalogServiceUpsertMaintenanceWindowProcedure:       true,
	openmspv1connect.CatalogServiceListMaintenanceWindowsProcedure:        true,
	openmspv1connect.CatalogServiceDeleteMaintenanceWindowProcedure:       true,
	openmspv1connect.CatalogServiceUpsertKnowledgeEntryProcedure:          true,
	openmspv1connect.CatalogServiceGetKnowledgeEntryProcedure:             true,
	openmspv1connect.CatalogServicePromoteKnowledgeEntryProcedure:         true,
	openmspv1connect.CatalogServiceDeleteKnowledgeEntryProcedure:          true,
	openmspv1connect.CatalogServiceSearchKnowledgeEntriesProcedure:        true,
	openmspv1connect.CatalogServiceRouteConversationalIntentProcedure:     true,
	openmspv1connect.CatalogServiceGenerateTenantUsageStatementProcedure:  true,
	openmspv1connect.CatalogServiceListTenantUsageStatementsProcedure:     true,
	openmspv1connect.CatalogServiceVerifyUsageStatementSignatureProcedure: true,

	// IntelligenceService
	openmspv1connect.IntelligenceServiceCreateAgentExecutionProcedure:    true,
	openmspv1connect.IntelligenceServiceGetAgentExecutionProcedure:       true,
	openmspv1connect.IntelligenceServiceListAgentExecutionsProcedure:     true,
	openmspv1connect.IntelligenceServiceCancelAgentExecutionProcedure:    true,
	openmspv1connect.IntelligenceServiceEvaluateAgentActionProcedure:     true,
	openmspv1connect.IntelligenceServiceConsumeActionCapabilityProcedure: true,
	openmspv1connect.IntelligenceServiceListApprovalRequestsProcedure:    true,
	openmspv1connect.IntelligenceServiceGetApprovalRequestProcedure:      true,
	openmspv1connect.IntelligenceServiceDecideApprovalRequestProcedure:   true,
	openmspv1connect.IntelligenceServiceAppendAgentTraceFramesProcedure:  true,
	openmspv1connect.IntelligenceServiceStreamAgentTraceProcedure:        true,

	// SyncService
	openmspv1connect.SyncServiceIssueBrowserCacheSessionKeyProcedure: true,
	openmspv1connect.SyncServiceBootstrapSyncSnapshotProcedure:       true,
	openmspv1connect.SyncServiceStreamDeltasProcedure:                true,

	// ConnectorService, EdgeGatewayService, EventHubService, AuditService
	openmspv1connect.ConnectorServiceRegisterConnectorBindingProcedure:  true,
	openmspv1connect.ConnectorServiceUpdateConnectorBindingProcedure:    true,
	openmspv1connect.ConnectorServiceGetConnectorBindingProcedure:       true,
	openmspv1connect.ConnectorServiceListConnectorBindingsProcedure:     true,
	openmspv1connect.ConnectorServiceDeleteConnectorBindingProcedure:    true,
	openmspv1connect.EdgeGatewayServicePollEdgeTaskProcedure:            true,
	openmspv1connect.EdgeGatewayServiceHeartbeatEdgeTaskProcedure:       true,
	openmspv1connect.EdgeGatewayServiceCompleteEdgeTaskProcedure:        true,
	openmspv1connect.EdgeGatewayServiceStreamEdgeAssertionsProcedure:    true,
	openmspv1connect.EventHubServiceRegisterHubSubscriptionProcedure:    true,
	openmspv1connect.EventHubServiceGetHubSubscriptionProcedure:         true,
	openmspv1connect.EventHubServiceUnregisterHubSubscriptionProcedure:  true,
	openmspv1connect.EventHubServiceListHubSubscriptionsProcedure:       true,
	openmspv1connect.EventHubServiceListWebhookDeliveriesProcedure:      true,
	openmspv1connect.EventHubServiceReplayDeadLetterDeliveriesProcedure: true,
	openmspv1connect.AuditServiceListAuditEntriesProcedure:              true,
	openmspv1connect.AuditServiceVerifyAuditChainProcedure:              true,
	openmspv1connect.AuditServiceListMerkleAnchorsProcedure:             true,
	openmspv1connect.AuditServiceSealMerkleAnchorProcedure:              true,
	openmspv1connect.AuditServiceGetMerkleProofProcedure:                true,
}

var allowedStaticExactRoutes = map[string]bool{
	"/livez":                                true,
	"/readyz":                               true,
	"/auth/config":                          true,
	"/auth/logout":                          true,
	"/auth/dev/token":                       true,
	"/ingest/v1/cloudevents":                true,
	"/internal/v1/kms/temporal-dek/wrap":    true,
	"/internal/v1/kms/temporal-dek/unwrap":  true,
	"/internal/v1/edge/enqueue":             true,
	"/internal/v1/kms/openbao-secret/lease": true,
	"/internal/v1/kms/capability/redeem":    true,
	"/internal/v1/oncall/advance-step":      true,
}

var allowedTMFSubpaths = []struct {
	subpath string
	label   string
}{
	{"/troubleTicket/v5/troubleTicket", "/tmf-api/troubleTicket/v5/troubleTicket"},
	{"/troubleTicket/v5/hub", "/tmf-api/troubleTicket/v5/hub"},
	{"/alarmManagement/v5/alarm", "/tmf-api/alarmManagement/v5/alarm"},
	{"/alarmManagement/v5/hub", "/tmf-api/alarmManagement/v5/hub"},
	{"/serviceOrdering/v5/serviceOrder", "/tmf-api/serviceOrdering/v5/serviceOrder"},
	{"/serviceOrdering/v5/hub", "/tmf-api/serviceOrdering/v5/hub"},
	{"/serviceCatalogManagement/v5/serviceSpecification", "/tmf-api/serviceCatalogManagement/v5/serviceSpecification"},
	{"/serviceCatalogManagement/v5/hub", "/tmf-api/serviceCatalogManagement/v5/hub"},
	{"/serviceInventory/v5/service", "/tmf-api/serviceInventory/v5/service"},
	{"/serviceInventory/v5/hub", "/tmf-api/serviceInventory/v5/hub"},
	{"/resourceInventory/v5/resource", "/tmf-api/resourceInventory/v5/resource"},
	{"/resourceInventory/v5/hub", "/tmf-api/resourceInventory/v5/hub"},
	{"/partyManagement/v5/organization", "/tmf-api/partyManagement/v5/organization"},
	{"/partyManagement/v5/hub", "/tmf-api/partyManagement/v5/hub"},
	{"/partyRoleManagement/v5/partyRole", "/tmf-api/partyRoleManagement/v5/partyRole"},
	{"/partyRoleManagement/v5/hub", "/tmf-api/partyRoleManagement/v5/hub"},
	{"/changeManagement/v5/changeRequest", "/tmf-api/changeManagement/v5/changeRequest"},
	{"/changeManagement/v5/hub", "/tmf-api/changeManagement/v5/hub"},
	{"/serviceProblemManagement/v5/serviceProblem", "/tmf-api/serviceProblemManagement/v5/serviceProblem"},
	{"/serviceProblemManagement/v5/hub", "/tmf-api/serviceProblemManagement/v5/hub"},
	{"/usageManagement/v5/usage", "/tmf-api/usageManagement/v5/usage"},
	{"/usageManagement/v5/hub", "/tmf-api/usageManagement/v5/hub"},
	{"/schema/v5/", "/tmf-api/schema/v5"},
}

type spanContextKey struct{}

// SpanContext holds W3C Trace Context identifiers (`00-<traceId>-<spanId>-<flags>`).
type SpanContext struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	Sampled      bool
}

func (sc SpanContext) Traceparent() string {
	flags := "00"
	if sc.Sampled {
		flags = "01"
	}
	return fmt.Sprintf("00-%s-%s-%s", sc.TraceID, sc.SpanID, flags)
}

func SpanContextFromContext(ctx context.Context) (SpanContext, bool) {
	sc, ok := ctx.Value(spanContextKey{}).(SpanContext)
	return sc, ok && len(sc.TraceID) == 32
}

func WithSpanContext(ctx context.Context, sc SpanContext) context.Context {
	return context.WithValue(ctx, spanContextKey{}, sc)
}

func randomHex(numBytes int) string {
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		n := time.Now().UnixNano()
		for i := range buf {
			buf[i] = byte(n >> ((i % 8) * 8))
		}
	}
	return hex.EncodeToString(buf)
}

func isAllZeroHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

// ParseTraceparent parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
func ParseTraceparent(raw string) (traceID string, parentSpanID string, sampled bool, ok bool) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(raw)), "-")
	if len(parts) < 4 || parts[0] == "ff" || len(parts[0]) != 2 {
		return "", "", false, false
	}
	tID, sID, fl := parts[1], parts[2], parts[3]
	if len(tID) != 32 || !isLowerHex(tID) || isAllZeroHex(tID) {
		return "", "", false, false
	}
	if len(sID) != 16 || !isLowerHex(sID) || isAllZeroHex(sID) {
		return "", "", false, false
	}
	if len(fl) != 2 || !isLowerHex(fl) {
		return "", "", false, false
	}
	flagByte, err := strconv.ParseUint(fl, 16, 8)
	if err != nil {
		return "", "", false, false
	}
	return tID, sID, (flagByte & 0x01) == 0x01, true
}

// InjectTraceHeaders propagates W3C `traceparent` onto outbound HTTP requests.
func InjectTraceHeaders(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	if sc, ok := SpanContextFromContext(ctx); ok {
		h.Set("Traceparent", sc.Traceparent())
	}
}

type recordedSpan struct {
	TraceID           string
	SpanID            string
	ParentSpanID      string
	Name              string
	StartTimeUnixNano int64
	EndTimeUnixNano   int64
	HTTPStatusCode    int
	Plane             string
}

type rpcCounterKey struct {
	Plane     string
	Procedure string
	Code      string
}

type planeHistogram struct {
	mu      sync.Mutex
	buckets []uint64
	count   uint64
	sum     float64
}

// CollectorOptions configures a telemetry Collector instance.
type CollectorOptions struct {
	ServiceName   string
	OTLPEndpoint  string
	SamplingRatio *float64 // nil resolves OPENMSP_OTEL_SAMPLING_RATIO (default 1.0)
	HTTPClient    *http.Client
}

// Collector aggregates zero-PII Prometheus metrics and exports W3C OTLP/HTTP trace spans
// when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured.
type Collector struct {
	serviceName       string
	otlpEndpoint      string
	httpClient        *http.Client
	samplingRatioBits atomic.Uint64

	mu         sync.RWMutex
	counters   map[rpcCounterKey]uint64
	histograms map[string]*planeHistogram

	exportedSpans  atomic.Uint64
	droppedSpans   atomic.Uint64
	exportFailures atomic.Uint64

	spanMu       sync.RWMutex
	closed       bool
	spanCh       chan recordedSpan
	exportDone   chan struct{}
	shutdownOnce sync.Once
}

func normalizeSamplingRatio(ratio float64) float64 {
	if math.IsNaN(ratio) || ratio <= 0 {
		return 0
	}
	if math.IsInf(ratio, 1) || ratio >= 1 {
		return 1
	}
	return ratio
}

func samplingRatioFromEnv() float64 {
	raw := strings.TrimSpace(os.Getenv("OPENMSP_OTEL_SAMPLING_RATIO"))
	if raw == "" {
		return 1.0
	}
	parsed, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
		return 1.0
	}
	return normalizeSamplingRatio(parsed)
}

// ShouldSampleTraceID implements OpenTelemetry's deterministic TraceIDRatioBased
// root sampling decision over the lower 64 bits of a 32-hex-char W3C trace ID.
func ShouldSampleTraceID(traceID string, ratio float64) bool {
	if math.IsNaN(ratio) || ratio <= 0 {
		return false
	}
	if ratio >= 1 {
		return true
	}
	clean := strings.ToLower(strings.TrimSpace(traceID))
	if len(clean) != 32 || !isLowerHex(clean) || isAllZeroHex(clean) {
		return false
	}
	low64, err := strconv.ParseUint(clean[16:32], 16, 64)
	if err != nil {
		return false
	}
	// Matches OpenTelemetry-Go TraceIDRatioBased: compare lower 63 bits against
	// floor(ratio * 2^63), avoiding float64->uint64 overflow and rounding bias at 0.5.
	upperBound := uint64(ratio * float64(uint64(1)<<63))
	return (low64 >> 1) < upperBound
}

func NewCollector(serviceName, otlpEndpoint string) *Collector {
	return NewCollectorWithOptions(CollectorOptions{
		ServiceName:  serviceName,
		OTLPEndpoint: otlpEndpoint,
	})
}

func NewCollectorWithOptions(opts CollectorOptions) *Collector {
	svc := strings.TrimSpace(opts.ServiceName)
	if svc == "" {
		svc = strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	}
	if svc == "" {
		svc = "openmsp-control-plane"
	}
	ep := strings.TrimRight(strings.TrimSpace(opts.OTLPEndpoint), "/")
	if ep == "" {
		ep = strings.TrimRight(strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")), "/")
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	ratio := samplingRatioFromEnv()
	if opts.SamplingRatio != nil {
		ratio = normalizeSamplingRatio(*opts.SamplingRatio)
	}
	c := &Collector{
		serviceName:  svc,
		otlpEndpoint: ep,
		httpClient:   hc,
		counters:     make(map[rpcCounterKey]uint64),
		histograms:   make(map[string]*planeHistogram),
	}
	c.samplingRatioBits.Store(math.Float64bits(ratio))
	if ep != "" {
		c.spanCh = make(chan recordedSpan, 1024)
		c.exportDone = make(chan struct{})
		go c.exportLoop()
	}
	return c
}

// SetSamplingRatio updates the parent-based root trace sampling ratio in [0.0, 1.0].
func (c *Collector) SetSamplingRatio(ratio float64) {
	if c == nil {
		return
	}
	c.samplingRatioBits.Store(math.Float64bits(normalizeSamplingRatio(ratio)))
}

// SamplingRatio returns the active root trace sampling ratio in [0.0, 1.0].
func (c *Collector) SamplingRatio() float64 {
	if c == nil {
		return 0
	}
	return math.Float64frombits(c.samplingRatioBits.Load())
}

func (c *Collector) ExportedSpans() uint64 {
	if c == nil {
		return 0
	}
	return c.exportedSpans.Load()
}

func (c *Collector) DroppedSpans() uint64 {
	if c == nil {
		return 0
	}
	return c.droppedSpans.Load()
}

func (c *Collector) ExportFailures() uint64 {
	if c == nil {
		return 0
	}
	return c.exportFailures.Load()
}

// Shutdown flushes and drains any buffered OTLP spans until completion or `ctx.Done()`.
func (c *Collector) Shutdown(ctx context.Context) error {
	if c == nil || c.spanCh == nil {
		return nil
	}
	c.shutdownOnce.Do(func() {
		c.spanMu.Lock()
		c.closed = true
		close(c.spanCh)
		c.spanMu.Unlock()
	})
	select {
	case <-c.exportDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

var (
	defaultOnce      sync.Once
	defaultCollector *Collector
)

func Default() *Collector {
	defaultOnce.Do(func() {
		defaultCollector = NewCollector("", "")
	})
	return defaultCollector
}

func matchesResourceOrChild(path, prefix string) bool {
	if path == prefix {
		return true
	}
	if !strings.HasPrefix(path, prefix+"/") {
		return false
	}
	rest := strings.TrimPrefix(path, prefix+"/")
	return rest != "" && !strings.Contains(rest, "/")
}

// BoundedProcedureLabel maps URL paths strictly through a closed compile-time allowlist
// of registered ConnectRPC procedures and static REST route patterns. Unrecognized paths
// always return `"/unmatched"`, bounding total cardinality to <150 fixed strings (`M5-P0-13`).
func BoundedProcedureLabel(urlPath string) string {
	p := strings.TrimSpace(urlPath)
	if allowedConnectProcedures[p] {
		return p
	}
	if allowedStaticExactRoutes[p] {
		return p
	}
	lower := strings.ToLower(p)
	switch {
	case lower == "/scim/v2" || lower == "/scim/v2/" ||
		lower == "/scim/v2/serviceproviderconfig" ||
		lower == "/scim/v2/schemas" || strings.HasPrefix(lower, "/scim/v2/schemas/") ||
		lower == "/scim/v2/resourcetypes" || strings.HasPrefix(lower, "/scim/v2/resourcetypes/"):
		return "/scim/v2/discovery"
	case lower == "/scim/v2/users" || matchesResourceOrChild(lower, "/scim/v2/users"):
		return "/scim/v2/Users"
	case lower == "/scim/v2/groups" || matchesResourceOrChild(lower, "/scim/v2/groups"):
		return "/scim/v2/Groups"
	case matchesResourceOrChild(lower, "/openapi/tmf"):
		return "/openapi/tmf"
	}
	for _, rt := range allowedTMFSubpaths {
		idx := strings.Index(p, rt.subpath)
		if idx < 0 {
			continue
		}
		tail := p[idx:]
		if strings.HasSuffix(rt.subpath, "/") {
			rest := strings.TrimPrefix(tail, rt.subpath)
			if rest != "" && !strings.Contains(rest, "/") {
				return rt.label
			}
			continue
		}
		if matchesResourceOrChild(tail, rt.subpath) {
			return rt.label
		}
	}
	return "/unmatched"
}

func (c *Collector) RecordRequest(plane, procedure string, statusCode int, duration time.Duration) {
	if c == nil {
		return
	}
	if plane == "" {
		plane = "control_plane"
	}
	codeStr := strconv.Itoa(statusCode)
	durSec := duration.Seconds()
	if durSec < 0 {
		durSec = 0
	}

	c.mu.Lock()
	c.counters[rpcCounterKey{Plane: plane, Procedure: procedure, Code: codeStr}]++
	hist, ok := c.histograms[plane]
	if !ok {
		hist = &planeHistogram{buckets: make([]uint64, len(DefaultHistogramBuckets))}
		c.histograms[plane] = hist
	}
	c.mu.Unlock()

	hist.mu.Lock()
	hist.count++
	hist.sum += durSec
	for idx, bound := range DefaultHistogramBuckets {
		if durSec <= bound {
			hist.buckets[idx]++
		}
	}
	hist.mu.Unlock()
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// WrapHTTPHandler instruments an HTTP/ConnectRPC handler with W3C `traceparent`
// propagation, parent-based deterministic ratio sampling, `X-Trace-Id` response
// correlation, Prometheus latency histograms, and non-blocking OTLP/HTTP trace export.
func (c *Collector) WrapHTTPHandler(plane string, next http.Handler) http.Handler {
	if c == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		tID, parentSpan, sampled, ok := ParseTraceparent(r.Header.Get("Traceparent"))
		if !ok {
			tID = randomHex(16)
			sampled = ShouldSampleTraceID(tID, c.SamplingRatio())
		}
		sc := SpanContext{
			TraceID:      tID,
			SpanID:       randomHex(8),
			ParentSpanID: parentSpan,
			Sampled:      sampled,
		}
		w.Header().Set("X-Trace-Id", sc.TraceID)
		w.Header().Set("Traceparent", sc.Traceparent())

		proc := BoundedProcedureLabel(r.URL.Path)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(WithSpanContext(r.Context(), sc)))

		end := time.Now()
		c.RecordRequest(plane, proc, rec.status, end.Sub(start))
		if c.spanCh != nil && sc.Sampled {
			c.spanMu.RLock()
			if !c.closed {
				select {
				case c.spanCh <- recordedSpan{
					TraceID:           sc.TraceID,
					SpanID:            sc.SpanID,
					ParentSpanID:      sc.ParentSpanID,
					Name:              r.Method + " " + proc,
					StartTimeUnixNano: start.UnixNano(),
					EndTimeUnixNano:   end.UnixNano(),
					HTTPStatusCode:    rec.status,
					Plane:             plane,
				}:
				default:
					c.droppedSpans.Add(1)
				}
			}
			c.spanMu.RUnlock()
		}
	})
}

func (c *Collector) exportLoop() {
	defer close(c.exportDone)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var batch []recordedSpan
	flush := func() {
		if len(batch) == 0 {
			return
		}
		c.sendOTLPBatch(batch)
		batch = batch[:0]
	}
	for {
		select {
		case sp, ok := <-c.spanCh:
			if !ok {
				flush()
				return
			}
			batch = append(batch, sp)
			if len(batch) >= 64 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

const maxOTLPResponseBytes = 64 * 1024

func parseOTLPInt64Field(v any) (int64, bool) {
	switch t := v.(type) {
	case nil:
		return 0, true
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	case json.Number:
		s := strings.TrimSpace(string(t))
		if s == "" || strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// parseOTLPExportResponse decodes a bounded OTLP/HTTP JSON ExportTraceServiceResponse
// and computes accepted vs rejected span counts. Empty 2xx bodies indicate full acceptance;
// malformed or oversized JSON bodies return ok=false so spans are never falsely counted as delivered.
func parseOTLPExportResponse(body []byte, batchSize int) (accepted int, rejected int, ok bool) {
	if len(body) > maxOTLPResponseBytes {
		return 0, batchSize, false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return batchSize, 0, true
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil || parsed == nil {
		return 0, batchSize, false
	}
	// Reject trailing garbage tokens after the JSON object.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return 0, batchSize, false
	}

	var partialRaw any
	var hasPartial bool
	if v, exists := parsed["partialSuccess"]; exists {
		partialRaw, hasPartial = v, true
	} else if v, exists := parsed["partial_success"]; exists {
		partialRaw, hasPartial = v, true
	}
	if !hasPartial || partialRaw == nil {
		return batchSize, 0, true
	}
	partialMap, isMap := partialRaw.(map[string]any)
	if !isMap {
		return 0, batchSize, false
	}
	var rejRaw any
	var hasRej bool
	if v, exists := partialMap["rejectedSpans"]; exists {
		rejRaw, hasRej = v, true
	} else if v, exists := partialMap["rejected_spans"]; exists {
		rejRaw, hasRej = v, true
	}
	if !hasRej || rejRaw == nil {
		return batchSize, 0, true
	}
	rejCount, valid := parseOTLPInt64Field(rejRaw)
	if !valid || rejCount < 0 {
		return 0, batchSize, false
	}
	if rejCount > int64(batchSize) {
		rejCount = int64(batchSize)
	}
	return batchSize - int(rejCount), int(rejCount), true
}

func (c *Collector) sendOTLPBatch(batch []recordedSpan) {
	if c.otlpEndpoint == "" || len(batch) == 0 {
		return
	}
	spans := make([]map[string]any, 0, len(batch))
	for _, sp := range batch {
		// OpenTelemetry HTTP semantic conventions: server spans use STATUS_CODE_UNSET (0)
		// for 1xx-4xx responses and STATUS_CODE_ERROR (2) for 5xx responses.
		statusCode := 0
		if sp.HTTPStatusCode >= 500 {
			statusCode = 2
		}
		spans = append(spans, map[string]any{
			"traceId":           sp.TraceID,
			"spanId":            sp.SpanID,
			"parentSpanId":      sp.ParentSpanID,
			"name":              sp.Name,
			"kind":              2, // SPAN_KIND_SERVER
			"startTimeUnixNano": strconv.FormatInt(sp.StartTimeUnixNano, 10),
			"endTimeUnixNano":   strconv.FormatInt(sp.EndTimeUnixNano, 10),
			"status":            map[string]any{"code": statusCode},
			"attributes": []map[string]any{
				{"key": "http.response.status_code", "value": map[string]any{"intValue": strconv.Itoa(sp.HTTPStatusCode)}},
				{"key": "openmsp.plane", "value": map[string]any{"stringValue": sp.Plane}},
			},
		})
	}
	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						{"key": "service.name", "value": map[string]any{"stringValue": c.serviceName}},
						{"key": "service.version", "value": map[string]any{"stringValue": "1.0.1"}},
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{"name": "openmsp.telemetry", "version": "1.0.1"},
						"spans": spans,
					},
				},
			},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		c.exportFailures.Add(1)
		c.droppedSpans.Add(uint64(len(batch)))
		return
	}
	target := c.otlpEndpoint
	if !strings.HasSuffix(target, "/v1/traces") {
		target += "/v1/traces"
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		c.exportFailures.Add(1)
		c.droppedSpans.Add(uint64(len(batch)))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil || resp == nil {
		c.exportFailures.Add(1)
		c.droppedSpans.Add(uint64(len(batch)))
		return
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxOTLPResponseBytes+1))
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.exportFailures.Add(1)
		c.droppedSpans.Add(uint64(len(batch)))
		return
	}
	accepted, rejected, ok := parseOTLPExportResponse(body, len(batch))
	if !ok {
		c.exportFailures.Add(1)
		c.droppedSpans.Add(uint64(len(batch)))
		return
	}
	if accepted > 0 {
		c.exportedSpans.Add(uint64(accepted))
	}
	if rejected > 0 {
		c.droppedSpans.Add(uint64(rejected))
		c.exportFailures.Add(1)
	}
}

// WritePrometheusMetrics writes the collector's zero-PII RPC counters, latency
// histograms, and OTLP exporter counters in Prometheus Exposition Format 0.0.4.
func (c *Collector) WritePrometheusMetrics(w io.Writer) {
	if c == nil {
		return
	}
	c.mu.RLock()
	keys := make([]rpcCounterKey, 0, len(c.counters))
	counts := make(map[rpcCounterKey]uint64, len(c.counters))
	for k, v := range c.counters {
		keys = append(keys, k)
		counts[k] = v
	}
	planes := make([]string, 0, len(c.histograms))
	hists := make(map[string]*planeHistogram, len(c.histograms))
	for p, h := range c.histograms {
		planes = append(planes, p)
		hists[p] = h
	}
	c.mu.RUnlock()

	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Plane != keys[j].Plane {
			return keys[i].Plane < keys[j].Plane
		}
		if keys[i].Procedure != keys[j].Procedure {
			return keys[i].Procedure < keys[j].Procedure
		}
		return keys[i].Code < keys[j].Code
	})
	sort.Strings(planes)

	fmt.Fprintln(w, "# HELP openmsp_rpc_requests_total Total HTTP and ConnectRPC requests processed by bounded procedure and status code.")
	fmt.Fprintln(w, "# TYPE openmsp_rpc_requests_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "openmsp_rpc_requests_total{plane=%q,procedure=%q,code=%q} %d\n", k.Plane, k.Procedure, k.Code, counts[k])
	}

	fmt.Fprintln(w, "# HELP openmsp_rpc_duration_seconds Request latency histogram in seconds by execution plane.")
	fmt.Fprintln(w, "# TYPE openmsp_rpc_duration_seconds histogram")
	for _, p := range planes {
		h := hists[p]
		h.mu.Lock()
		bCopy := append([]uint64(nil), h.buckets...)
		cnt := h.count
		sum := h.sum
		h.mu.Unlock()
		for idx, bound := range DefaultHistogramBuckets {
			fmt.Fprintf(w, "openmsp_rpc_duration_seconds_bucket{plane=%q,le=%q} %d\n", p, strconv.FormatFloat(bound, 'f', -1, 64), bCopy[idx])
		}
		fmt.Fprintf(w, "openmsp_rpc_duration_seconds_bucket{plane=%q,le=\"+Inf\"} %d\n", p, cnt)
		fmt.Fprintf(w, "openmsp_rpc_duration_seconds_sum{plane=%q} %.6f\n", p, sum)
		fmt.Fprintf(w, "openmsp_rpc_duration_seconds_count{plane=%q} %d\n", p, cnt)
	}

	fmt.Fprintf(w, "# HELP openmsp_otlp_exported_spans_total Total W3C trace spans exported to OTEL_EXPORTER_OTLP_ENDPOINT.\n# TYPE openmsp_otlp_exported_spans_total counter\nopenmsp_otlp_exported_spans_total %d\n", c.exportedSpans.Load())
	fmt.Fprintf(w, "# HELP openmsp_otlp_dropped_spans_total Total W3C trace spans dropped due to queue backpressure, export errors, or OTLP partialSuccess rejections.\n# TYPE openmsp_otlp_dropped_spans_total counter\nopenmsp_otlp_dropped_spans_total %d\n", c.droppedSpans.Load())
	fmt.Fprintf(w, "# HELP openmsp_otlp_export_failures_total Total OTLP/HTTP trace batch export failures.\n# TYPE openmsp_otlp_export_failures_total counter\nopenmsp_otlp_export_failures_total %d\n", c.exportFailures.Load())
}
