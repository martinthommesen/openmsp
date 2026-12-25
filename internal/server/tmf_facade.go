package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"github.com/martinthommesen/openmsp/schemas/webhooks"
	"google.golang.org/protobuf/proto"
)

const maxTMFBodyBytes = 1 << 20 // 1 MiB

// Require one complete document before dispatching a command. Keep JSON
// numbers intact until the destination field chooses how to interpret them.
func decodeTMFBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	return dec.Decode(dst) == nil && dec.Decode(new(json.RawMessage)) == io.EOF
}

// A malformed tenant selector must never turn into an unfiltered list.
// URL.Query silently discards malformed query parameters.
func tmfTenantQuery(w http.ResponseWriter, r *http.Request) (string, bool) {
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeTMFError(w, http.StatusBadRequest, "400", "invalid query string")
		return "", false
	}
	keys, set := params["tenantId"]
	if !set {
		return "", true
	}
	if len(keys) != 1 || strings.TrimSpace(keys[0]) == "" {
		writeTMFError(w, http.StatusBadRequest, "400", "supply one tenantId")
		return "", false
	}
	return strings.TrimSpace(keys[0]), true
}

var tmfPIITokenScrubRegex = regexp.MustCompile(`\{\{pii:[^}]+\}\}`)

func scrubTMFTokenizedPIIString(s string) string {
	if !strings.Contains(s, "{{pii:") {
		return s
	}
	return tmfPIITokenScrubRegex.ReplaceAllString(s, "[REDACTED-PII]")
}

func scrubTMFMapTokenizedPII(m map[string]any) {
	for k, v := range m {
		switch tv := v.(type) {
		case string:
			m[k] = scrubTMFTokenizedPIIString(tv)
		case map[string]any:
			scrubTMFMapTokenizedPII(tv)
		case []map[string]any:
			for _, elem := range tv {
				scrubTMFMapTokenizedPII(elem)
			}
		}
	}
}

func inferTMFBasePathFromHref(item map[string]any) string {
	if href, ok := item["href"].(string); ok && href != "" {
		for _, spec := range canonicalTMFv5Specs {
			sub := path.Dir(spec.ListPath) + "/"
			if idx := strings.Index(href, sub); idx >= 0 {
				if idx == 0 {
					return ""
				}
				return href[:idx]
			}
		}
	}
	return "/tmf-api"
}

func parseTMFPagination(r *http.Request) (offset int, limit int) {
	q := r.URL.Query()
	offset, _ = strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	limit, _ = strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 250 {
		limit = 50
	}
	return offset, limit
}

func ensureTMFPolymorphicMetadata(item map[string]any, explicitBasePath ...string) map[string]any {
	if item == nil {
		return nil
	}
	scrubTMFMapTokenizedPII(item)
	typeStr, _ := item["@type"].(string)
	if typeStr != "" {
		if _, hasBase := item["@baseType"]; !hasBase {
			item["@baseType"] = "Entity"
		}
		if _, hasSchema := item["@schemaLocation"]; !hasSchema {
			bp := ""
			if len(explicitBasePath) > 0 && strings.TrimSpace(explicitBasePath[0]) != "" {
				bp = strings.TrimRight(strings.TrimSpace(explicitBasePath[0]), "/")
			} else {
				bp = inferTMFBasePathFromHref(item)
			}
			item["@schemaLocation"] = bp + "/schema/v5/" + typeStr + ".schema.json"
		}
	}
	return item
}

func projectTMFFields(r *http.Request, item map[string]any) map[string]any {
	ensureTMFPolymorphicMetadata(item)
	fieldsParam := strings.TrimSpace(r.URL.Query().Get("fields"))
	if fieldsParam == "" {
		return item
	}
	keep := map[string]bool{
		"id":              true,
		"href":            true,
		"@type":           true,
		"@baseType":       true,
		"@schemaLocation": true,
	}
	if !strings.EqualFold(fieldsParam, "none") {
		for _, f := range strings.Split(fieldsParam, ",") {
			if trimmed := strings.TrimSpace(f); trimmed != "" {
				keep[trimmed] = true
			}
		}
	}
	m := make(map[string]any, len(keep))
	for k, v := range item {
		if keep[k] {
			m[k] = v
		}
	}
	return m
}

type tmfFilters map[string]string

func tmfAttributeFilters(r *http.Request) tmfFilters {
	q := r.URL.Query()
	filters := make(tmfFilters)
	for _, key := range []string{"status", "state", "severity", "perceivedSeverity", "priority", "name", "externalId"} {
		if val := strings.TrimSpace(q.Get(key)); val != "" {
			filters[key] = val
		}
	}
	return filters
}

func (filters tmfFilters) matches(item map[string]any) bool {
	for key, want := range filters {
		if val, ok := item[key]; !ok || val == nil || !strings.EqualFold(fmt.Sprint(val), want) {
			return false
		}
	}
	return true
}

func filterTMFAttributes(r *http.Request, items []map[string]any) []map[string]any {
	filters := tmfAttributeFilters(r)
	if len(filters) == 0 {
		return items
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if filters.matches(item) {
			out = append(out, item)
		}
	}
	return out
}

func writeTMFList(w http.ResponseWriter, r *http.Request, all []map[string]any) {
	filtered := filterTMFAttributes(r, all)
	sort.SliceStable(filtered, func(i, j int) bool {
		return fmt.Sprint(filtered[i]["id"]) < fmt.Sprint(filtered[j]["id"])
	})

	offset, limit := parseTMFPagination(r)
	total := len(filtered)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	writeTMFPage(w, r, filtered[start:end], int64(total))
}

func writeTMFPage(w http.ResponseWriter, r *http.Request, page []map[string]any, total int64) {
	projected := make([]map[string]any, 0, len(page))
	for _, item := range page {
		projected = append(projected, projectTMFFields(r, item))
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Total-Count", strconv.FormatInt(total, 10))
	w.Header().Set("X-Result-Count", strconv.Itoa(len(projected)))
	if int64(len(projected)) < total {
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(projected)
}

func writeTMFEntity(w http.ResponseWriter, r *http.Request, status int, item map[string]any) {
	writeTMFJSON(w, status, projectTMFFields(r, item))
}

func writeTMFJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeTMFError(w http.ResponseWriter, status int, code, reason string) {
	writeTMFJSON(w, status, map[string]any{
		"code":   code,
		"reason": reason,
		"@type":  "Error",
	})
}

func (s *ControlPlaneServer) authenticateTMF(w http.ResponseWriter, r *http.Request) (CallerPrincipal, bool) {
	caller, err := s.State.AuthenticateHeader(r.Header)
	if err != nil {
		writeTMFError(w, http.StatusUnauthorized, "401", "valid Authorization: Bearer JWT is required")
		return CallerPrincipal{}, false
	}
	return caller, true
}

func writeTMFConnectError(w http.ResponseWriter, err error) {
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated:
		writeTMFError(w, http.StatusUnauthorized, "401", err.Error())
	case connect.CodePermissionDenied:
		writeTMFError(w, http.StatusForbidden, "403", err.Error())
	case connect.CodeNotFound:
		writeTMFError(w, http.StatusNotFound, "404", err.Error())
	case connect.CodeInvalidArgument:
		writeTMFError(w, http.StatusBadRequest, "400", err.Error())
	case connect.CodeFailedPrecondition, connect.CodeAborted, connect.CodeAlreadyExists:
		writeTMFError(w, http.StatusConflict, "409", err.Error())
	case connect.CodeUnavailable:
		writeTMFError(w, http.StatusServiceUnavailable, "503", err.Error())
	default:
		writeTMFError(w, http.StatusInternalServerError, "500", err.Error())
	}
}

func tmfTicketStatus(lifecycle string) string {
	switch strings.ToUpper(strings.TrimSpace(lifecycle)) {
	case "OPEN", "ACKNOWLEDGED", "SUBMITTED", "CREATED":
		return "acknowledged"
	case "SCHEDULED":
		return "scheduled"
	case "IN_PROGRESS", "INPROGRESS", "EXECUTING", "ASSESSING":
		return "inProgress"
	case "PENDING", "AWAITING_CLIENT_INFO":
		return "pending"
	case "HELD", "AWAITING_CLIENT_SIGN_OFF":
		return "held"
	case "RESOLVED":
		return "resolved"
	case "COMPLETED", "IMPLEMENTED":
		return "completed"
	case "CLOSED":
		return "closed"
	case "CANCELLED", "CANCELED":
		return "cancelled"
	case "ABORTED":
		return "aborted"
	case "REJECTED":
		return "rejected"
	case "FAILED":
		return "failed"
	default:
		return "inProgress"
	}
}

func tmfOrderState(lifecycle string) string {
	switch strings.ToUpper(strings.TrimSpace(lifecycle)) {
	case "OPEN", "ACKNOWLEDGED":
		return "acknowledged"
	case "PENDING", "SCHEDULED", "AWAITING_CLIENT_INFO":
		return "pending"
	case "HELD", "AWAITING_CLIENT_SIGN_OFF":
		return "held"
	case "IN_PROGRESS", "INPROGRESS":
		return "inProgress"
	case "COMPLETED", "RESOLVED":
		return "completed"
	case "PARTIAL", "PARTIAL_FAILURE":
		return "partial"
	case "CANCELLED", "CANCELED", "ABORTED":
		return "cancelled"
	case "REJECTED":
		return "rejected"
	case "FAILED", "COMPENSATION_FAILED":
		return "failed"
	case "ASSESSINGCANCELLATION", "ASSESSING_CANCELLATION":
		return "assessingCancellation"
	case "PENDINGCANCELLATION", "PENDING_CANCELLATION":
		return "pendingCancellation"
	default:
		return "inProgress"
	}
}

func tmfSeverity(sev v1.SeverityLevel) string {
	if sev == v1.SeverityLevel_SEVERITY_LEVEL_UNSPECIFIED {
		return "major"
	}
	return postgres.ToSQLSeverity(sev)
}

func cloneHeaderOntoConnect[T any](msg *T, h http.Header) *connect.Request[T] {
	req := connect.NewRequest(msg)
	for k, vals := range h {
		for _, v := range vals {
			req.Header().Add(k, v)
		}
	}
	return req
}

func extractTMFIdempotencyKey(r *http.Request, bodyKey string) string {
	if r != nil {
		if k := strings.TrimSpace(r.Header.Get("Idempotency-Key")); k != "" {
			return k
		}
		if k := strings.TrimSpace(r.Header.Get("X-Idempotency-Key")); k != "" {
			return k
		}
	}
	return strings.TrimSpace(bodyKey)
}

func tmfAlarmTypeCamel(raw string) string {
	if raw == "" {
		return "qualityOfServiceAlarm"
	}
	return strings.ToLower(raw[:1]) + raw[1:]
}

func relatedTenantParty(tenantID string) []map[string]any {
	return []map[string]any{
		{
			"id":            tenantID,
			"role":          "customer",
			"@type":         "RelatedPartyRefOrPartyRoleRef",
			"@referredType": "Organization",
		},
	}
}

func blueprintToTMF633(basePath string, bp *v1.Blueprint) map[string]any {
	return map[string]any{
		"id":              bp.Id,
		"href":            basePath + "/serviceCatalogManagement/v5/serviceSpecification/" + url.PathEscape(bp.Id),
		"name":            bp.Title,
		"description":     bp.Description,
		"version":         fmt.Sprintf("%d.%d", bp.MajorVersion, bp.MinorVersion),
		"lifecycleStatus": strings.ToLower(strings.TrimPrefix(bp.Status.String(), "BLUEPRINT_STATUS_")),
		"@type":           "ServiceSpecification",
		"@baseType":       "Entity",
		"@schemaLocation": basePath + "/schema/v5/ServiceSpecification.schema.json",
	}
}

// ProjectorSeqReporter abstracts `*streaming.Neo4jProjector` epoch-scoped applied sequence reporting (`D19`).
type ProjectorSeqReporter interface {
	AppliedJetStreamSeq(epoch string) uint64
}

// ComputeNeo4jProjectorLagSeq returns the worst (maximum) unprojected JetStream sequence lag
// across all configured Neo4j projector replicas in `epoch` (`D19`).
func ComputeNeo4jProjectorLagSeq(wmSeq uint64, epoch string, projectors []ProjectorSeqReporter) uint64 {
	var worstLag uint64
	for _, p := range projectors {
		if p == nil {
			continue
		}
		applied := p.AppliedJetStreamSeq(epoch)
		if wmSeq > applied {
			if lag := wmSeq - applied; lag > worstLag {
				worstLag = lag
			}
		}
	}
	return worstLag
}

// MetricsHandler returns the isolated Prometheus scrape handler for port `:9090`.
func (s *ControlPlaneServer) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		ctx := r.Context()
		var tenantCount, wiCount, alarmCount, aprCount, activeSlaBreaches int
		var wormUnanchored int64
		var walLagBytes uint64
		var walSlotPresent int
		var scrapeErr error

		if s.State.PGStore != nil {
			if s.State.PGStore.Pool == nil {
				scrapeErr = errors.New("postgres pool not initialized")
			} else {
				provID, _ := s.State.ProviderIDs()
				fm, err := s.State.PGStore.ReadPrometheusFleetMetricsForSlot(ctx, provID, s.State.Drivers.WALReplicationSlot)
				if err != nil {
					scrapeErr = err
				} else {
					tenantCount = fm.TenantCount
					wiCount = fm.WorkItemCount
					alarmCount = fm.AlarmCount
					aprCount = fm.ApprovalCount
					activeSlaBreaches = fm.ActiveSLABreaches
					wormUnanchored = fm.WORMUnanchored
					walLagBytes = fm.WALLagBytes
					if fm.SlotPresent {
						walSlotPresent = 1
					}
				}
			}
		} else {
			s.State.mu.RLock()
			tenantCount = len(s.State.tenants)
			wiCount = len(s.State.workItems)
			alarmCount = len(s.State.alarms)
			aprCount = len(s.State.approvals)
			for _, wi := range s.State.workItems {
				if wi == nil {
					continue
				}
				if sla.IsTerminal(wi.LifecycleState) {
					continue
				}
				for _, tm := range wi.SlaTimers {
					if tm != nil && tm.Breached {
						activeSlaBreaches++
						break
					}
				}
			}
			if s.State.AuditLedger != nil {
				for tid := range s.State.tenants {
					entries := s.State.AuditLedger.List(tid, 0, 0)
					if len(entries) == 0 {
						continue
					}
					var maxAnchored int64
					for _, a := range s.State.merkleAnchors[tid] {
						if a.ToSeq > maxAnchored {
							maxAnchored = a.ToSeq
						}
					}
					lastSeq := entries[len(entries)-1].TenantSeq
					if lastSeq > maxAnchored {
						wormUnanchored += lastSeq - maxAnchored
					}
				}
			}
			s.State.mu.RUnlock()
		}

		var projectorLagSeq uint64
		graphOK := true
		if s.State.StreamBus != nil {
			if wmSeq, _, hasWM := s.State.StreamBus.GraphAssertionWatermark(ctx); !hasWM {
				graphOK = false
			} else if len(s.State.Projectors) > 0 {
				reporters := make([]ProjectorSeqReporter, 0, len(s.State.Projectors))
				for _, p := range s.State.Projectors {
					if p != nil {
						reporters = append(reporters, p)
					}
				}
				projectorLagSeq = ComputeNeo4jProjectorLagSeq(wmSeq, s.State.StoreEpochID(), reporters)
			}
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		telemetry.Default().WritePrometheusMetrics(w)

		ok := 1
		if !graphOK || scrapeErr != nil {
			ok = 0
			s.State.metricsScrapeErrors.Add(1)
		}
		fmt.Fprintf(w, "# HELP openmsp_metrics_scrape_ok 1 when all configured sources were collected.\n# TYPE openmsp_metrics_scrape_ok gauge\nopenmsp_metrics_scrape_ok %d\n", ok)
		fmt.Fprintf(w, "# HELP openmsp_metrics_scrape_errors_total Total failed fleet metrics scrape attempts.\n# TYPE openmsp_metrics_scrape_errors_total counter\nopenmsp_metrics_scrape_errors_total %d\n", s.State.metricsScrapeErrors.Load())
		fmt.Fprintf(w, "# HELP openmsp_jetstream_seq_current Latest emitted delta sequence.\n# TYPE openmsp_jetstream_seq_current counter\nopenmsp_jetstream_seq_current %d\n", s.State.jetstreamSeq.Load())
		fmt.Fprintf(w, "# HELP openmsp_graph_scrape_ok 1 when graph watermark collection succeeded.\n# TYPE openmsp_graph_scrape_ok gauge\nopenmsp_graph_scrape_ok %d\n", map[bool]int{false: 0, true: 1}[graphOK])
		if graphOK {
			fmt.Fprintf(w, "# HELP openmsp_neo4j_projector_lag_seq Unprojected NATS JetStream graph assertion sequence lag.\n# TYPE openmsp_neo4j_projector_lag_seq gauge\nopenmsp_neo4j_projector_lag_seq %d\n", projectorLagSeq)
		}
		if scrapeErr != nil {
			return
		}
		activePages := s.State.ActiveOpenIncidentPagesCount(ctx)
		fmt.Fprintf(w, "# HELP openmsp_wal_relay_slot_present 1 when the configured OpenMSP PostgreSQL logical replication slot exists on the active database.\n# TYPE openmsp_wal_relay_slot_present gauge\nopenmsp_wal_relay_slot_present %d\n", walSlotPresent)
		fmt.Fprintf(w, "# HELP openmsp_tenants_total Active tenants managed by OpenMSP.\n# TYPE openmsp_tenants_total gauge\nopenmsp_tenants_total %d\n", tenantCount)
		fmt.Fprintf(w, "# HELP openmsp_work_items_total Work items across all tenants.\n# TYPE openmsp_work_items_total gauge\nopenmsp_work_items_total %d\n", wiCount)
		fmt.Fprintf(w, "# HELP openmsp_alarms_total Active and historical TMF642 alarms.\n# TYPE openmsp_alarms_total gauge\nopenmsp_alarms_total %d\n", alarmCount)
		fmt.Fprintf(w, "# HELP openmsp_approval_requests_total OPA gated approval requests.\n# TYPE openmsp_approval_requests_total gauge\nopenmsp_approval_requests_total %d\n", aprCount)
		fmt.Fprintf(w, "# HELP openmsp_wal_relay_lag_bytes PostgreSQL logical WAL replication lag in bytes.\n# TYPE openmsp_wal_relay_lag_bytes gauge\nopenmsp_wal_relay_lag_bytes %d\n", walLagBytes)
		fmt.Fprintf(w, "# HELP openmsp_sla_active_breaches Active open work items currently in SLA breach.\n# TYPE openmsp_sla_active_breaches gauge\nopenmsp_sla_active_breaches %d\n", activeSlaBreaches)
		fmt.Fprintf(w, "# HELP openmsp_worm_unanchored_entries Audit ledger entries awaiting S3 WORM RFC-6962 Merkle anchor sealing.\n# TYPE openmsp_worm_unanchored_entries gauge\nopenmsp_worm_unanchored_entries %d\n", wormUnanchored)
		fmt.Fprintf(w, "# HELP openmsp_oncall_active_pages Open TRIGGERED or ACKNOWLEDGED incident pages across all tenants.\n# TYPE openmsp_oncall_active_pages gauge\nopenmsp_oncall_active_pages %d\n", activePages)
	})
	return mux
}

func hubSubscriptionToTMF(basePath, hubPath string, sub *v1.HubSubscription) map[string]any {
	return ensureTMFPolymorphicMetadata(map[string]any{
		"id":       sub.Id,
		"href":     hubPath + "/" + url.PathEscape(sub.Id),
		"callback": sub.CallbackUrl,
		"query":    sub.QueryFilter,
		"@type":    "EventSubscription",
	}, basePath)
}

func (s *ControlPlaneServer) mountHubEndpoints(mux *http.ServeMux, basePath string, spec tmfOpenAPISpecMeta) {
	hubPath, tmfCode := spec.hubPath(basePath), spec.Code
	mux.HandleFunc(hubPath, func(w http.ResponseWriter, r *http.Request) {
		if !webhooks.Publishes(tmfCode) {
			writeTMFError(w, http.StatusNotFound, "404", tmfCode+" does not publish events")
			return
		}
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "only POST is supported on /hub")
			return
		}
		var body struct {
			TenantID string `json:"tenantId"`
			Callback string `json:"callback"`
			Query    string `json:"query"`
		}
		if !decodeTMFBody(w, r, &body) || strings.TrimSpace(body.Callback) == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "valid JSON with callback URL is required")
			return
		}
		ctx := r.Context()
		tid := strings.TrimSpace(body.TenantID)
		if tid == "" {
			tid = caller.BoundTenantID
		}
		scope, err := s.State.tenantScopeForCaller(ctx, caller, r.Header, tid, PermManageTenantAdmin, true)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		res, err := s.registerHubSubscription(ctx, scope, &v1.RegisterHubSubscriptionRequest{
			TenantId: tid, TmfApiCode: tmfCode, CallbackUrl: body.Callback, QueryFilter: body.Query, IdempotencyKey: extractTMFIdempotencyKey(r, ""),
		})
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		writeTMFJSON(w, http.StatusCreated, hubSubscriptionToTMF(basePath, hubPath, res.Msg.Subscription))
	})
	// All subscriptions remain inspectable and removable, including those
	// for APIs with no current publishers.
	mux.HandleFunc(hubPath+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodDelete {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "only GET and DELETE are supported on /hub/{id}")
			return
		}
		ctx := r.Context()
		subID := strings.ToLower(strings.TrimPrefix(r.URL.Path, hubPath+"/"))
		if !id.IsUUID(subID) {
			writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
			return
		}
		var sub *v1.HubSubscription
		if db := s.State.PGStore; db != nil {
			sess, err := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, "", r.Method == http.MethodDelete, ExtractMinZedToken(r.Header))
			if err != nil {
				writeTMFConnectError(w, err)
				return
			}
			sub, err = db.LookupAuthorizedHubSubscription(ctx, sess, subID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				writeTMFConnectError(w, mapStoreErrorToConnect(err))
				return
			}
		} else {
			s.State.mu.RLock()
			stored := s.State.hubSubscriptions[subID]
			if stored != nil && s.State.CheckPermissionLocked(caller, stored.TenantId, PermManageTenantAdmin) == nil {
				sub = proto.Clone(stored).(*v1.HubSubscription)
			}
			s.State.mu.RUnlock()
		}
		if sub == nil || !strings.EqualFold(sub.TmfApiCode, tmfCode) {
			writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
			return
		}
		if r.Method == http.MethodGet {
			writeTMFEntity(w, r, http.StatusOK, hubSubscriptionToTMF(basePath, hubPath, sub))
			return
		}
		scope, err := s.State.tenantScopeForCaller(ctx, caller, r.Header, sub.TenantId, PermManageTenantAdmin, true)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		_, err = s.unregisterHubSubscription(ctx, scope, &v1.UnregisterHubSubscriptionRequest{
			TenantId: sub.TenantId, SubscriptionId: subID, IdempotencyKey: extractTMFIdempotencyKey(r, ""),
		})
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (s *ControlPlaneServer) mountTMFFacadeAndProbes(mux *http.ServeMux) {
	// Liveness & Readiness Probes (`D14`)
	mux.HandleFunc("/livez", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{"status": "ok", "component": "openmsp-control-plane"})
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		pingCtx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
		defer cancel()

		checks := make(map[string]string)
		degraded := make(map[string]string)
		ready := true

		// Gate readiness on primary PostgreSQL store when configured.
		if s.State.PGStore != nil || s.State.Drivers.Storage == drivers.StoragePostgres {
			if s.State.PGStore == nil || s.State.PGStore.Pool == nil {
				ready = false
				checks["postgres"] = "unhealthy: store pool not initialized"
			} else if pErr := s.State.PGStore.Pool.Ping(pingCtx); pErr != nil {
				ready = false
				checks["postgres"] = "unhealthy: " + pErr.Error()
			} else {
				checks["postgres"] = "ok"
			}
		}

		// Gate readiness on SpiceDB ReBAC engine when configured.
		_, isSpiceEngine := s.State.Authz.(*authz.SpiceDBEngine)
		if s.State.Drivers.Authz == drivers.AuthzSpiceDB || isSpiceEngine {
			if s.State.Authz == nil {
				ready = false
				checks["spicedb"] = "unhealthy: authz engine not initialized"
			} else {
				_, probeTenantID := s.State.ProviderIDs()
				if strings.TrimSpace(probeTenantID) == "" {
					probeTenantID = "00000000-0000-0000-0000-000000000000"
				}
				if _, _, cErr := s.State.Authz.CheckPermission(pingCtx, authz.CheckRequest{
					ResourceType: authz.TypeTenantOrg,
					ResourceID:   probeTenantID,
					Permission:   "access_client_portal",
					SubjectType:  authz.TypeUser,
					SubjectID:    "00000000-0000-0000-0000-000000000000",
					Consistency:  authz.ConsistencyAtLeastAsFresh,
					Now:          time.Now().UTC(),
				}); cErr != nil {
					ready = false
					checks["spicedb"] = "unhealthy: " + cErr.Error()
				} else {
					checks["spicedb"] = "ok"
				}
			}
		}

		// Non-blocking degradation telemetry for optional asynchronous subsystems.
		if s.State.StreamBus != nil && s.State.StreamBus.Conn != nil && !s.State.StreamBus.Conn.IsConnected() {
			degraded["nats"] = "disconnected"
		}

		resp := map[string]any{
			"status":         "ready",
			"store_epoch_id": s.State.StoreEpochID(),
			"jetstream_seq":  s.State.jetstreamSeq.Load(),
		}
		if len(checks) > 0 {
			resp["checks"] = checks
		}
		if len(degraded) > 0 {
			resp["degraded"] = degraded
		}
		if !ready {
			resp["status"] = "not_ready"
			writeTMFJSON(w, http.StatusServiceUnavailable, resp)
			return
		}
		writeTMFJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/ingest/v1/cloudevents", s.ingestCloudEvent)

	if !s.State.Config.TMFEnabled {
		return
	}
	base := s.State.Config.TMFBasePath

	mountTMFDiscovery(mux, base)
	for _, spec := range canonicalTMFv5Specs {
		s.mountHubEndpoints(mux, base, spec)
		if spec.WorkKind != v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED {
			s.mountTMFWorkItems(mux, base, spec)
		}
	}
	s.mountTMFAlarms(mux, base)

	catBase := base + "/serviceCatalogManagement/v5/serviceSpecification"
	mux.HandleFunc(catBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor cannot access service catalog")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		var tmf []map[string]any
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(r.Context(), caller, PermReadPortal, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			bps, lErr := s.State.PGStore.ListBlueprints(r.Context(), sess)
			if lErr != nil {
				writeTMFError(w, http.StatusInternalServerError, "500", lErr.Error())
				return
			}
			for _, bp := range bps {
				if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID) {
					continue
				}
				tmf = append(tmf, blueprintToTMF633(base, bp))
			}
		} else {
			s.State.mu.RLock()
			for _, bp := range s.State.blueprints {
				if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID) {
					continue
				}
				if bp.OwnerTenantId != "" && !s.State.CanAccessTenantLocked(caller, bp.OwnerTenantId) {
					continue
				}
				tmf = append(tmf, blueprintToTMF633(base, bp))
			}
			s.State.mu.RUnlock()
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(catBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor cannot access service catalog")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		bpID := strings.TrimPrefix(r.URL.Path, catBase+"/")
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(r.Context(), caller, PermReadPortal, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			bp, gErr := s.State.PGStore.GetBlueprint(r.Context(), sess, bpID)
			if gErr != nil || bp == nil || (bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID)) {
				writeTMFError(w, http.StatusNotFound, "404", "serviceSpecification not found")
				return
			}
			writeTMFEntity(w, r, http.StatusOK, blueprintToTMF633(base, bp))
			return
		}
		s.State.mu.RLock()
		bp, exists := s.State.blueprints[bpID]
		allowed := exists &&
			(bp.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED || caller.IsMSP() || (caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID)) &&
			(bp.OwnerTenantId == "" || s.State.CanAccessTenantLocked(caller, bp.OwnerTenantId))
		var out map[string]any
		if allowed {
			out = blueprintToTMF633(base, bp)
		}
		s.State.mu.RUnlock()
		if !allowed {
			writeTMFError(w, http.StatusNotFound, "404", "serviceSpecification not found")
			return
		}
		writeTMFEntity(w, r, http.StatusOK, out)
	})

	s.mountInventory(mux, base+"/serviceInventory/v5/service", "customer_facing_service")
	s.mountInventory(mux, base+"/resourceInventory/v5/resource", "resource")

	// 7. TMF632 Party Management v5 (`PermReadPortal` — own organization visible to `client_requester`)
	orgBase := base + "/partyManagement/v5/organization"
	mux.HandleFunc(orgBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor cannot access party directory")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		var tmf []map[string]any
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(r.Context(), caller, PermReadPortal, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			if len(sess.AuthorizedTenantIDs) > 0 {
				tenants, lErr := s.State.PGStore.ListTenants(r.Context(), sess)
				if lErr != nil {
					writeTMFError(w, http.StatusInternalServerError, "500", lErr.Error())
					return
				}
				for _, t := range tenants {
					tmf = append(tmf, map[string]any{
						"id":          t.Id,
						"href":        orgBase + "/" + url.PathEscape(t.Id),
						"name":        t.DisplayName,
						"tradingName": t.Slug,
						"status":      strings.ToLower(strings.TrimPrefix(t.Status.String(), "TENANT_STATUS_")),
						"@type":       "Organization",
						"@baseType":   "Party",
					})
				}
			}
		} else {
			s.State.mu.RLock()
			for _, t := range s.State.tenants {
				if !s.State.CanAccessTenantLocked(caller, t.Id) {
					continue
				}
				tmf = append(tmf, map[string]any{
					"id":          t.Id,
					"href":        orgBase + "/" + url.PathEscape(t.Id),
					"name":        t.DisplayName,
					"tradingName": t.Slug,
					"status":      strings.ToLower(strings.TrimPrefix(t.Status.String(), "TENANT_STATUS_")),
					"@type":       "Organization",
					"@baseType":   "Party",
				})
			}
			s.State.mu.RUnlock()
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(orgBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor cannot access party directory")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		orgID := strings.TrimPrefix(r.URL.Path, orgBase+"/")
		if s.State.PGStore != nil {
			ctx := r.Context()
			resolvedID := s.State.ResolveTenantIDContext(ctx, orgID)
			if err := s.State.CheckPermissionContext(ctx, caller, resolvedID, PermReadPortal, false, ExtractMinZedToken(r.Header)); err != nil {
				writeTMFError(w, http.StatusNotFound, "404", "organization not found")
				return
			}
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			t, gErr := s.State.PGStore.GetTenant(ctx, sess, resolvedID)
			if gErr != nil || t == nil {
				writeTMFError(w, http.StatusNotFound, "404", "organization not found")
				return
			}
			writeTMFEntity(w, r, http.StatusOK, map[string]any{
				"id":          t.Id,
				"href":        orgBase + "/" + url.PathEscape(t.Id),
				"name":        t.DisplayName,
				"tradingName": t.Slug,
				"status":      strings.ToLower(strings.TrimPrefix(t.Status.String(), "TENANT_STATUS_")),
				"@type":       "Organization",
				"@baseType":   "Party",
			})
			return
		}
		s.State.mu.RLock()
		resolvedID := s.State.ResolveTenantIDLocked(orgID)
		t, exists := s.State.tenants[resolvedID]
		allowed := exists && s.State.CanAccessTenantLocked(caller, resolvedID)
		var out map[string]any
		if allowed {
			out = map[string]any{
				"id":          t.Id,
				"href":        orgBase + "/" + url.PathEscape(t.Id),
				"name":        t.DisplayName,
				"tradingName": t.Slug,
				"status":      strings.ToLower(strings.TrimPrefix(t.Status.String(), "TENANT_STATUS_")),
				"@type":       "Organization",
				"@baseType":   "Party",
			}
		}
		s.State.mu.RUnlock()
		if !allowed {
			writeTMFError(w, http.StatusNotFound, "404", "organization not found")
			return
		}
		writeTMFEntity(w, r, http.StatusOK, out)
	})

	// 8. TMF669 Party Role Management v5 (`PermReadOperational` — blocked for `client_requester` & `compliance_auditor`)
	prBase := base + "/partyRoleManagement/v5/partyRole"
	mux.HandleFunc(prBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot enumerate tenant party roles")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		var tmf []map[string]any
		if s.State.PGStore != nil {
			ctx := r.Context()
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			for _, tid := range sess.AuthorizedTenantIDs {
				roles, lErr := s.State.PGStore.ListPartyRoles(ctx, sess, tid)
				if lErr != nil {
					writeTMFError(w, http.StatusInternalServerError, "500", lErr.Error())
					return
				}
				for _, pr := range roles {
					tmf = append(tmf, map[string]any{
						"id":     pr.Id,
						"href":   prBase + "/" + url.PathEscape(pr.Id),
						"name":   pr.RoleName,
						"status": strings.ToLower(pr.Status),
						"engagedParty": map[string]any{
							"id":            pr.EngagedSubjectId,
							"@type":         "PartyRef",
							"@referredType": "Individual",
						},
						"@type":     "PartyRole",
						"@baseType": "Entity",
					})
				}
			}
		} else {
			s.State.mu.RLock()
			for tid, roles := range s.State.partyRoles {
				if !s.State.CanAccessTenantLocked(caller, tid) {
					continue
				}
				for _, pr := range roles {
					tmf = append(tmf, map[string]any{
						"id":     pr.Id,
						"href":   prBase + "/" + url.PathEscape(pr.Id),
						"name":   pr.RoleName,
						"status": strings.ToLower(pr.Status),
						"engagedParty": map[string]any{
							"id":            pr.EngagedSubjectId,
							"@type":         "PartyRef",
							"@referredType": "Individual",
						},
						"@type":     "PartyRole",
						"@baseType": "Entity",
					})
				}
			}
			s.State.mu.RUnlock()
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(prBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot enumerate tenant party roles")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		prID := strings.TrimPrefix(r.URL.Path, prBase+"/")
		if s.State.PGStore != nil {
			ctx := r.Context()
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			for _, tid := range sess.AuthorizedTenantIDs {
				roles, lErr := s.State.PGStore.ListPartyRoles(ctx, sess, tid)
				if lErr != nil {
					continue
				}
				for _, pr := range roles {
					if pr.Id == prID {
						writeTMFEntity(w, r, http.StatusOK, map[string]any{
							"id":     pr.Id,
							"href":   prBase + "/" + url.PathEscape(pr.Id),
							"name":   pr.RoleName,
							"status": strings.ToLower(pr.Status),
							"engagedParty": map[string]any{
								"id":            pr.EngagedSubjectId,
								"@type":         "PartyRef",
								"@referredType": "Individual",
							},
							"@type":     "PartyRole",
							"@baseType": "Entity",
						})
						return
					}
				}
			}
			writeTMFError(w, http.StatusNotFound, "404", "partyRole not found")
			return
		}
		s.State.mu.RLock()
		var out map[string]any
		for tid, roles := range s.State.partyRoles {
			if !s.State.CanAccessTenantLocked(caller, tid) {
				continue
			}
			for _, pr := range roles {
				if pr.Id == prID {
					out = map[string]any{
						"id":     pr.Id,
						"href":   prBase + "/" + url.PathEscape(pr.Id),
						"name":   pr.RoleName,
						"status": strings.ToLower(pr.Status),
						"engagedParty": map[string]any{
							"id":            pr.EngagedSubjectId,
							"@type":         "PartyRef",
							"@referredType": "Individual",
						},
						"@type":     "PartyRole",
						"@baseType": "Entity",
					}
					break
				}
			}
		}
		s.State.mu.RUnlock()
		if out == nil {
			writeTMFError(w, http.StatusNotFound, "404", "partyRole not found")
			return
		}
		writeTMFEntity(w, r, http.StatusOK, out)
	})

	s.mountTMFUsage(mux, base)
}
