package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const maxTMFBodyBytes = 1 << 20 // 1 MiB

var tmfPIITokenScrubRegex = regexp.MustCompile(`\{\{pii:[^}]+\}\}`)

type tmfOpenAPISpecMeta struct {
	Title        string
	ListPath     string
	HubSubPath   string
	SupportsPost bool
	SupportsPatch bool
}

var allowedOpenAPISpecs = map[string]tmfOpenAPISpecMeta{
	"tmf621":          {"TMF621 Trouble Ticket Management v5", "/troubleTicket/v5/troubleTicket", "/troubleTicket/v5/hub", true, true},
	"trouble-ticket":  {"TMF621 Trouble Ticket Management v5", "/troubleTicket/v5/troubleTicket", "/troubleTicket/v5/hub", true, true},
	"tmf642":          {"TMF642 Alarm Management v5", "/alarmManagement/v5/alarm", "/alarmManagement/v5/hub", false, false},
	"alarm":           {"TMF642 Alarm Management v5", "/alarmManagement/v5/alarm", "/alarmManagement/v5/hub", false, false},
	"tmf641":          {"TMF641 Service Ordering v5", "/serviceOrdering/v5/serviceOrder", "/serviceOrdering/v5/hub", false, false},
	"service-order":   {"TMF641 Service Ordering v5", "/serviceOrdering/v5/serviceOrder", "/serviceOrdering/v5/hub", false, false},
	"tmf633":          {"TMF633 Service Catalog Management v5", "/serviceCatalogManagement/v5/serviceSpecification", "/serviceCatalogManagement/v5/hub", false, false},
	"service-catalog": {"TMF633 Service Catalog Management v5", "/serviceCatalogManagement/v5/serviceSpecification", "/serviceCatalogManagement/v5/hub", false, false},
	"tmf638":          {"TMF638 Service Inventory v5", "/serviceInventory/v5/service", "/serviceInventory/v5/hub", false, false},
	"tmf639":          {"TMF639 Resource Inventory v5", "/resourceInventory/v5/resource", "/resourceInventory/v5/hub", false, false},
	"tmf632":          {"TMF632 Party Management v5", "/partyManagement/v5/organization", "/partyManagement/v5/hub", false, false},
	"tmf669":          {"TMF669 Party Role Management v5", "/partyRoleManagement/v5/partyRole", "/partyRoleManagement/v5/hub", false, false},
	"tmf635":          {"TMF635 Usage Management v5", "/usageManagement/v5/usage", "/usageManagement/v5/hub", true, false},
	"usage":           {"TMF635 Usage Management v5", "/usageManagement/v5/usage", "/usageManagement/v5/hub", true, false},
	"tmf655":          {"TMF655 Change Management v5", "/changeManagement/v5/changeRequest", "/changeManagement/v5/hub", true, true},
	"change":          {"TMF655 Change Management v5", "/changeManagement/v5/changeRequest", "/changeManagement/v5/hub", true, true},
	"tmf656":          {"TMF656 Service Problem Management v5", "/serviceProblemManagement/v5/serviceProblem", "/serviceProblemManagement/v5/hub", true, true},
	"service-problem": {"TMF656 Service Problem Management v5", "/serviceProblemManagement/v5/serviceProblem", "/serviceProblemManagement/v5/hub", true, true},
}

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
		for _, sub := range []string{
			"/troubleTicket/v5/",
			"/alarmManagement/v5/",
			"/serviceOrdering/v5/",
			"/serviceCatalogManagement/v5/",
			"/serviceInventory/v5/",
			"/resourceInventory/v5/",
			"/partyManagement/v5/",
			"/partyRoleManagement/v5/",
			"/changeManagement/v5/",
			"/serviceProblemManagement/v5/",
			"/usageManagement/v5/",
		} {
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

func filterTMFAttributes(r *http.Request, items []map[string]any) []map[string]any {
	q := r.URL.Query()
	filterKeys := []string{"status", "state", "severity", "perceivedSeverity", "priority", "name", "externalId"}
	var activeFilters [][2]string
	for _, fk := range filterKeys {
		if val := strings.TrimSpace(q.Get(fk)); val != "" {
			activeFilters = append(activeFilters, [2]string{fk, val})
		}
	}
	if len(activeFilters) == 0 {
		return items
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		matched := true
		for _, f := range activeFilters {
			got := fmt.Sprint(item[f[0]])
			if !strings.EqualFold(got, f[1]) {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, item)
		}
	}
	return out
}

func writeTMFList(w http.ResponseWriter, r *http.Request, all []map[string]any) {
	filtered := filterTMFAttributes(r, all)
	sort.Slice(filtered, func(i, j int) bool {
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
	page := filtered[start:end]

	projected := make([]map[string]any, 0, len(page))
	for _, item := range page {
		projected = append(projected, projectTMFFields(r, item))
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Result-Count", strconv.Itoa(len(projected)))
	if len(projected) < total {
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

func (s *ControlPlaneServer) findAuthorizedTMFWorkItem(ctx context.Context, r *http.Request, caller CallerPrincipal, idOrKey string, expectedKind v1.WorkItemKind) (*v1.WorkItem, bool) {
	minZed := ExtractMinZedToken(r.Header)
	if s.State.PGStore != nil {
		sess, err := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if err != nil || len(sess.AuthorizedTenantIDs) == 0 {
			return nil, false
		}
		wi, err := s.State.PGStore.GetWorkItem(ctx, sess, "", idOrKey)
		if err != nil || wi == nil || wi.Kind != expectedKind || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
			return nil, false
		}
		return wi, true
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	wi := s.findWorkItemLocked("", idOrKey)
	if wi == nil || wi.Kind != expectedKind || !s.State.CanAccessTenantLocked(caller, wi.TenantId) || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
		return nil, false
	}
	return wi, true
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
	case "FAILED":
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
	switch sev {
	case v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL:
		return "critical"
	case v1.SeverityLevel_SEVERITY_LEVEL_MAJOR:
		return "major"
	case v1.SeverityLevel_SEVERITY_LEVEL_MINOR:
		return "minor"
	case v1.SeverityLevel_SEVERITY_LEVEL_WARNING:
		return "warning"
	case v1.SeverityLevel_SEVERITY_LEVEL_CLEARED:
		return "cleared"
	default:
		return "major"
	}
}

func parseTMFSeverity(raw string) v1.SeverityLevel {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "p1":
		return v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
	case "major", "high", "p2":
		return v1.SeverityLevel_SEVERITY_LEVEL_MAJOR
	case "minor", "medium", "p3":
		return v1.SeverityLevel_SEVERITY_LEVEL_MINOR
	case "cleared", "ok":
		return v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
	default:
		return v1.SeverityLevel_SEVERITY_LEVEL_WARNING
	}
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

func workItemToTMFTroubleTicket(basePath string, wi *v1.WorkItem) map[string]any {
	return map[string]any{
		"id":               wi.Id,
		"href":             basePath + "/troubleTicket/v5/troubleTicket/" + url.PathEscape(wi.Id),
		"externalId":       wi.DisplayKey,
		"name":             wi.Title,
		"description":      scrubTMFTokenizedPIIString(wi.DescriptionTokenizedMd),
		"severity":         tmfSeverity(wi.Severity),
		"priority":         strconv.Itoa(int(wi.Priority)),
		"status":           tmfTicketStatus(wi.LifecycleState),
		"statusChangeDate": wi.UpdatedAt.AsTime().Format(time.RFC3339),
		"creationDate":     wi.CreatedAt.AsTime().Format(time.RFC3339),
		"relatedParty":     relatedTenantParty(wi.TenantId),
		"@type":            "TroubleTicket",
		"@baseType":        "Entity",
		"@schemaLocation":  basePath + "/schema/v5/TroubleTicket.schema.json",
	}
}

func alarmToTMF642(basePath string, al *v1.Alarm) map[string]any {
	var correlated []map[string]any
	if al.WorkItemId != "" {
		correlated = []map[string]any{
			{
				"id":            al.WorkItemId,
				"href":          basePath + "/troubleTicket/v5/troubleTicket/" + url.PathEscape(al.WorkItemId),
				"@type":         "TroubleTicketRef",
				"@referredType": "TroubleTicket",
			},
		}
	}
	stateStr := strings.ToLower(strings.TrimPrefix(al.AlarmState.String(), "ALARM_LIFECYCLE_STATE_"))
	return map[string]any{
		"id":                      al.Id,
		"href":                    basePath + "/alarmManagement/v5/alarm/" + url.PathEscape(al.Id),
		"alarmType":               tmfAlarmTypeCamel(al.AlarmType),
		"perceivedSeverity":       tmfSeverity(al.PerceivedSeverity),
		"state":                   stateStr,
		"ackState":                strings.ToLower(strings.TrimPrefix(al.AckState.String(), "ALARM_ACK_STATE_")),
		"probableCause":           al.ProbableCause,
		"specificProblem":         al.SpecificProblem,
		"isRootCause":             al.IsRootCause,
		"alarmedObject":           map[string]any{"id": al.AffectedResourceUri, "@type": "AlarmedObjectRef"},
		"correlatedTroubleTicket": correlated,
		"alarmRaisedTime":         al.RaisedAt.AsTime().Format(time.RFC3339),
		"@type":                   "Alarm",
		"@baseType":               "Entity",
		"@schemaLocation":         basePath + "/schema/v5/Alarm.schema.json",
	}
}

func workItemToTMF641Order(basePath string, wi *v1.WorkItem) map[string]any {
	items := make([]map[string]any, 0, len(wi.OrderItems))
	for _, oi := range wi.OrderItems {
		items = append(items, map[string]any{
			"id":     oi.ItemCode,
			"action": strings.ToLower(strings.TrimPrefix(oi.OrderAction.String(), "ORDER_ITEM_ACTION_")),
			"state":  tmfOrderState(oi.ItemState),
			"service": map[string]any{
				"id":                   oi.TargetCfsUri,
				"serviceSpecification": map[string]any{"id": oi.BlueprintId, "@type": "ServiceSpecificationRef"},
				"@type":                "Service",
			},
			"@type": "ServiceOrderItem",
		})
	}
	return map[string]any{
		"id":               wi.Id,
		"href":             basePath + "/serviceOrdering/v5/serviceOrder/" + url.PathEscape(wi.Id),
		"externalId":       wi.DisplayKey,
		"description":      scrubTMFTokenizedPIIString(wi.Title),
		"state":            tmfOrderState(wi.LifecycleState),
		"orderDate":        wi.CreatedAt.AsTime().Format(time.RFC3339),
		"relatedParty":     relatedTenantParty(wi.TenantId),
		"serviceOrderItem": items,
		"@type":            "ServiceOrder",
		"@baseType":        "Entity",
		"@schemaLocation":  basePath + "/schema/v5/ServiceOrder.schema.json",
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

		if s.State.PGStore != nil {
			provID, _ := s.State.ProviderIDs()
			if fm, err := s.State.PGStore.ReadPrometheusFleetMetrics(ctx, provID); err == nil {
				tenantCount = fm.TenantCount
				wiCount = fm.WorkItemCount
				alarmCount = fm.AlarmCount
				aprCount = fm.ApprovalCount
				activeSlaBreaches = fm.ActiveSLABreaches
				wormUnanchored = fm.WORMUnanchored
				walLagBytes = fm.WALLagBytes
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
				upper := strings.ToUpper(strings.TrimSpace(wi.LifecycleState))
				if upper == "RESOLVED" || upper == "CLOSED" || upper == "CANCELLED" || upper == "COMPLETED" || upper == "REJECTED" || upper == "ABORTED" {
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
		if s.State.StreamBus != nil {
			if wmSeq, _, hasWM := s.State.StreamBus.GraphAssertionWatermark(ctx); hasWM {
				var maxProjected uint64
				for _, p := range s.State.Projectors {
					if c := p.ProjectedCount(); c > maxProjected {
						maxProjected = c
					}
				}
				if wmSeq > maxProjected {
					projectorLagSeq = wmSeq - maxProjected
				}
			}
		}
		activePages := s.State.ActiveOpenIncidentPagesCount(ctx)

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		telemetry.Default().WritePrometheusMetrics(w)
		fmt.Fprintf(w, "# HELP openmsp_tenants_total Active tenants managed by OpenMSP.\n# TYPE openmsp_tenants_total gauge\nopenmsp_tenants_total %d\n", tenantCount)
		fmt.Fprintf(w, "# HELP openmsp_work_items_total Work items across all tenants.\n# TYPE openmsp_work_items_total gauge\nopenmsp_work_items_total %d\n", wiCount)
		fmt.Fprintf(w, "# HELP openmsp_alarms_total Active and historical TMF642 alarms.\n# TYPE openmsp_alarms_total gauge\nopenmsp_alarms_total %d\n", alarmCount)
		fmt.Fprintf(w, "# HELP openmsp_approval_requests_total OPA gated approval requests.\n# TYPE openmsp_approval_requests_total gauge\nopenmsp_approval_requests_total %d\n", aprCount)
		fmt.Fprintf(w, "# HELP openmsp_jetstream_seq_current Latest emitted delta sequence.\n# TYPE openmsp_jetstream_seq_current counter\nopenmsp_jetstream_seq_current %d\n", s.State.jetstreamSeq.Load())
		fmt.Fprintf(w, "# HELP openmsp_wal_relay_lag_bytes PostgreSQL logical WAL replication lag in bytes.\n# TYPE openmsp_wal_relay_lag_bytes gauge\nopenmsp_wal_relay_lag_bytes %d\n", walLagBytes)
		fmt.Fprintf(w, "# HELP openmsp_neo4j_projector_lag_seq Unprojected NATS JetStream graph assertion sequence lag.\n# TYPE openmsp_neo4j_projector_lag_seq gauge\nopenmsp_neo4j_projector_lag_seq %d\n", projectorLagSeq)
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

func (s *ControlPlaneServer) mountHubEndpoints(mux *http.ServeMux, basePath, apiSubPath, tmfCode string) {
	hubPath := basePath + "/" + apiSubPath + "/hub"
	mux.HandleFunc(hubPath, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "only POST is supported on /hub")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
		var body struct {
			TenantID string `json:"tenantId"`
			Callback string `json:"callback"`
			Query    string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Callback) == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "valid JSON with callback URL is required")
			return
		}
		ctx := r.Context()
		tid := strings.TrimSpace(body.TenantID)
		if tid == "" {
			tid = caller.BoundTenantID
		}
		tid = s.State.ResolveTenantIDContext(ctx, tid)
		if err := s.State.CheckPermissionContext(ctx, caller, tid, PermManageTenantAdmin, true); err != nil {
			writeTMFConnectError(w, err)
			return
		}
		isProd := s.State.Config.Profile == "production-ha"
		if vErr := ValidateHubCallbackURLAtRegistration(body.Callback, isProd && !s.State.AllowLoopbackWebhooksForTest, !s.State.AllowLoopbackWebhooksForTest); vErr != nil {
			writeTMFError(w, http.StatusBadRequest, "400", vErr.Error())
			return
		}

		sub := &v1.HubSubscription{
			Id:          id.NewV7(),
			TenantId:    tid,
			TmfApiCode:  tmfCode,
			CallbackUrl: strings.TrimSpace(body.Callback),
			QueryFilter: body.Query,
			Active:      true,
			CreatedAt:   timestamppb.Now(),
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tid, true)
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			stored, uErr := s.State.PGStore.UpsertHubSubscription(ctx, sess, sub, "")
			if uErr != nil {
				writeTMFError(w, http.StatusInternalServerError, "500", uErr.Error())
				return
			}
			if _, aErr := s.State.AppendAuditContext(ctx, sess, tid, caller, "hub.subscribed", "openmsp://hub/"+stored.Id, map[string]any{"tmf_api": tmfCode, "callback": stored.CallbackUrl}); aErr != nil {
				writeTMFError(w, http.StatusInternalServerError, "500", aErr.Error())
				return
			}
			sub = stored
		} else {
			s.State.mu.Lock()
			s.State.hubSubscriptions[sub.Id] = sub
			s.State.appendAuditLocked(tid, caller, "hub.subscribed", "openmsp://hub/"+sub.Id, map[string]any{"tmf_api": tmfCode, "callback": sub.CallbackUrl})
			s.State.mu.Unlock()
		}

		writeTMFJSON(w, http.StatusCreated, hubSubscriptionToTMF(basePath, hubPath, sub))
	})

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
		subID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, hubPath+"/"))
		if strings.TrimSpace(subID) == "" || strings.Contains(subID, "/") {
			writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
			return
		}
		if s.State.PGStore != nil {
			authMap, aErr := s.State.AuthorizedTenantMapContext(ctx, caller, PermManageTenantAdmin, r.Method == http.MethodDelete, ExtractMinZedToken(r.Header))
			if aErr != nil || len(authMap) == 0 {
				writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
				return
			}
			for tid := range authMap {
				sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tid, r.Method == http.MethodDelete)
				if sErr != nil {
					continue
				}
				sub, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tid, subID)
				if gErr != nil || sub == nil || !strings.EqualFold(sub.TmfApiCode, tmfCode) {
					continue
				}
				if r.Method == http.MethodGet {
					writeTMFEntity(w, r, http.StatusOK, hubSubscriptionToTMF(basePath, hubPath, sub))
					return
				}
				if dErr := s.State.PGStore.DeleteHubSubscription(ctx, sess, sub.TenantId, subID); dErr != nil {
					writeTMFError(w, http.StatusInternalServerError, "500", dErr.Error())
					return
				}
				_, _ = s.State.AppendAuditContext(ctx, sess, sub.TenantId, caller, "hub.unsubscribed", "openmsp://hub/"+subID, map[string]any{"id": subID, "tmf_api": tmfCode})
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
			return
		}

		if r.Method == http.MethodGet {
			s.State.mu.RLock()
			sub, exists := s.State.hubSubscriptions[subID]
			allowed := exists && sub != nil && strings.EqualFold(sub.TmfApiCode, tmfCode) && s.State.CheckPermissionLocked(caller, sub.TenantId, PermManageTenantAdmin) == nil
			var doc map[string]any
			if allowed {
				doc = hubSubscriptionToTMF(basePath, hubPath, sub)
			}
			s.State.mu.RUnlock()
			if !allowed {
				writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
				return
			}
			writeTMFEntity(w, r, http.StatusOK, doc)
			return
		}

		s.State.mu.Lock()
		sub, exists := s.State.hubSubscriptions[subID]
		if !exists || sub == nil || !strings.EqualFold(sub.TmfApiCode, tmfCode) || s.State.CheckPermissionLocked(caller, sub.TenantId, PermManageTenantAdmin) != nil {
			s.State.mu.Unlock()
			writeTMFError(w, http.StatusNotFound, "404", "hub subscription not found")
			return
		}
		delete(s.State.hubSubscriptions, subID)
		s.State.appendAuditLocked(sub.TenantId, caller, "hub.unsubscribed", "openmsp://hub/"+subID, map[string]any{"id": subID, "tmf_api": tmfCode})
		s.State.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
}

func (s *ControlPlaneServer) mountTMFFacadeAndProbes(mux *http.ServeMux) {
	// Liveness & Readiness Probes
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
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"status":         "ready",
			"store_epoch_id": s.State.storeEpochID,
			"jetstream_seq":  s.State.jetstreamSeq.Load(),
		})
	})

	// CNCF CloudEvents v1.0 Signal Ingestion Endpoint (`/ingest/v1/cloudevents`)
	mux.HandleFunc("/ingest/v1/cloudevents", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "only POST is supported on /ingest/v1/cloudevents")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
		var ce struct {
			SpecVersion string `json:"specversion"`
			ID          string `json:"id"`
			Source      string `json:"source"`
			Type        string `json:"type"`
			Subject     string `json:"subject"`
			TenantID    string `json:"tenantid"`
			Data        struct {
				TenantID      string `json:"tenantId"`
				Severity      string `json:"severity"`
				Cleared       bool   `json:"cleared"`
				ProbableCause string `json:"probableCause"`
				Summary       string `json:"summary"`
				SidURI        string `json:"sidUri"`
			} `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&ce); err != nil || ce.SpecVersion != "1.0" || ce.ID == "" || ce.Source == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "valid CloudEvents v1.0 JSON envelope is required")
			return
		}
		ctx := r.Context()
		tid := strings.TrimSpace(ce.Data.TenantID)
		if tid == "" {
			tid = strings.TrimSpace(ce.TenantID)
		}
		if tid == "" {
			tid = caller.BoundTenantID
		}
		tid = s.State.ResolveTenantIDContext(ctx, tid)
		if err := s.State.CheckPermissionContext(ctx, caller, tid, PermManageWorkItemOps, false); err != nil {
			writeTMFConnectError(w, err)
			return
		}
		resURI := strings.TrimSpace(ce.Data.SidURI)
		if resURI == "" {
			resURI = strings.TrimSpace(ce.Subject)
		}
		if resURI == "" {
			resURI = "cloudevents://" + ce.Source
		}
		state := v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
		sev := parseTMFSeverity(ce.Data.Severity)
		if ce.Data.Cleared {
			state = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
			sev = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
		}
		cause := ce.Data.ProbableCause
		if cause == "" {
			cause = ce.Type
		}
		prob := ce.Data.Summary
		if prob == "" {
			prob = ce.Type + " from " + ce.Source
		}

		ingested, err := s.ingestAlarmContext(ctx, caller, &v1.IngestAlarmRequest{
			IdempotencyKey:      "ce-" + ce.ID,
			TenantId:            tid,
			ExternalAlarmId:     ce.ID,
			DedupFingerprint:    fmt.Sprintf("ce-%s-%s", ce.Source, resURI),
			AlarmType:           "EquipmentAlarm",
			PerceivedSeverity:   sev,
			AlarmState:          state,
			ProbableCause:       cause,
			SpecificProblem:     prob,
			AffectedResourceUri: resURI,
		})
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		writeTMFJSON(w, http.StatusAccepted, map[string]any{
			"alarmId":              ingested.Msg.GetAlarm().GetId(),
			"correlatedWorkItemId": ingested.Msg.GetCorrelatedWorkItemId(),
			"deduplicated":         ingested.Msg.GetDeduplicated(),
		})
	})

	if !s.State.Config.TMFEnabled {
		return
	}
	base := s.State.Config.TMFBasePath

	// TMF Open API v5 OpenAPI Specification Discovery (`/openapi/tmf/{spec}`)
	mux.HandleFunc("/openapi/tmf/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/openapi/tmf/"), ".yaml"), ".yml"))
		meta, ok := allowedOpenAPISpecs[key]
		if !ok {
			writeTMFError(w, http.StatusNotFound, "404", "unknown TMF OpenAPI specification")
			return
		}
		fullListPath := base + meta.ListPath
		fullHubPath := base + meta.HubSubPath
		var sb strings.Builder
		fmt.Fprintf(&sb, "openapi: 3.0.3\ninfo:\n  title: %q\n  version: \"5.0.0\"\npaths:\n  %s:\n    get:\n      summary: List resources\n      responses:\n        \"200\":\n          description: OK\n        \"206\":\n          description: Partial Content\n", meta.Title, fullListPath)
		if meta.SupportsPost {
			fmt.Fprintf(&sb, "    post:\n      summary: Create resource\n      responses:\n        \"201\":\n          description: Created\n")
		}
		fmt.Fprintf(&sb, "  %s/{id}:\n    get:\n      summary: Retrieve resource by ID\n      parameters:\n        - name: id\n          in: path\n          required: true\n          schema:\n            type: string\n      responses:\n        \"200\":\n          description: OK\n        \"404\":\n          description: Not Found\n", fullListPath)
		if meta.SupportsPatch {
			fmt.Fprintf(&sb, "    patch:\n      summary: Partially update resource (RFC 7396 Merge-Patch / RFC 6902 JSON-Patch)\n      parameters:\n        - name: id\n          in: path\n          required: true\n          schema:\n            type: string\n      responses:\n        \"200\":\n          description: OK\n        \"409\":\n          description: Precondition or transition conflict\n")
		}
		fmt.Fprintf(&sb, "  %s:\n    post:\n      summary: Register TMF EventSubscription\n      responses:\n        \"201\":\n          description: Created\n  %s/{id}:\n    get:\n      summary: Retrieve TMF EventSubscription\n      parameters:\n        - name: id\n          in: path\n          required: true\n          schema:\n            type: string\n      responses:\n        \"200\":\n          description: OK\n    delete:\n      summary: Unregister TMF EventSubscription\n      parameters:\n        - name: id\n          in: path\n          required: true\n          schema:\n            type: string\n      responses:\n        \"204\":\n          description: No Content\n", fullHubPath, fullHubPath)

		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		_, _ = w.Write([]byte(sb.String()))
	})

	// Register `/hub` across Day-1 TMF v5 APIs
	s.mountHubEndpoints(mux, base, "troubleTicket/v5", "TMF621")
	s.mountHubEndpoints(mux, base, "alarmManagement/v5", "TMF642")
	s.mountHubEndpoints(mux, base, "serviceOrdering/v5", "TMF641")
	s.mountHubEndpoints(mux, base, "serviceCatalogManagement/v5", "TMF633")
	s.mountHubEndpoints(mux, base, "serviceInventory/v5", "TMF638")
	s.mountHubEndpoints(mux, base, "resourceInventory/v5", "TMF639")
	s.mountHubEndpoints(mux, base, "partyManagement/v5", "TMF632")
	s.mountHubEndpoints(mux, base, "partyRoleManagement/v5", "TMF669")

	// 1. TMF621 Trouble Ticket Management v5 (`PermReadPortal` + horizontal `CanCallerViewWorkItem`)
	ttBase := base + "/troubleTicket/v5/troubleTicket"
	mux.HandleFunc(ttBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor is restricted to AuditService metadata verification")
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
			var body struct {
				TenantID     string `json:"tenantId"`
				Name         string `json:"name"`
				Description  string `json:"description"`
				Severity     string `json:"severity"`
				Priority     string `json:"priority"`
				RelatedParty []struct {
					ID string `json:"id"`
				} `json:"relatedParty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
				writeTMFError(w, http.StatusBadRequest, "400", "valid TroubleTicket JSON with name is required")
				return
			}
			tid := strings.TrimSpace(body.TenantID)
			if tid == "" && len(body.RelatedParty) > 0 {
				tid = strings.TrimSpace(body.RelatedParty[0].ID)
			}
			if tid == "" {
				tid = caller.BoundTenantID
			}
			if tid == "" {
				writeTMFError(w, http.StatusBadRequest, "400", "relatedParty[0].id or tenantId is required")
				return
			}
			prio := 2
			if strings.TrimSpace(body.Priority) != "" {
				parsedPrio, pErr := strconv.Atoi(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(body.Priority)), "p"))
				if pErr != nil || parsedPrio < 1 || parsedPrio > 5 {
					writeTMFError(w, http.StatusBadRequest, "400", "priority must be between 1 and 5")
					return
				}
				prio = parsedPrio
			}
			sev := parseTMFSeverity(body.Severity)

			created, cErr := s.CreateWorkItem(ctx, cloneHeaderOntoConnect(&v1.CreateWorkItemRequest{
				TenantId:      tid,
				Kind:          v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
				Title:         body.Name,
				DescriptionMd: body.Description,
				Severity:      sev,
				Priority:      int32(prio),
			}, r.Header))
			if cErr != nil {
				writeTMFConnectError(w, cErr)
				return
			}
			writeTMFEntity(w, r, http.StatusCreated, workItemToTMFTroubleTicket(base, created.Msg.WorkItem))

		case http.MethodGet:
			items, err := s.State.SortedWorkItemsContext(ctx, caller, nil, ExtractMinZedToken(r.Header))
			if err != nil {
				writeTMFConnectError(w, err)
				return
			}
			var tmf []map[string]any
			for _, wi := range items {
				if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET {
					tmf = append(tmf, workItemToTMFTroubleTicket(base, wi))
				}
			}
			writeTMFList(w, r, tmf)

		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	mux.HandleFunc(ttBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor is restricted to AuditService metadata verification")
			return
		}
		rawID := strings.TrimPrefix(r.URL.Path, ttBase+"/")
		itemID, _ := url.PathUnescape(rawID)
		switch r.Method {
		case http.MethodGet:
			wi, allowed := s.findAuthorizedTMFWorkItem(r.Context(), r, caller, itemID, v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET)
			if !allowed {
				writeTMFError(w, http.StatusNotFound, "404", "troubleTicket not found")
				return
			}
			writeTMFEntity(w, r, http.StatusOK, workItemToTMFTroubleTicket(base, wi))
		case http.MethodPatch:
			wi, allowed := s.findAuthorizedTMFWorkItem(r.Context(), r, caller, itemID, v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET)
			if !allowed {
				writeTMFError(w, http.StatusNotFound, "404", "troubleTicket not found")
				return
			}
			s.handleTMFWorkItemPatch(w, r, caller, base, wi, workItemToTMFTroubleTicket)
		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	// 2. TMF642 Alarm Management v5 (`PermReadOperational` — blocked for `client_requester` & `compliance_auditor`)
	almBase := base + "/alarmManagement/v5/alarm"
	mux.HandleFunc(almBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access operational TMF642 alarms")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		var tmf []map[string]any
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(r.Context(), caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			if len(sess.AuthorizedTenantIDs) > 0 {
				alarms, lErr := s.State.PGStore.ListAlarms(r.Context(), sess)
				if lErr != nil {
					writeTMFError(w, http.StatusInternalServerError, "500", lErr.Error())
					return
				}
				for _, al := range alarms {
					tmf = append(tmf, alarmToTMF642(base, al))
				}
			}
		} else {
			s.State.mu.RLock()
			for _, al := range s.State.alarms {
				if s.State.CanAccessTenantLocked(caller, al.TenantId) {
					tmf = append(tmf, alarmToTMF642(base, al))
				}
			}
			s.State.mu.RUnlock()
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(almBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access operational TMF642 alarms")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		alarmID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, almBase+"/"))
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(r.Context(), caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			for _, tid := range sess.AuthorizedTenantIDs {
				if al, gErr := s.State.PGStore.GetAlarm(r.Context(), sess, tid, alarmID); gErr == nil && al != nil {
					writeTMFEntity(w, r, http.StatusOK, alarmToTMF642(base, al))
					return
				}
			}
			writeTMFError(w, http.StatusNotFound, "404", "alarm not found")
			return
		}
		s.State.mu.RLock()
		al, exists := s.State.alarms[alarmID]
		allowed := exists && s.State.CanAccessTenantLocked(caller, al.TenantId)
		var out map[string]any
		if allowed {
			out = alarmToTMF642(base, al)
		}
		s.State.mu.RUnlock()
		if !allowed {
			writeTMFError(w, http.StatusNotFound, "404", "alarm not found")
			return
		}
		writeTMFEntity(w, r, http.StatusOK, out)
	})

	// 3. TMF641 Service Ordering v5 (`PermReadPortal` + horizontal `CanCallerViewWorkItem`)
	ordBase := base + "/serviceOrdering/v5/serviceOrder"
	mux.HandleFunc(ordBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor is restricted to AuditService metadata verification")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		items, err := s.State.SortedWorkItemsContext(r.Context(), caller, nil, ExtractMinZedToken(r.Header))
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		var tmf []map[string]any
		for _, wi := range items {
			if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
				tmf = append(tmf, workItemToTMF641Order(base, wi))
			}
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(ordBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "compliance_auditor is restricted to AuditService metadata verification")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		orderID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, ordBase+"/"))
		wi, allowed := s.findAuthorizedTMFWorkItem(r.Context(), r, caller, orderID, v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER)
		if !allowed {
			writeTMFError(w, http.StatusNotFound, "404", "serviceOrder not found")
			return
		}
		writeTMFEntity(w, r, http.StatusOK, workItemToTMF641Order(base, wi))
	})

	// 4. TMF633 Service Catalog Management v5 (`PermReadPortal`)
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
		bpID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, catBase+"/"))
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

	// 5. TMF638 Service Inventory v5 (`PermReadOperational` — blocked for `client_requester` & `compliance_auditor`)
	svcBase := base + "/serviceInventory/v5/service"
	mux.HandleFunc(svcBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access operational service inventory")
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
			_, rootInfraID := s.State.ProviderIDs()
			now := time.Now().UTC()
			for _, tid := range sess.AuthorizedTenantIDs {
				nodes, lErr := s.State.PGStore.ListGraphNodes(ctx, sess, rootInfraID, tid, "customer_facing_service", "", now)
				if lErr != nil {
					writeTMFError(w, http.StatusInternalServerError, "500", lErr.Error())
					return
				}
				for _, n := range nodes {
					tmf = append(tmf, map[string]any{
						"id":           n.SidURI,
						"href":         svcBase + "/" + url.PathEscape(n.SidURI),
						"name":         n.DisplayName,
						"serviceType":  n.Subtype,
						"state":        "active",
						"relatedParty": relatedTenantParty(n.TenantID),
						"@type":        "CustomerFacingService",
						"@baseType":    "Service",
					})
				}
			}
		} else {
			s.State.mu.RLock()
			authMap := s.State.authorizedTenantMapLocked(caller)
			s.State.mu.RUnlock()
			for tid := range authMap {
				for _, n := range s.State.Graph.ListNodes(tid, "customer_facing_service", "") {
					tmf = append(tmf, map[string]any{
						"id":           n.SidURI,
						"href":         svcBase + "/" + url.PathEscape(n.SidURI),
						"name":         n.DisplayName,
						"serviceType":  n.Subtype,
						"state":        "active",
						"relatedParty": relatedTenantParty(n.TenantID),
						"@type":        "CustomerFacingService",
						"@baseType":    "Service",
					})
				}
			}
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(svcBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access operational service inventory")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		sidURI, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, svcBase+"/"))
		if s.State.PGStore != nil {
			ctx := r.Context()
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			_, rootInfraID := s.State.ProviderIDs()
			now := time.Now().UTC()
			for _, tid := range sess.AuthorizedTenantIDs {
				if n, found, gErr := s.State.PGStore.GetGraphNode(ctx, sess, rootInfraID, tid, sidURI, now); gErr == nil && found && n.SidLayer == "customer_facing_service" {
					writeTMFEntity(w, r, http.StatusOK, map[string]any{
						"id":           n.SidURI,
						"href":         svcBase + "/" + url.PathEscape(n.SidURI),
						"name":         n.DisplayName,
						"serviceType":  n.Subtype,
						"state":        "active",
						"relatedParty": relatedTenantParty(n.TenantID),
						"@type":        "CustomerFacingService",
						"@baseType":    "Service",
					})
					return
				}
			}
			writeTMFError(w, http.StatusNotFound, "404", "service not found")
			return
		}
		s.State.mu.RLock()
		authMap := s.State.authorizedTenantMapLocked(caller)
		s.State.mu.RUnlock()
		for tid := range authMap {
			if n, found := s.State.Graph.GetNode(tid, sidURI); found && n.SidLayer == "customer_facing_service" {
				writeTMFEntity(w, r, http.StatusOK, map[string]any{
					"id":           n.SidURI,
					"href":         svcBase + "/" + url.PathEscape(n.SidURI),
					"name":         n.DisplayName,
					"serviceType":  n.Subtype,
					"state":        "active",
					"relatedParty": relatedTenantParty(n.TenantID),
					"@type":        "CustomerFacingService",
					"@baseType":    "Service",
				})
				return
			}
		}
		writeTMFError(w, http.StatusNotFound, "404", "service not found")
	})

	// 6. TMF639 Resource Inventory v5 (`PermReadOperational` — blocked for `client_requester` & `compliance_auditor`)
	resBase := base + "/resourceInventory/v5/resource"
	mux.HandleFunc(resBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access operational resource inventory")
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
			_, rootInfraID := s.State.ProviderIDs()
			now := time.Now().UTC()
			for _, tid := range sess.AuthorizedTenantIDs {
				nodes, lErr := s.State.PGStore.ListGraphNodes(ctx, sess, rootInfraID, tid, "resource", "", now)
				if lErr != nil {
					writeTMFError(w, http.StatusInternalServerError, "500", lErr.Error())
					return
				}
				for _, n := range nodes {
					tmf = append(tmf, map[string]any{
						"id":               n.SidURI,
						"href":             resBase + "/" + url.PathEscape(n.SidURI),
						"name":             n.DisplayName,
						"category":         n.Subtype,
						"operationalState": "enable",
						"relatedParty":     relatedTenantParty(n.TenantID),
						"@type":            "LogicalResource",
						"@baseType":        "Resource",
					})
				}
			}
		} else {
			s.State.mu.RLock()
			authMap := s.State.authorizedTenantMapLocked(caller)
			s.State.mu.RUnlock()
			for tid := range authMap {
				for _, n := range s.State.Graph.ListNodes(tid, "resource", "") {
					tmf = append(tmf, map[string]any{
						"id":               n.SidURI,
						"href":             resBase + "/" + url.PathEscape(n.SidURI),
						"name":             n.DisplayName,
						"category":         n.Subtype,
						"operationalState": "enable",
						"relatedParty":     relatedTenantParty(n.TenantID),
						"@type":            "LogicalResource",
						"@baseType":        "Resource",
					})
				}
			}
		}
		writeTMFList(w, r, tmf)
	})

	mux.HandleFunc(resBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access operational resource inventory")
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		sidURI, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, resBase+"/"))
		if s.State.PGStore != nil {
			ctx := r.Context()
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
			if sErr != nil {
				writeTMFConnectError(w, sErr)
				return
			}
			_, rootInfraID := s.State.ProviderIDs()
			now := time.Now().UTC()
			for _, tid := range sess.AuthorizedTenantIDs {
				if n, found, gErr := s.State.PGStore.GetGraphNode(ctx, sess, rootInfraID, tid, sidURI, now); gErr == nil && found && n.SidLayer == "resource" {
					writeTMFEntity(w, r, http.StatusOK, map[string]any{
						"id":               n.SidURI,
						"href":             resBase + "/" + url.PathEscape(n.SidURI),
						"name":             n.DisplayName,
						"category":         n.Subtype,
						"operationalState": "enable",
						"relatedParty":     relatedTenantParty(n.TenantID),
						"@type":            "LogicalResource",
						"@baseType":        "Resource",
					})
					return
				}
			}
			writeTMFError(w, http.StatusNotFound, "404", "resource not found")
			return
		}
		s.State.mu.RLock()
		authMap := s.State.authorizedTenantMapLocked(caller)
		s.State.mu.RUnlock()
		for tid := range authMap {
			if n, found := s.State.Graph.GetNode(tid, sidURI); found && n.SidLayer == "resource" {
				writeTMFEntity(w, r, http.StatusOK, map[string]any{
					"id":               n.SidURI,
					"href":             resBase + "/" + url.PathEscape(n.SidURI),
					"name":             n.DisplayName,
					"category":         n.Subtype,
					"operationalState": "enable",
					"relatedParty":     relatedTenantParty(n.TenantID),
					"@type":            "LogicalResource",
					"@baseType":        "Resource",
				})
				return
			}
		}
		writeTMFError(w, http.StatusNotFound, "404", "resource not found")
	})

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
		orgID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, orgBase+"/"))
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
		prID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, prBase+"/"))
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

	s.mountTMFv5ExtendedAPIs(mux, base)
}
