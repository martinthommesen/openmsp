package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

type alarmEvent struct {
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

func cloudEventSeverity(raw string) v1.SeverityLevel {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "p1", "page":
		return v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
	case "major", "high", "error", "p2":
		return v1.SeverityLevel_SEVERITY_LEVEL_MAJOR
	case "minor", "medium", "p3":
		return v1.SeverityLevel_SEVERITY_LEVEL_MINOR
	case "indeterminate":
		return v1.SeverityLevel_SEVERITY_LEVEL_INDETERMINATE
	case "cleared", "ok", "resolved":
		return v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
	default:
		return v1.SeverityLevel_SEVERITY_LEVEL_WARNING
	}
}

// CloudEvents identifies a *delivery* by source and ID. The underlying
// condition recurs across deliveries. Use UTF-8 byte lengths here and in the
// connector SDK so punctuation in a component never changes the grouping.
func (ce alarmEvent) request(tenant string) *v1.IngestAlarmRequest {
	subject, sid := strings.TrimSpace(ce.Subject), strings.TrimSpace(ce.Data.SidURI)
	resource := firstNonEmptyString(sid, subject)
	kind := ""
	if resource == "" {
		kind = ce.Type
		resource = "cloudevents://" + ce.Source + "#" + kind
	}
	severity := cloudEventSeverity(ce.Data.Severity)
	if ce.Data.Cleared {
		severity = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
	}
	return &v1.IngestAlarmRequest{
		IdempotencyKey:      fmt.Sprintf("ce-%d:%s%d:%s", len(ce.Source), ce.Source, len(ce.ID), ce.ID),
		TenantId:            tenant,
		ExternalAlarmId:     ce.ID,
		DedupFingerprint:    fmt.Sprintf("ce-%d:%s%d:%s%d:%s%s", len(ce.Source), ce.Source, len(subject), subject, len(sid), sid, kind),
		AlarmType:           "EquipmentAlarm",
		PerceivedSeverity:   severity,
		ProbableCause:       firstNonEmptyString(ce.Data.ProbableCause, ce.Type),
		SpecificProblem:     firstNonEmptyString(ce.Data.Summary, ce.Type+" from "+ce.Source),
		AffectedResourceUri: resource,
	}
}

func (s *ControlPlaneServer) ingestCloudEvent(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticateTMF(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeTMFError(w, http.StatusMethodNotAllowed, "405", "only POST is supported on /ingest/v1/cloudevents")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
	var ce alarmEvent
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&ce); err != nil || decoder.Decode(new(any)) != io.EOF ||
		ce.SpecVersion != "1.0" || strings.TrimSpace(ce.ID) == "" ||
		strings.TrimSpace(ce.Source) == "" || strings.TrimSpace(ce.Type) == "" {
		writeTMFError(w, http.StatusBadRequest, "400", "send one CloudEvents 1.0 object with id, source and type")
		return
	}
	ctx := r.Context()
	tid := s.State.ResolveTenantIDContext(ctx, ce.TenantID)
	if dataTenant := s.State.ResolveTenantIDContext(ctx, ce.Data.TenantID); dataTenant != "" {
		if tid != "" && tid != dataTenant {
			writeTMFError(w, http.StatusBadRequest, "400", "tenantid and data.tenantId must identify the same tenant")
			return
		}
		tid = dataTenant
	}
	if tid == "" {
		tid = caller.BoundTenantID
	}
	if tid == "" {
		writeTMFError(w, http.StatusBadRequest, "400", "provide a tenant for this event")
		return
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tid, PermManageWorkItemOps, true); err != nil {
		writeTMFConnectError(w, err)
		return
	}
	ingested, err := s.ingestAlarmContext(ctx, caller, ce.request(tid))
	if err != nil {
		writeTMFConnectError(w, err)
		return
	}
	writeTMFJSON(w, http.StatusAccepted, map[string]any{
		"alarmId":              ingested.Msg.GetAlarm().GetId(),
		"correlatedWorkItemId": ingested.Msg.GetCorrelatedWorkItemId(),
		"deduplicated":         ingested.Msg.GetDeduplicated(),
	})
}
