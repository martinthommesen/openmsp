package server

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *ControlPlaneServer) mountTMFAlarms(mux *http.ServeMux, base string) {
	path := base + "/alarmManagement/v5/alarm"
	get := func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		ctx := r.Context()
		minZed, err := EnforceReadConsistency(ctx, s.State, r.Header, nil)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}

		var q postgres.AlarmQuery
		single := r.URL.Path != path
		if single {
			q.ID = strings.ToLower(strings.TrimPrefix(r.URL.Path, path+"/"))
			if !id.IsUUID(q.ID) {
				writeTMFError(w, http.StatusNotFound, "404", "alarm not found")
				return
			}
			q.Limit = 1
		} else {
			params := r.URL.Query()
			value := func(key string) string { return strings.ToLower(strings.TrimSpace(params.Get(key))) }
			if state := value("state"); state != "" {
				q.States = []string{state}
			}
			q.Severity = value("perceivedSeverity")
			q.AckState = value("ackState")
			q.Offset, q.Limit = parseTMFPagination(r)
			q.IncludeTotal = true
		}
		if raw, provided := r.URL.Query()["tenantId"]; provided {
			if len(raw) != 1 {
				writeTMFError(w, http.StatusBadRequest, "400", "specify one alarm tenant")
				return
			}
			tenant := s.State.ResolveTenantIDContext(ctx, raw[0])
			if !id.IsUUID(tenant) {
				writeTMFError(w, http.StatusBadRequest, "400", "invalid alarm tenant")
				return
			}
			q.Tenants = []string{strings.ToLower(tenant)}
		}
		alarms, total, err := s.State.readAlarms(ctx, caller, minZed, q)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		if single {
			if len(alarms) == 0 {
				writeTMFError(w, http.StatusNotFound, "404", "alarm not found")
				return
			}
			writeTMFEntity(w, r, http.StatusOK, alarmToTMF642(base, alarms[0]))
			return
		}
		page := make([]map[string]any, len(alarms))
		for i, al := range alarms {
			page[i] = alarmToTMF642(base, al)
		}
		writeTMFPage(w, r, page, total)
	}
	mux.HandleFunc(path, get)
	mux.HandleFunc(path+"/", get)
}

func alarmToTMF642(basePath string, al *v1.Alarm) map[string]any {
	correlated := []map[string]any{}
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
	out := map[string]any{
		"tenantId":                al.TenantId,
		"id":                      al.Id,
		"href":                    basePath + "/alarmManagement/v5/alarm/" + url.PathEscape(al.Id),
		"alarmType":               tmfAlarmTypeCamel(al.AlarmType),
		"perceivedSeverity":       tmfSeverity(al.PerceivedSeverity),
		"state":                   postgres.ToSQLAlarmState(al.AlarmState),
		"ackState":                postgres.ToSQLAlarmAckState(al.AckState),
		"probableCause":           al.ProbableCause,
		"specificProblem":         al.SpecificProblem,
		"isRootCause":             al.IsRootCause,
		"alarmedObject":           map[string]any{"id": al.AffectedResourceUri, "@type": "AlarmedObjectRef"},
		"correlatedTroubleTicket": correlated,
		"alarmRaisedTime":         al.RaisedAt.AsTime().Format(time.RFC3339Nano),
		"@type":                   "Alarm",
		"@baseType":               "Entity",
		"@schemaLocation":         basePath + "/schema/v5/Alarm.schema.json",
		"alarmChangedTime":        al.UpdatedAt.AsTime().Format(time.RFC3339Nano),
	}
	if al.ClearedAt != nil {
		out["alarmClearedTime"] = al.ClearedAt.AsTime().Format(time.RFC3339Nano)
	}
	if al.AckAt != nil {
		out["ackStateChangeTime"] = al.AckAt.AsTime().Format(time.RFC3339Nano)
	}
	return out
}
