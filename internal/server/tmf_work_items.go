package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *ControlPlaneServer) mountTMFWorkItems(mux *http.ServeMux, base string, spec tmfOpenAPISpecMeta) {
	path := base + spec.ListPath
	handle := func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		operatorOnly := spec.WorkKind == v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM || spec.WorkKind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE
		if caller.Role == "compliance_auditor" || caller.Role == "client_requester" && operatorOnly {
			writeTMFError(w, 403, "403", "role cannot access "+spec.Title)
			return
		}
		ctx := r.Context()
		tenant, ok := tmfTenantQuery(w, r)
		if !ok {
			return
		}
		if tenant != "" {
			tenant = s.State.ResolveTenantIDContext(ctx, tenant)
			if !id.IsUUID(tenant) {
				writeTMFError(w, 404, "404", "organization not found")
				return
			}
		}
		if r.URL.Path == path {
			switch r.Method {
			case http.MethodGet:
				var tenants []string
				if tenant != "" {
					tenants = []string{tenant}
				}
				filter := postgres.WorkItemListFilter{Kinds: []v1.WorkItemKind{spec.WorkKind}}
				items, _, err := s.State.listWorkItems(ctx, caller, tenants, ExtractMinZedToken(r.Header), filter)
				if err != nil {
					writeTMFConnectError(w, err)
					return
				}
				records := make([]map[string]any, 0, len(items))
				for _, wi := range items {
					records = append(records, spec.workItem(base, wi))
				}
				writeTMFList(w, r, records)
			case http.MethodPost:
				s.createTMFWorkItem(w, r, caller, tenant, base, spec)
			default:
				writeTMFError(w, 405, "405", "method not allowed")
			}
			return
		}
		if r.Method != http.MethodGet && !(r.Method == http.MethodPatch && spec.SupportsPatch) {
			writeTMFError(w, 405, "405", "method not allowed")
			return
		}
		key := strings.TrimPrefix(r.URL.Path, path+"/")
		if key == "" || strings.Contains(key, "/") {
			writeTMFError(w, 404, "404", spec.EntityName+" not found")
			return
		}
		wi, _, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenant, key, PermReadPortal, false, ExtractMinZedToken(r.Header))
		if err != nil {
			if connect.CodeOf(err) == connect.CodePermissionDenied {
				writeTMFError(w, 404, "404", spec.EntityName+" not found")
				return
			}
			writeTMFConnectError(w, err)
			return
		}
		if wi.Kind != spec.WorkKind {
			writeTMFError(w, 404, "404", spec.EntityName+" not found")
			return
		}
		if r.Method == http.MethodPatch {
			s.handleTMFWorkItemPatch(w, r, caller, base, wi, spec)
			return
		}
		writeTMFEntity(w, r, 200, spec.workItem(base, wi))
	}
	mux.HandleFunc(path, handle)
	mux.HandleFunc(path+"/", handle)
}

func (s *ControlPlaneServer) createTMFWorkItem(w http.ResponseWriter, r *http.Request, caller CallerPrincipal, tenant, base string, spec tmfOpenAPISpecMeta) {
	ctx := r.Context()
	var body tmfWorkCreate
	if !decodeTMFBody(w, r, &body) {
		writeTMFError(w, 400, "400", "expected one "+spec.EntityName+" object")
		return
	}
	selected := body.organization()
	if selected != "" {
		tid := s.State.ResolveTenantIDContext(ctx, selected)
		if tenant != "" && tenant != tid {
			writeTMFError(w, 400, "400", "tenantId does not match selected organization")
			return
		}
		tenant = tid
	}
	if tenant == "" {
		tenant = caller.BoundTenantID
	}
	if tenant == "" {
		writeTMFError(w, 400, "400", "supply tenantId or a customer in relatedParty")
		return
	}
	msg, err := body.request(spec.WorkKind)
	if err != nil {
		writeTMFError(w, 400, "400", err.Error())
		return
	}
	msg.TenantId = tenant
	msg.IdempotencyKey = extractTMFIdempotencyKey(r, body.IdempotencyKey)
	created, err := s.CreateWorkItem(ctx, cloneHeaderOntoConnect(msg, r.Header))
	if err != nil {
		writeTMFConnectError(w, err)
		return
	}
	writeTMFEntity(w, r, 201, spec.workItem(base, created.Msg.WorkItem))
}

func (spec tmfOpenAPISpecMeta) workItem(base string, wi *v1.WorkItem) map[string]any {
	out := map[string]any{
		"id": wi.Id, "href": base + spec.ListPath + "/" + url.PathEscape(wi.Id),
		"externalId": wi.DisplayKey, "relatedParty": relatedTenantParty(wi.TenantId),
		"@type": spec.EntityName, "@baseType": "Entity",
		"@schemaLocation": base + "/schema/v5/" + spec.EntityName + ".schema.json",
	}
	out["priority"] = strconv.Itoa(int(wi.Priority))
	created := wi.CreatedAt.AsTime().Format(time.RFC3339)
	if spec.WorkKind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		out["state"] = tmfOrderState(wi.LifecycleState)
		out["description"] = scrubTMFTokenizedPIIString(wi.Title)
		out["orderDate"] = created
		out["serviceOrderItem"] = tmfOrderItems(wi)
		return out
	}
	out["name"] = wi.Title
	out["status"] = tmfTicketStatus(wi.LifecycleState)
	out["statusChangeDate"] = wi.UpdatedAt.AsTime().Format(time.RFC3339)
	if desc := scrubTMFTokenizedPIIString(wi.DescriptionTokenizedMd); desc != "" {
		out["description"] = desc
	}
	if spec.WorkKind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
		out["requestDate"] = created
		out["changeType"] = firstNonEmptyString(wi.ChangeType, "standard")
		if wi.RiskLevel != "" {
			out["riskLevel"] = wi.RiskLevel
		}
		if wi.PlannedStartAt.IsValid() {
			out["scheduledDate"] = wi.PlannedStartAt.AsTime().Format(time.RFC3339)
		}
		if wi.PlannedEndAt.IsValid() {
			out["completionDate"] = wi.PlannedEndAt.AsTime().Format(time.RFC3339)
		}
	} else {
		out["creationDate"] = created
		out["severity"] = tmfSeverity(wi.Severity)
	}
	return out
}

type tmfWorkCreate struct {
	IdempotencyKey string `json:"idempotencyKey"`
	TenantID       string `json:"tenantId"`
	ExternalID     string `json:"externalId"`
	Category       string `json:"category"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Severity       string `json:"severity"`
	Priority       any    `json:"priority"`
	ChangeType     string `json:"changeType"`
	RiskLevel      string `json:"riskLevel"`
	BlueprintID    string `json:"blueprintId"`
	RelatedParty   []struct {
		ID   string `json:"id"`
		Role string `json:"role"`
	} `json:"relatedParty"`
	ServiceOrderItem []tmfOrderLine `json:"serviceOrderItem"`
}

func (body *tmfWorkCreate) organization() string {
	if tid := strings.TrimSpace(body.TenantID); tid != "" {
		return tid
	}
	var first string
	for _, rp := range body.RelatedParty {
		if key := strings.TrimSpace(rp.ID); key != "" {
			if strings.EqualFold(strings.TrimSpace(rp.Role), "customer") {
				return key
			}
			if first == "" {
				first = key
			}
		}
	}
	return first
}

func parseTMFSeverity(raw string) (v1.SeverityLevel, error) {
	severity := v1.SeverityLevel(v1.SeverityLevel_value["SEVERITY_LEVEL_"+strings.ToUpper(strings.TrimSpace(raw))])
	if !validWorkSeverity(severity) {
		return 0, errors.New("unknown severity")
	}
	return severity, nil
}

func parseTMFPriority(value any) (int32, error) {
	switch v := value.(type) {
	case string:
		raw := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "p")
		if len(raw) == 1 && raw[0] >= '1' && raw[0] <= '5' {
			return int32(raw[0] - '0'), nil
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 1 && n <= 5 {
			return int32(n), nil
		}
	}
	return 0, errors.New("priority must be an integer between 1 and 5")
}

func (body *tmfWorkCreate) request(kind v1.WorkItemKind) (*v1.CreateWorkItemRequest, error) {
	msg := &v1.CreateWorkItemRequest{Kind: kind, Title: strings.TrimSpace(body.Name), DescriptionMd: body.Description}
	change := kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE
	order := kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER
	if change {
		msg.Priority = 3
	}
	if body.Priority != nil {
		var err error
		if msg.Priority, err = parseTMFPriority(body.Priority); err != nil {
			return nil, err
		}
	}
	if !change && (body.ChangeType != "" || body.RiskLevel != "") {
		return nil, errors.New("changeType and riskLevel are only valid on change requests")
	}
	if (change || order) && body.Severity != "" {
		return nil, errors.New("severity is only valid on trouble tickets and service problems")
	}
	if order {
		return body.orderRequest(msg)
	}
	if len(body.ServiceOrderItem) != 0 || strings.TrimSpace(body.BlueprintID) != "" {
		return nil, errors.New("serviceOrderItem and blueprintId apply only to service orders")
	}
	if msg.Title == "" {
		return nil, errors.New("name is required")
	}
	if change {
		msg.ChangeType = firstNonEmptyString(body.ChangeType, "standard")
		msg.RiskLevel = firstNonEmptyString(body.RiskLevel, "low")
	} else {
		var err error
		msg.Severity, err = parseTMFSeverity(firstNonEmptyString(body.Severity, "warning"))
		if err != nil {
			return nil, err
		}
	}
	return msg, nil
}
