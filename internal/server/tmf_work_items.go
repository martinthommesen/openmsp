package server

import (
	"encoding/json"
	"errors"
	"fmt"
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
	out["priority"] = strconv.Itoa(int(wi.Priority))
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
	ServiceOrderItem []struct {
		ID      string `json:"id"`
		Action  string `json:"action"`
		Service struct {
			ID                   string `json:"id"`
			Name                 string `json:"name"`
			ServiceSpecification struct {
				ID string `json:"id"`
			} `json:"serviceSpecification"`
			ServiceCharacteristic []struct {
				Name  string `json:"name"`
				Value any    `json:"value"`
			} `json:"serviceCharacteristic"`
		} `json:"service"`
		ServiceOrderItemRelationship []struct {
			RelationshipType string `json:"relationshipType"`
			ID               string `json:"id"`
			OrderItem        *struct {
				ItemID string `json:"itemId"`
			} `json:"orderItem"`
		} `json:"serviceOrderItemRelationship"`
		ReliesOn []string `json:"reliesOn"`
	} `json:"serviceOrderItem"`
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
	msg := &v1.CreateWorkItemRequest{Kind: kind, Title: strings.TrimSpace(body.Name), DescriptionMd: body.Description, Priority: 2}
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

func parseTMFOrderAction(raw string) (v1.OrderItemAction, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "add":
		return v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, nil
	case "modify":
		return v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY, nil
	case "delete":
		return v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE, nil
	case "nochange", "no_change", "no-change":
		return v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE, nil
	default:
		return v1.OrderItemAction_ORDER_ITEM_ACTION_UNSPECIFIED, fmt.Errorf("unsupported serviceOrderItem action %q", raw)
	}
}

func tmfOrderItems(wi *v1.WorkItem) []map[string]any {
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

	return items
}

func (body *tmfWorkCreate) orderRequest(msg *v1.CreateWorkItemRequest) (*v1.CreateWorkItemRequest, error) {
	msg.Title = firstNonEmptyString(body.Description, msg.Title)
	if msg.Title == "" {
		msg.Title = firstNonEmptyString(body.Category, body.ExternalID)
	}
	if msg.Title == "" {
		return nil, errors.New("service order description or name is required")
	}
	orderItems := make([]*v1.ServiceOrderItem, 0, len(body.ServiceOrderItem))
	for idx, rawItem := range body.ServiceOrderItem {
		act, aErr := parseTMFOrderAction(rawItem.Action)
		if aErr != nil {
			return nil, fmt.Errorf("serviceOrderItem[%d]: %w", idx, aErr)
		}
		itemCode := strings.TrimSpace(rawItem.ID)
		if itemCode == "" {
			itemCode = fmt.Sprintf("item-%d", idx+1)
		}
		charsJSON := ""
		if len(rawItem.Service.ServiceCharacteristic) > 0 {
			charMap := make(map[string]any, len(rawItem.Service.ServiceCharacteristic))
			for _, ch := range rawItem.Service.ServiceCharacteristic {
				name := strings.TrimSpace(ch.Name)
				if _, seen := charMap[name]; name == "" || seen {
					return nil, fmt.Errorf("serviceOrderItem[%d] requires a distinct name for each characteristic", idx)
				}
				charMap[name] = ch.Value
			}
			encoded, err := json.Marshal(charMap)
			if err != nil {
				return nil, err
			}
			charsJSON = string(encoded)
		}
		reliesOn := make([]string, 0, len(rawItem.ReliesOn)+len(rawItem.ServiceOrderItemRelationship))
		seenRel := make(map[string]bool)
		for _, code := range rawItem.ReliesOn {
			if c := strings.TrimSpace(code); c != "" && !seenRel[c] {
				seenRel[c] = true
				reliesOn = append(reliesOn, c)
			}
		}
		for _, rel := range rawItem.ServiceOrderItemRelationship {
			relType := strings.ToLower(strings.TrimSpace(rel.RelationshipType))
			if relType != "" && relType != "relieson" && relType != "relies_on" && relType != "dependency" {
				continue
			}
			targetCode := strings.TrimSpace(rel.ID)
			if targetCode == "" && rel.OrderItem != nil {
				targetCode = strings.TrimSpace(rel.OrderItem.ItemID)
			}
			if targetCode != "" && !seenRel[targetCode] {
				seenRel[targetCode] = true
				reliesOn = append(reliesOn, targetCode)
			}
		}
		orderItems = append(orderItems, &v1.ServiceOrderItem{
			ItemCode:                   itemCode,
			OrderAction:                act,
			BlueprintId:                strings.TrimSpace(rawItem.Service.ServiceSpecification.ID),
			TargetCfsUri:               strings.TrimSpace(rawItem.Service.ID),
			ServiceCharacteristicsJson: charsJSON,
			ReliesOnItemCodes:          reliesOn,
		})
	}

	var descParts []string
	if d := strings.TrimSpace(body.Description); d != "" {
		descParts = append(descParts, d)
	}
	if ext := strings.TrimSpace(body.ExternalID); ext != "" {
		descParts = append(descParts, "externalId: "+ext)
	}
	if cat := strings.TrimSpace(body.Category); cat != "" {
		descParts = append(descParts, "category: "+cat)
	}
	msg.DescriptionMd = strings.Join(descParts, "\n")
	msg.BlueprintId = strings.TrimSpace(body.BlueprintID)
	msg.OrderItems = orderItems
	return msg, nil
}
