package server

import (
	"net/http"
	"path"
	"strconv"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/schemas/webhooks"
	"go.yaml.in/yaml/v3"
)

type tmfOpenAPISpecMeta struct {
	Code          string
	Title         string
	ListPath      string
	SupportsPost  bool
	SupportsPatch bool
	WorkKind      v1.WorkItemKind
	EntityName    string
	Aliases       []string
}

// Discovery, hub registrations and work item routes share the same metadata.
var canonicalTMFv5Specs = []tmfOpenAPISpecMeta{
	{
		Code:          hub.TroubleTicket,
		WorkKind:      v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		EntityName:    "TroubleTicket",
		Title:         "TMF621 Trouble Ticket Management v5",
		ListPath:      "/troubleTicket/v5/troubleTicket",
		SupportsPost:  true,
		SupportsPatch: true,
		Aliases:       []string{"trouble-ticket", "troubleticket", "trouble-ticket-management"},
	},
	{
		Code:     "TMF632",
		Title:    "TMF632 Party Management v5",
		ListPath: "/partyManagement/v5/organization",
		Aliases:  []string{"party", "party-management"},
	},
	{
		Code:     "TMF633",
		Title:    "TMF633 Service Catalog Management v5",
		ListPath: "/serviceCatalogManagement/v5/serviceSpecification",
		Aliases:  []string{"service-catalog", "service-catalog-management"},
	},
	{
		Code:         hub.Usage,
		Title:        "TMF635 Usage Management v5",
		ListPath:     "/usageManagement/v5/usage",
		SupportsPost: true,
		Aliases:      []string{"usage", "usage-management"},
	},
	{
		Code:     hub.Service,
		Title:    "TMF638 Service Inventory v5",
		ListPath: "/serviceInventory/v5/service",
		Aliases:  []string{"service-inventory", "service-inventory-management"},
	},
	{
		Code:     hub.Resource,
		Title:    "TMF639 Resource Inventory v5",
		ListPath: "/resourceInventory/v5/resource",
		Aliases:  []string{"resource-inventory", "resource-inventory-management"},
	},
	{
		Code:         hub.ServiceOrder,
		WorkKind:     v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		EntityName:   "ServiceOrder",
		Title:        "TMF641 Service Ordering v5",
		ListPath:     "/serviceOrdering/v5/serviceOrder",
		SupportsPost: true,
		Aliases:      []string{"service-order", "service-ordering", "service-ordering-management"},
	},
	{
		Code:     hub.Alarm,
		Title:    "TMF642 Alarm Management v5",
		ListPath: "/alarmManagement/v5/alarm",
		Aliases:  []string{"alarm", "alarm-management"},
	},
	{
		Code:          hub.Change,
		WorkKind:      v1.WorkItemKind_WORK_ITEM_KIND_CHANGE,
		EntityName:    "ChangeRequest",
		Title:         "TMF655 Change Management v5",
		ListPath:      "/changeManagement/v5/changeRequest",
		SupportsPost:  true,
		SupportsPatch: true,
		Aliases:       []string{"change", "change-management"},
	},
	{
		Code:          hub.Problem,
		WorkKind:      v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM,
		EntityName:    "ServiceProblem",
		Title:         "TMF656 Service Problem Management v5",
		ListPath:      "/serviceProblemManagement/v5/serviceProblem",
		SupportsPost:  true,
		SupportsPatch: true,
		Aliases:       []string{"service-problem", "service-problem-management"},
	},
	{
		Code:     "TMF669",
		Title:    "TMF669 Party Role Management v5",
		ListPath: "/partyRoleManagement/v5/partyRole",
		Aliases:  []string{"party-role", "partyrole", "party-role-management"},
	},
}

var allowedOpenAPISpecs = buildAllowedOpenAPISpecs()

func buildAllowedOpenAPISpecs() map[string]tmfOpenAPISpecMeta {
	out := make(map[string]tmfOpenAPISpecMeta, len(canonicalTMFv5Specs)*3)
	for _, spec := range canonicalTMFv5Specs {
		out[strings.ToLower(spec.Code)] = spec
		for _, alias := range spec.Aliases {
			out[strings.ToLower(alias)] = spec
		}
	}
	return out
}

func normalizeTMFOpenAPIKey(rawSegment string) (key string, wantsJSON bool) {
	seg := strings.TrimSpace(rawSegment)
	if seg == "" || strings.Contains(seg, "/") || strings.Contains(seg, "..") {
		return "", false
	}
	lower := strings.ToLower(seg)
	switch {
	case strings.HasSuffix(lower, ".yaml"):
		lower = strings.TrimSuffix(lower, ".yaml")
	case strings.HasSuffix(lower, ".yml"):
		lower = strings.TrimSuffix(lower, ".yml")
	case strings.HasSuffix(lower, ".json"):
		lower = strings.TrimSuffix(lower, ".json")
		wantsJSON = true
	}
	for _, suffix := range []string{"-v5.0.0.oas", "-v5.0.0", "-v5.oas", ".oas", "-v5"} {
		if strings.HasSuffix(lower, suffix) {
			lower = strings.TrimSuffix(lower, suffix)
			break
		}
	}
	return strings.TrimSpace(lower), wantsJSON
}

func (m tmfOpenAPISpecMeta) hubPath(base string) string { return base + path.Dir(m.ListPath) + "/hub" }

func tmfOperation(summary string, codes ...int) map[string]any {
	responses := map[string]any{}
	for _, code := range codes {
		responses[strconv.Itoa(code)] = map[string]any{"description": http.StatusText(code)}
	}
	return map[string]any{"summary": summary, "responses": responses}
}

func tmfServiceOrderRequestSchema() map[string]any {
	type schema = map[string]any
	object := func(properties schema, required ...string) schema {
		return schema{"type": "object", "properties": properties, "required": required}
	}
	array := func(items schema) schema { return schema{"type": "array", "items": items} }
	ref := schema{"type": "string", "minLength": 1}
	characteristic := object(schema{"name": ref, "value": schema{}}, "name", "value")
	service := object(schema{
		"id":                    schema{"type": "string", "description": "Target CFS URI. Required for modify, delete and noChange."},
		"serviceSpecification":  object(schema{"id": ref}, "id"),
		"serviceCharacteristic": array(characteristic),
	}, "serviceSpecification")
	link := object(schema{
		"relationshipType": schema{"type": "string", "enum": []string{tmfDependency}},
		"orderItem":        object(schema{"itemId": schema{"type": "string", "minLength": 1, "description": "ID of a prerequisite line in this order."}}, "itemId"),
	}, "relationshipType", "orderItem")
	line := object(schema{
		"id":                           ref,
		"action":                       schema{"type": "string", "enum": serviceorder.Actions()},
		"quantity":                     schema{"type": "integer", "enum": []int{1}},
		"service":                      service,
		"serviceOrderItemRelationship": array(link),
	}, "id", "action", "service")
	order := object(schema{
		"tenantId": ref, "name": ref, "description": ref, "category": ref, "externalId": ref,
		"blueprintId":      schema{"type": "string", "description": "Order rules default to the first submitted line. Supply a blueprint ID or key to choose another."},
		"priority":         schema{"oneOf": []schema{{"type": "integer", "minimum": 1, "maximum": 5}, {"type": "string", "pattern": "^[pP]?[1-5]$"}}},
		"relatedParty":     array(object(schema{"id": ref, "role": ref}, "id")),
		"serviceOrderItem": schema{"type": "array", "minItems": 1, "items": line},
	}, "serviceOrderItem")
	order["description"] = "Submit one service per line. Use dependencies within the order. Nested lines and modifyPath are unsupported."
	order["anyOf"] = []schema{{"required": []string{"description"}}, {"required": []string{"name"}}, {"required": []string{"category"}}, {"required": []string{"externalId"}}}
	return order
}

func (m tmfOpenAPISpecMeta) document(base string) map[string]any {
	listPath, hubPath := base+m.ListPath, m.hubPath(base)
	idParam := map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string"}}
	items := map[string]any{"get": tmfOperation("Retrieve resource by ID", 200, 400, 404)}
	collection := map[string]any{"get": tmfOperation("List resources", 200, 206, 400)}
	if m.SupportsPost {
		create := tmfOperation("Create resource", 201, 400, 409)
		schema := map[string]any{"type": "object"}
		if m.Code == hub.ServiceOrder {
			schema = tmfServiceOrderRequestSchema()
		}
		create["requestBody"] = map[string]any{"required": true, "content": map[string]any{
			"application/json": map[string]any{"schema": schema},
		}}
		collection["post"] = create
	}
	if m.SupportsPatch {
		patch := tmfOperation("Edit fields and status in one revision", 200, 400, 404, 409, 415, 422)
		merge := map[string]any{"schema": map[string]any{"type": "object", "minProperties": 1}}
		patch["requestBody"] = map[string]any{"required": true, "content": map[string]any{
			"application/merge-patch+json": merge,
			"application/json":             merge,
			"application/json-patch+json": map[string]any{"schema": map[string]any{
				"type": "array", "minItems": 1, "items": map[string]any{
					"type": "object", "required": []string{"op", "path"},
					"properties": map[string]any{
						"op":    map[string]any{"type": "string", "enum": []string{"test", "add", "replace", "remove"}},
						"path":  map[string]any{"type": "string", "description": "JSON Pointer to a top-level field."},
						"value": map[string]any{},
					},
				},
			}},
		}}
		items["patch"] = patch
	}
	itemParams := []map[string]any{idParam}
	if m.WorkKind != 0 || m.Code == hub.Usage || m.Code == hub.Service || m.Code == hub.Resource || m.Code == hub.Alarm {
		description := "Select a single organization by tenant ID or slug."
		if m.WorkKind != 0 {
			description += " Required for display keys. Work item UUIDs are globally unique."
		}
		tenant := map[string]any{"in": "query", "name": "tenantId", "description": description, "schema": map[string]any{"type": "string", "minLength": 1}}
		collection["parameters"] = []map[string]any{tenant}
		itemParams = append(itemParams, tenant)
	}
	items["parameters"] = itemParams
	paths := map[string]any{
		listPath:           collection,
		listPath + "/{id}": items,
		hubPath + "/{id}": map[string]any{
			"parameters": []map[string]any{idParam},
			"get":        tmfOperation("Retrieve an event subscription", 200, 404),
			"delete":     tmfOperation("Unregister an event subscription", 204, 404),
		},
	}
	if types := webhooks.Types(m.Code); len(types) > 0 {
		register := tmfOperation("Register an event subscription", 201, 400)
		register["x-openmsp-event-types"] = types
		register["parameters"] = []map[string]any{{"name": "Idempotency-Key", "in": "header", "schema": map[string]any{"type": "string"}}}
		register["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{
			"schema": map[string]any{"type": "object", "required": []string{"callback"}, "properties": map[string]any{
				"tenantId": map[string]any{"type": "string", "description": "Required for accounts without a bound organization."},
				"callback": map[string]any{"type": "string", "format": "uri", "description": "HTTPS receiver for CloudEvents 1.0."},
				"query":    map[string]any{"type": "string", "description": "URL-encoded eventType (exact CloudEvents type) and/or contains (case-insensitive substring of the JSON data). Omit to receive every event.", "example": "eventType=" + types[0]},
			}},
		}}}
		paths[hubPath] = map[string]any{"post": register}
	}
	return map[string]any{
		"openapi": "3.0.3", "info": map[string]any{"title": m.Title, "version": "5.0.0"}, "paths": paths,
	}
}

func mountTMFDiscovery(mux *http.ServeMux, base string) {
	mux.HandleFunc("/openapi/tmf/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, 405, "405", "method not allowed")
			return
		}
		key, asJSON := normalizeTMFOpenAPIKey(strings.TrimPrefix(r.URL.Path, "/openapi/tmf/"))
		spec, ok := allowedOpenAPISpecs[key]
		if !ok {
			writeTMFError(w, 404, "404", "unknown TMF OpenAPI specification")
			return
		}
		document := spec.document(base)
		if asJSON {
			writeTMFJSON(w, 200, document)
			return
		}
		encoded, err := yaml.Marshal(document)
		if err != nil {
			writeTMFError(w, 500, "500", "could not encode TMF OpenAPI specification")
			return
		}
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		_, _ = w.Write(encoded)
	})

	mux.HandleFunc(base+"/schema/v5/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, base+"/schema/v5/"), ".schema.json")
		if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
			writeTMFError(w, http.StatusNotFound, "404", "schema not found")
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id":     base + "/schema/v5/" + name + ".schema.json",
			"title":   name,
			"type":    "object",
			"required": []string{
				"id",
				"href",
				"@type",
			},
		})
	})

}
