package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *State) portalServices(ctx context.Context, sess postgres.SessionContext, tenant string) ([]graph.PortalService, error) {
	if s.PGStore == nil {
		return s.Graph.PortalServices(tenant), nil
	}
	services, err := s.PGStore.PortalServices(ctx, sess, tenant)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("could not check service subscriptions"))
	}
	return services, nil
}

func (s *State) checkSubscriptions(ctx context.Context, sess postgres.SessionContext, tenant string, uris []string) error {
	if len(uris) == 0 {
		return nil
	}
	services, err := s.portalServices(ctx, sess, tenant)
	if err != nil {
		return err
	}
	current := make(map[string]bool, len(services))
	for _, service := range services {
		current[service.URI] = true
	}
	for _, uri := range uris {
		if !current[uri] {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("a selected service is no longer subscribed. Refresh services and review the request"))
		}
	}
	return nil
}

func (s *State) inventoryNodes(ctx context.Context, sess postgres.SessionContext, filter graph.NodeFilter) ([]graph.NodeSnapshot, int64, error) {
	if len(sess.AuthorizedTenantIDs) == 0 {
		return nil, 0, nil
	}
	if s.PGStore == nil {
		nodes, total := s.Graph.Inventory(sess.AuthorizedTenantIDs, filter)
		return nodes, total, nil
	}
	nodes, total, err := s.PGStore.ListGraphNodes(ctx, sess, filter)
	if err != nil {
		return nil, 0, connect.NewError(connect.CodeUnavailable, errors.New("inventory snapshot unavailable"))
	}
	return nodes, total, nil
}

func inventoryLayerFields(layer string) map[string]any {
	if layer == "customer_facing_service" {
		return map[string]any{"state": "active", "@type": "CustomerFacingService", "@baseType": "Service"}
	}
	return map[string]any{"operationalState": "enable", "@type": "LogicalResource", "@baseType": "Resource"}
}

// TMF638 and TMF639 address nodes by URI. A URI is unique within a tenant
// only, so generated links carry the tenant even for a single-tenant user.
func inventoryEntity(base string, node graph.NodeSnapshot) map[string]any {
	entity := inventoryLayerFields(node.SidLayer)
	entity["id"] = node.SidURI
	entity["href"] = base + "/" + url.PathEscape(node.SidURI) + "?tenantId=" + url.QueryEscape(node.TenantID)
	entity["name"] = node.DisplayName
	entity["relatedParty"] = relatedTenantParty(node.TenantID)
	if node.SidLayer == "customer_facing_service" {
		entity["serviceType"] = node.Subtype
	} else {
		entity["category"] = node.Subtype
	}
	return entity
}

func (s *ControlPlaneServer) mountInventory(mux *http.ServeMux, base, layer string) {
	read := func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		if _, err := caller.permissionName(PermReadOperational); err != nil {
			writeTMFConnectError(w, err)
			return
		}
		ctx := r.Context()
		sess, err := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, ExtractMinZedToken(r.Header))
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		if ids, explicit := r.URL.Query()["tenantId"]; explicit {
			if len(ids) != 1 || strings.TrimSpace(ids[0]) == "" {
				writeTMFError(w, http.StatusBadRequest, "400", "supply one tenantId")
				return
			}
			tid := s.State.ResolveTenantIDContext(ctx, ids[0])
			if !slices.Contains(sess.AuthorizedTenantIDs, tid) {
				writeTMFError(w, http.StatusNotFound, "404", "inventory not found")
				return
			}
			sess.AuthorizedTenantIDs = []string{tid}
		}
		filter := graph.NodeFilter{Layer: layer}
		if r.URL.Path != base {
			// net/http already decoded the path. A literal %2F in a SID
			// must not be interpreted as a slash by a second unescape.
			filter.URI = strings.TrimSpace(strings.TrimPrefix(r.URL.Path, base+"/"))
			if filter.URI == "" {
				writeTMFError(w, http.StatusNotFound, "404", "inventory item not found")
				return
			}
			// Two matches are enough to distinguish an ambiguous URI.
			filter.Page.Limit = 2
		} else {
			filter.Page.Offset, filter.Page.Limit = parseTMFPagination(r)
			filter.Page.IncludeTotal = true
			// Only the display name varies within a single inventory layer.
			// Check the other supported filters against its fixed fields.
			attrs := tmfAttributeFilters(r)
			filter.Name = attrs["name"]
			delete(attrs, "name")
			if !attrs.matches(inventoryLayerFields(layer)) {
				writeTMFPage(w, r, nil, 0)
				return
			}
		}
		nodes, total, err := s.State.inventoryNodes(ctx, sess, filter)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
		if filter.URI != "" {
			switch len(nodes) {
			case 0:
				writeTMFError(w, http.StatusNotFound, "404", "inventory item not found")
			case 1:
				writeTMFEntity(w, r, http.StatusOK, inventoryEntity(base, nodes[0]))
			default:
				writeTMFError(w, http.StatusConflict, "409", "this URI identifies multiple tenants. Select a tenantId from the inventory list")
			}
			return
		}
		list := make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			list = append(list, inventoryEntity(base, n))
		}
		writeTMFPage(w, r, list, total)
	}
	mux.HandleFunc(base, read)
	mux.HandleFunc(base+"/", read)
}
