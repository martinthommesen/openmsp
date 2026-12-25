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

func (s *State) inventoryNodes(ctx context.Context, sess postgres.SessionContext, filter graph.NodeFilter) ([]graph.NodeSnapshot, error) {
	if len(sess.AuthorizedTenantIDs) == 0 {
		return nil, nil
	}
	if s.PGStore == nil {
		return s.Graph.Inventory(sess.AuthorizedTenantIDs, filter), nil
	}
	nodes, err := s.PGStore.ListGraphNodes(ctx, sess, filter)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("inventory snapshot unavailable"))
	}
	return nodes, nil
}

// TMF638 and TMF639 address nodes by URI. A URI is unique within a tenant
// only, so generated links carry the tenant even for a single-tenant user.
func inventoryEntity(base string, node graph.NodeSnapshot) map[string]any {
	entity := map[string]any{
		"id":           node.SidURI,
		"href":         base + "/" + url.PathEscape(node.SidURI) + "?tenantId=" + url.QueryEscape(node.TenantID),
		"name":         node.DisplayName,
		"relatedParty": relatedTenantParty(node.TenantID),
	}
	if node.SidLayer == "customer_facing_service" {
		entity["serviceType"] = node.Subtype
		entity["state"] = "active"
		entity["@type"] = "CustomerFacingService"
		entity["@baseType"] = "Service"
	} else {
		entity["category"] = node.Subtype
		entity["operationalState"] = "enable"
		entity["@type"] = "LogicalResource"
		entity["@baseType"] = "Resource"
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
		}
		nodes, err := s.State.inventoryNodes(ctx, sess, filter)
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
		writeTMFList(w, r, list)
	}
	mux.HandleFunc(base, read)
	mux.HandleFunc(base+"/", read)
}
