package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
)

type topologyReader struct {
	caller         CallerPrincipal
	tenant, minZed string
}

func (s *State) topologyRead(ctx context.Context, h http.Header, tenant string, consistency *v1.ReadConsistency) (topologyReader, error) {
	caller, err := s.AuthenticateRequest(ctx, h)
	if err != nil {
		return topologyReader{}, err
	}
	minZed, err := EnforceReadConsistency(ctx, s, h, consistency)
	if err != nil {
		return topologyReader{}, err
	}
	tenant = s.ResolveTenantIDContext(ctx, tenant)
	if err := s.CheckPermissionContext(ctx, caller, tenant, PermReadOperational, false, minZed); err != nil {
		return topologyReader{}, err
	}
	return topologyReader{caller: caller, tenant: tenant, minZed: minZed}, nil
}

type traversalScope struct {
	topologyReader
	root    string
	visible map[string]bool
}

// Only a traversal needs the caller's other tenants. Use the same
// consistency boundary for every permission in the path.
func (s *State) topologyTraversal(ctx context.Context, h http.Header, tenant string, consistency *v1.ReadConsistency) (traversalScope, error) {
	read, err := s.topologyRead(ctx, h, tenant, consistency)
	if err != nil {
		return traversalScope{}, err
	}
	visible, err := s.AuthorizedTenantMapContext(ctx, read.caller, PermReadOperational, false, read.minZed)
	if err != nil {
		return traversalScope{}, err
	}
	if !visible[read.tenant] {
		return traversalScope{}, connect.NewError(connect.CodePermissionDenied, errors.New("target tenant is outside this scope"))
	}
	_, root := s.ProviderIDs()
	return traversalScope{topologyReader: read, root: root, visible: visible}, nil
}

func traversalOrigin(raw string, depth int32) (string, error) {
	uri := strings.TrimSpace(raw)
	if uri == "" {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("supply a starting SID URI"))
	}
	if depth < 0 || depth > graph.MaxTraversalDepth {
		return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("traversal depth must be between 0 and %d", graph.MaxTraversalDepth))
	}
	return uri, nil
}

// Neo4j stores canonical nodes only. Look up the current mapping in the
// tenant's authoritative store before entering a projected traversal.
func (s *State) resolveGraphTargets(ctx context.Context, caller CallerPrincipal, tenant string, uris []string, authorized map[string]bool) ([]string, error) {
	if !authorized[tenant] {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the target tenant is outside this scope"))
	}
	if s.PGStore == nil {
		return s.Graph.ResolveAliases(tenant, uris), nil
	}
	provider, _ := s.ProviderIDs()
	resolved, err := s.PGStore.ResolveAliases(ctx, sessionFromAuthMap(caller, authorized, provider, ""), tenant, uris)
	if err != nil || len(resolved) != len(uris) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("unable to resolve topology mappings"))
	}
	return resolved, nil
}

// ComputeBlastRadiusContext falls back to the stale PostgreSQL snapshot
// when Neo4j lags. An unavailable persistent snapshot is an error. An empty
// in-process graph cannot tell us which production approvals are required.
func (s *State) ComputeBlastRadiusContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	targetTenantID string,
	targetURIs []string,
	authTenants map[string]bool,
	now time.Time,
) (graph.BlastRadiusReport, error) {
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	// Read-only tools may have no affected resources. Policy evaluates those
	// requests with an empty target list even when the graph is offline.
	if len(targetURIs) == 0 {
		return graph.BlastRadiusReport{}, nil
	}
	if s.Neo4j != nil {
		resolved, err := s.resolveGraphTargets(ctx, caller, targetTenantID, targetURIs, authTenants)
		if err != nil {
			return graph.BlastRadiusReport{}, err
		}
		if report, err := s.Neo4j.ComputeBlastRadius(ctx, targetTenantID, resolved, authTenants, now); err == nil {
			return report, nil
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		report, err := s.PGStore.ComputeFallbackBlastRadius(ctx, sess, rootInfraID, targetTenantID, targetURIs, now)
		if err != nil {
			return graph.BlastRadiusReport{}, connect.NewError(connect.CodeUnavailable, fmt.Errorf("could not load the impact of this action: %w", err))
		}
		return report, nil
	}
	report := s.Graph.ComputeBlastRadius(targetTenantID, targetURIs, authTenants, now)
	if s.Neo4j != nil {
		report = graph.ForceStaleBlastRadiusReport(report)
	}
	return report, nil
}

func (s *State) CorrelateRecentChangesContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	tenantID string,
	originURI string,
	authTenants map[string]bool,
	lookback time.Duration,
	maxHops int,
	now time.Time,
) ([]graph.CorrelatedChange, error) {
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		resolved, err := s.resolveGraphTargets(ctx, caller, tenantID, []string{originURI}, authTenants)
		if err != nil {
			return nil, err
		}
		changes, err := s.Neo4j.CorrelateRecentChanges(ctx, tenantID, resolved[0], authTenants, lookback, maxHops, now)
		if err == nil {
			return changes, nil
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		return s.PGStore.CorrelateFallbackRecentChanges(ctx, sess, rootInfraID, tenantID, originURI, lookback, maxHops, now)
	}
	return s.Graph.CorrelateRecentChanges(tenantID, originURI, authTenants, lookback, maxHops, now), nil
}

// BlastSubgraphContext serves subgraph nodes/edges from Neo4j 5.26 with automatic fallback
// to PostgreSQL `graph_snapshots` (`Hardening-Q4`).
func (s *State) BlastSubgraphContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	authTenants map[string]bool,
	refs []graph.NodeRef,
	now time.Time,
) ([]graph.NodeSnapshot, []graph.EdgeSnapshot, error) {
	if len(refs) == 0 {
		return nil, nil, nil
	}
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		if nodes, edges, err := s.Neo4j.BlastSubgraph(ctx, authTenants, refs); err == nil {
			return nodes, edges, nil
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		return s.PGStore.BlastSubgraphFallback(ctx, sess, rootInfraID, refs, now)
	}
	nodes, edges := s.Graph.BlastSubgraph(authTenants, refs)
	return nodes, edges, nil
}

func (s *State) SubgraphFromRootContext(
	ctx context.Context,
	caller CallerPrincipal,
	rootInfraID string,
	tenantID string,
	rootURI string,
	authTenants map[string]bool,
	maxDepth int,
	now time.Time,
) ([]graph.NodeSnapshot, []graph.EdgeSnapshot, error) {
	if rootInfraID == "" {
		_, rootInfraID = s.ProviderIDs()
	}
	if s.Neo4j != nil {
		resolved, err := s.resolveGraphTargets(ctx, caller, tenantID, []string{rootURI}, authTenants)
		if err != nil {
			return nil, nil, err
		}
		if nodes, edges, err := s.Neo4j.SubgraphFromRoot(ctx, tenantID, resolved[0], authTenants, maxDepth); err == nil {
			return nodes, edges, nil
		}
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sess := sessionFromAuthMap(caller, authTenants, provID, "")
		return s.PGStore.SubgraphFromRootFallback(ctx, sess, rootInfraID, tenantID, rootURI, maxDepth, now)
	}
	nodes, edges := s.Graph.SubgraphFromRoot(tenantID, rootURI, authTenants, maxDepth)
	return nodes, edges, nil
}
