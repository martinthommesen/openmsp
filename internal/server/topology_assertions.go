package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

type assertionSource struct {
	tenant  string
	binding string
	version int64
	zone    string
	msp     bool
}

func (s *ControlPlaneServer) IngestAssertions(ctx context.Context, req *connect.Request[v1.IngestAssertionsRequest]) (*connect.Response[v1.IngestAssertionsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	m := req.Msg
	tenant := s.State.ResolveTenantIDContext(ctx, m.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenant, PermManageWorkItemOps, true, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	if strings.TrimSpace(m.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key is required"))
	}
	source := assertionSource{tenant: tenant, binding: strings.TrimSpace(m.ConnectorBindingId), version: m.ConnectorBindingVersion, msp: caller.IsMSP()}
	if caller.IsWorker() && source.binding == "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("worker discovery requires a connector binding"))
	}
	return runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.TopologyServiceIngestAssertionsProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.IngestAssertionsResponse, error) {
		accepted, err := s.State.applyAssertions(ctx, source, m.Assertions)
		if err != nil {
			return nil, err
		}
		return &v1.IngestAssertionsResponse{AcceptedCount: int32(accepted), LatestJetstreamSeq: s.State.jetstreamSeq.Load()}, nil
	})
}

// Caller holds the in-memory state lock or an active command transaction.
func (s *State) assertionOrigin(ctx context.Context, src assertionSource) (graph.Assertion, error) {
	a := graph.Assertion{TenantID: src.tenant, CallerIsMSP: src.msp, Now: time.Now().UTC(), SourceConnector: "api-direct", SourcePriority: 80, Confidence: 1}
	if src.binding == "" && src.version == 0 && src.zone == "" {
		if src.msp {
			a.SourceConnector = "human-attestation"
			a.SourcePriority = 100
		}
		return a, nil
	}
	if !id.IsUUID(src.binding) || src.version < 1 {
		return a, connect.NewError(connect.CodeInvalidArgument, errors.New("supply the connector binding ID and positive version used for discovery"))
	}
	var cb *v1.ConnectorBinding
	if s.PGStore != nil {
		var err error
		cb, err = s.PGStore.LockDiscoveryBinding(ctx, src.tenant, src.binding)
		if err != nil {
			return a, err
		}
	} else {
		cb = s.connectors[src.binding]
	}
	if cb == nil || cb.TenantId != src.tenant || !cb.Enabled || cb.Version != src.version {
		return a, connect.NewError(connect.CodeFailedPrecondition, errors.New("discovery binding changed, is disabled or no longer exists. Reload the binding and restart discovery"))
	}
	if src.zone == "" && cb.ExecutionPlane != "CONTROL_PLANE" || src.zone != "" && (cb.ExecutionPlane != "EDGE_MTLS" || cb.EdgeZone != src.zone) {
		return a, connect.NewError(connect.CodePermissionDenied, errors.New("discovery must use the configured execution plane and edge zone"))
	}
	if cb.ConnectorType == "cloud.kubernetes" && !s.Drivers.K8sConnectorEnabled {
		return a, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector is disabled"))
	}
	a.SourceBindingID = cb.Id
	a.SourceConnector = cb.ConnectorType
	a.SourcePriority = int(cb.MaxSourcePrio)
	a.CallerIsMSP = false
	return a, nil
}

var assertionKinds = map[string]v1.AssertionKind{
	"node_upsert": v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
	"node_retire": v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE,
	"edge_upsert": v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
	"edge_retire": v1.AssertionKind_ASSERTION_KIND_EDGE_RETIRE,
}

func assertionInput(base graph.Assertion, in *v1.GraphAssertionInput) (graph.Assertion, error) {
	a := base
	for name, kind := range assertionKinds {
		if kind == in.GetAssertionKind() {
			a.Kind = name
			break
		}
	}
	if a.Kind == "" {
		return a, errors.New("specify a supported assertion kind")
	}
	a.SubjectLayer = sidLayerToString(in.SubjectLayer)
	a.SubjectURI = in.SubjectUri
	a.SubjectSubtype = in.SubjectSubtype
	a.ObjectLayer = sidLayerToString(in.ObjectLayer)
	a.ObjectTenantID = strings.TrimSpace(in.ObjectTenantId)
	a.ObjectURI = in.ObjectUri
	a.Predicate = in.Predicate
	if in.ObjectLayer != 0 && a.ObjectLayer == "" {
		return a, errors.New("invalid object layer")
	}
	if raw := strings.TrimSpace(in.AttributesJson); raw != "" {
		if err := json.Unmarshal([]byte(raw), &a.Attributes); err != nil || a.Attributes == nil {
			return a, errors.New("attributes_json must contain a JSON object")
		}
	}
	switch in.FreshnessPolicy {
	case v1.FreshnessPolicy_FRESHNESS_POLICY_UNSPECIFIED, v1.FreshnessPolicy_FRESHNESS_POLICY_CONNECTOR_HEARTBEAT_TTL:
		a.FreshnessPolicy = "connector_heartbeat_ttl"
	case v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED:
		if a.SourceBindingID != "" {
			return a, errors.New("connector discovery cannot attest on behalf of a human")
		}
		a.FreshnessPolicy = "human_attested"
	default:
		return a, errors.New("unsupported freshness policy")
	}
	if in.Confidence != nil {
		a.Confidence = in.GetConfidence()
	}
	if in.ValidFrom != nil {
		if !in.ValidFrom.IsValid() {
			return a, errors.New("invalid valid_from timestamp")
		}
		a.ValidFrom = in.ValidFrom.AsTime()
	}
	if in.ValidTo != nil {
		if !in.ValidTo.IsValid() {
			return a, errors.New("invalid valid_to timestamp")
		}
		end := in.ValidTo.AsTime()
		a.ValidTo = &end
	}
	a.TTLSeconds = int(in.TtlSeconds)
	return a, nil
}

func (s *State) applyAssertions(ctx context.Context, src assertionSource, inputs []*v1.GraphAssertionInput) (int, error) {
	if len(inputs) == 0 {
		return 0, connect.NewError(connect.CodeInvalidArgument, errors.New("supply at least one assertion"))
	}
	provider, root := s.ProviderIDs()
	if s.PGStore == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	origin, err := s.assertionOrigin(ctx, src)
	if err != nil {
		return 0, err
	}
	batch := make([]graph.Assertion, len(inputs))
	session := postgres.SessionContext{ScopeMode: "client_it", ProviderID: provider, AuthorizedTenantIDs: []string{src.tenant}, WriteTenantID: src.tenant}
	if origin.CallerIsMSP {
		session.ScopeMode = "platform_admin"
	}
	for i, in := range inputs {
		a, err := assertionInput(origin, in)
		if err != nil {
			return 0, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("assertion[%d]: %w", i, err))
		}
		if t := a.ObjectTenantID; t != "" && t != src.tenant {
			if !origin.CallerIsMSP || (t != root && src.tenant != root) {
				return 0, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("assertion[%d]: only MSP operators may link a tenant to provider infrastructure", i))
			}
			if !slices.Contains(session.AuthorizedTenantIDs, t) {
				session.AuthorizedTenantIDs = append(session.AuthorizedTenantIDs, t)
			}
		}
		batch[i] = a
	}
	var applied []graph.AppliedAssertion
	if s.PGStore == nil {
		applied, err = s.applyMemoryAssertionsLocked(batch)
	} else {
		applied, err = s.PGStore.AssertTopologyBatch(ctx, session, batch)
	}
	if err != nil {
		return 0, err
	}
	if err := s.syncServiceAnchors(ctx, src.tenant, applied); err != nil {
		return 0, err
	}
	return len(applied), nil
}

// A batch may retire and then rediscover a service. Publish only its
// final state, keyed by the canonical SID seen by the committing transaction.
func (s *State) syncServiceAnchors(ctx context.Context, tenant string, applied []graph.AppliedAssertion) error {
	if s.Authz == nil || len(applied) == 0 {
		return nil
	}
	active := map[string]bool{}
	for _, a := range applied {
		if !a.IsEdge() && a.SubjectLayer == "customer_facing_service" {
			active[a.SubjectURI] = a.Active
		}
	}
	var add, remove []authz.Relationship
	for uri, live := range active {
		if live {
			add = append(add, cfsAnchor(tenant, uri))
		} else {
			remove = append(remove, cfsAnchor(tenant, uri))
		}
	}
	if len(remove) > 0 {
		if err := s.updateRelationships(ctx, tenant, remove, true); err != nil {
			return err
		}
	}
	if len(add) > 0 {
		return s.updateRelationships(ctx, tenant, add, false)
	}
	return nil
}

func (s *State) applyMemoryAssertionsLocked(batch []graph.Assertion) ([]graph.AppliedAssertion, error) {
	applied, err := s.Graph.ApplyAssertions(batch)
	if err != nil {
		return nil, err
	}
	s.recordMemoryAssertionsLocked(applied)
	return applied, nil
}

func (s *State) recordMemoryAssertionsLocked(applied []graph.AppliedAssertion) {
	for _, r := range applied {
		if !r.IsEdge() {
			s.recordMemoryResourcePresenceLocked(r.TenantID, r.SubjectURI, r.Subtype, r.Now, !r.Active)
		}
		if code := hub.TopologyAPI(r.SubjectLayer); code != "" && r.Projection != nil && len(s.hubSubscriptions) > 0 {
			raw, err := json.Marshal(r.Projection)
			if err != nil {
				slog.Error("cannot encode topology notification", "tenant", r.TenantID, "assertion_id", r.ID, "error", err)
			} else {
				s.enqueueMemoryWebhookLocked(r.TenantID, code, hub.TopologyAssertion, 0, raw)
			}
		}
		r.Projection = nil
		key := r.TenantID + "|" + r.SubjectURI
		s.provenanceLog[key] = append(s.provenanceLog[key], r)
	}
}
