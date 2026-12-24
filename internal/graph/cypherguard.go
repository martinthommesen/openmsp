package graph

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Canonical SID domain labels & predicates strictly allowlisted by CypherGuard.
var allowedSidLabels = map[string]string{
	"party":                   "Party",
	"identity":                "Identity",
	"agreement":               "Agreement",
	"customer_facing_service": "CustomerFacingService",
	"resource_facing_service": "ResourceFacingService",
	"resource":                "Resource",
	"change_event":            "ChangeEvent",
	"alarm":                   "Alarm",
}

var allowedPredicates = map[string]bool{
	"SUBSCRIBES_TO": true,
	"GOVERNED_BY":   true,
	"REALIZED_BY":   true,
	"DEPENDS_ON":    true,
	"OWNED_BY":      true,
	"MODIFIED":      true,
	"AUTHORED_BY":   true,
	"RAISED_ON":     true,
}

var reservedSystemKeys = map[string]bool{
	"tenant_id":                  true,
	"sid_uri":                    true,
	"sid_layer":                  true,
	"subtype":                    true,
	"active":                     true,
	"last_jetstream_seq":         true,
	"stale_after_epoch_ms":       true,
	"freshness_policy":           true,
	"require_client_prod_cosign": true,
}

type SourceContribution struct {
	AssertionID       int64
	SourceConnector   string
	SourcePriority    int
	FreshnessPolicy   string // "connector_heartbeat_ttl" | "human_attested"
	StaleAfterEpochMS int64
	Attributes        map[string]any
}

type NodeSnapshot struct {
	TenantID                string
	SidURI                  string
	SidLayer                string
	Subtype                 string
	DisplayName             string
	Environment             string
	BusinessCriticality     string
	RequireClientProdCosign bool
	FreshnessPolicy         string
	StaleAfterEpochMS       int64
	Active                  bool
	MergedProperties        map[string]any
	ActiveSources           map[string]SourceContribution
	UpdatedAt               time.Time
}

type EdgeSnapshot struct {
	SubjectTenantID   string
	SubjectURI        string
	Predicate         string
	ObjectTenantID    string
	ObjectURI         string
	HighestSource     string
	FreshnessPolicy   string
	StaleAfterEpochMS int64
	Active            bool
}

type ImpactedService struct {
	TenantID                string
	CFSURI                  string
	CFSName                 string
	Environment             string
	BusinessCriticality     string
	SLATier                 string
	VIPSubscriber           bool
	RequireClientProdCosign bool
	MinHopDistance          int
	HasStaleTopologyHop     bool
}

type RedactedBlastSummary struct {
	RedactedTenantCount        int
	RedactedTotalCFSCount      int
	RedactedProductionCFSCount int
	RedactedPlatinumGoldCount  int
	RedactedVIPCFSCount        int
	UnresolvedTargetCount      int
}

type NodeRef struct {
	TenantID string
	URI      string
}

type BlastRadiusReport struct {
	TargetIsStale      bool
	AuthorizedImpacted []ImpactedService
	RedactedSummary    RedactedBlastSummary
	VisitedNodes       []NodeRef
}

type CorrelatedChange struct {
	ChangeTenantID    string
	ChangeURI         string
	ChangeKind        string
	CommitOrRunID     string
	RepoURL           string
	RollbackTarget    string
	ModifiedNodeURIs  []string
	AnyModifiedStale  bool
	MinDependencyHops int
	AuthorIdentityURI string
	OccurredAt        time.Time
}

// SanitizeAttributes strips all reserved system keys so untrusted connector maps
// can never teleport a node across `tenant_id` or forge `active`/`sid_layer`.
func SanitizeAttributes(in map[string]any) map[string]any {
	clean := make(map[string]any, len(in))
	for k, v := range in {
		if !reservedSystemKeys[k] {
			clean[k] = v
		}
	}
	return clean
}

// BuildNodeProjectionCypher generates a 100% portable static openCypher template
// for the allowlisted SID domain label (never untrusted string interpolation).
func BuildNodeProjectionCypher(sidLayer string) (string, error) {
	label, ok := allowedSidLabels[sidLayer]
	if !ok {
		return "", fmt.Errorf("disallowed sid_layer %q", sidLayer)
	}
	return fmt.Sprintf(`MERGE (n:SidNode {tenant_id: $tenant_id, sid_uri: $sid_uri})
ON CREATE SET n.last_jetstream_seq = 0
WITH n
WHERE coalesce(n.last_jetstream_seq, 0) <= $jetstream_seq
REMOVE n:Party:Identity:Agreement:CustomerFacingService:ResourceFacingService:Resource:ChangeEvent:Alarm
SET n = $complete_node_map
SET n:SidNode:%s
RETURN n.sid_uri AS sid_uri`, label), nil
}

// BuildEdgeProjectionCypher generates the out-of-order-safe endpoint-stubbing
// openCypher query for an allowlisted SID predicate.
func BuildEdgeProjectionCypher(predicate string) (string, error) {
	if !allowedPredicates[predicate] {
		return "", fmt.Errorf("disallowed SID predicate %q", predicate)
	}
	return fmt.Sprintf(`MERGE (src:SidNode {tenant_id: $subject_tenant_id, sid_uri: $subject_uri})
ON CREATE SET src.last_jetstream_seq = 0, src.active = true
MERGE (dst:SidNode {tenant_id: $object_tenant_id, sid_uri: $object_uri})
ON CREATE SET dst.last_jetstream_seq = 0, dst.active = true
MERGE (src)-[r:%s {subject_tenant_id: $subject_tenant_id, object_tenant_id: $object_tenant_id}]->(dst)
ON CREATE SET r.last_jetstream_seq = 0
WITH r
WHERE coalesce(r.last_jetstream_seq, 0) <= $jetstream_seq
SET r.active = $is_active,
    r.highest_source = $highest_source_connector,
    r.freshness_policy = $freshness_policy,
    r.stale_after_epoch_ms = $stale_after_epoch_ms,
    r.last_jetstream_seq = $jetstream_seq
RETURN type(r) AS predicate`, predicate), nil
}

// Engine implements the authoritative `graph_snapshots` + `CypherGuard` topology
// engine with multi-connector priority merging, entity aliases, cross-tenant
// root-infra fencing, and anonymized shared-MSP blast-radius rollups.
type Engine struct {
	mu                sync.RWMutex
	rootInfraTenantID string
	nextAssertionID   int64
	aliases           map[string]map[string]Alias
	nodes             map[string]*NodeSnapshot // "tenantID|sidURI" -> snapshot
	edges             map[string]*EdgeSnapshot // "srcTenant|srcURI|pred|dstTenant|dstURI" -> edge
}

func NewEngine(providerRootInfraTenantID string) *Engine {
	return &Engine{
		rootInfraTenantID: providerRootInfraTenantID,
		aliases:           make(map[string]map[string]Alias),
		nodes:             make(map[string]*NodeSnapshot),
		edges:             make(map[string]*EdgeSnapshot),
	}
}

func nodeKey(tenantID, uri string) string {
	return tenantID + "|" + uri
}

type Assertion struct {
	TenantID        string
	Kind            string // "node_upsert" | "node_retire" | "edge_upsert" | "edge_retire"
	SubjectLayer    string
	SubjectURI      string
	SubjectSubtype  string
	Predicate       string
	ObjectTenantID  string
	ObjectLayer     string
	ObjectURI       string
	Attributes      map[string]any
	SourceConnector string
	SourcePriority  int
	FreshnessPolicy string
	TTLSeconds      int
	CallerIsMSP     bool
	Now             time.Time
}

func (e *Engine) ApplyAssertion(a Assertion) error {
	if a.Now.IsZero() {
		a.Now = time.Now().UTC()
	}
	if a.TTLSeconds <= 0 {
		a.TTLSeconds = 3600
	}
	if a.FreshnessPolicy == "" {
		a.FreshnessPolicy = "connector_heartbeat_ttl"
	}
	if a.FreshnessPolicy == "human_attested" && a.TTLSeconds < 86400*30 {
		// Human-attested business/non-IaC nodes default to a 90-day attestation window
		a.TTLSeconds = 86400 * 90
	}
	if a.SourcePriority <= 0 {
		a.SourcePriority = 70
	}

	objTenant := a.ObjectTenantID
	if objTenant == "" {
		objTenant = a.TenantID
	}

	// Enforce Red-Team Fix A3.14: forbid sibling-client-to-sibling-client graph poisoning!
	if objTenant != a.TenantID {
		if !a.CallerIsMSP {
			return errors.New("only MSP operators may assert cross-tenant shared-infrastructure edges")
		}
		if a.TenantID != e.rootInfraTenantID && objTenant != e.rootInfraTenantID {
			return errors.New("cross-tenant graph edges are restricted strictly to provider root_infra_tenant_id")
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.nextAssertionID++
	subjURI := e.resolveURI(a.TenantID, a.SubjectURI)
	staleAfter := a.Now.Add(time.Duration(a.TTLSeconds) * time.Second).UnixMilli()

	switch a.Kind {
	case "node_upsert", "node_retire":
		if _, ok := allowedSidLabels[a.SubjectLayer]; !ok {
			return fmt.Errorf("invalid subject_layer %q", a.SubjectLayer)
		}
		nk := nodeKey(a.TenantID, subjURI)
		snap, exists := e.nodes[nk]
		if !exists {
			snap = &NodeSnapshot{
				TenantID:         a.TenantID,
				SidURI:           subjURI,
				SidLayer:         a.SubjectLayer,
				Subtype:          a.SubjectSubtype,
				MergedProperties: make(map[string]any),
				ActiveSources:    make(map[string]SourceContribution),
			}
			e.nodes[nk] = snap
		}
		if a.Kind == "node_retire" {
			delete(snap.ActiveSources, a.SourceConnector)
		} else {
			snap.ActiveSources[a.SourceConnector] = SourceContribution{
				AssertionID:       e.nextAssertionID,
				SourceConnector:   a.SourceConnector,
				SourcePriority:    a.SourcePriority,
				FreshnessPolicy:   a.FreshnessPolicy,
				StaleAfterEpochMS: staleAfter,
				Attributes:        SanitizeAttributes(a.Attributes),
			}
		}
		recomputeNodeSnapshot(snap, a.SubjectLayer, a.SubjectSubtype, a.Now)

	case "edge_upsert", "edge_retire":
		if !allowedPredicates[a.Predicate] {
			return fmt.Errorf("invalid predicate %q", a.Predicate)
		}
		objURI := e.resolveURI(objTenant, a.ObjectURI)
		// Stub-create endpoints if out-of-order so edges are never dropped!
		e.ensureStubNodeLocked(a.TenantID, subjURI, a.SubjectLayer, a.SubjectSubtype, staleAfter, a.Now)
		e.ensureStubNodeLocked(objTenant, objURI, a.ObjectLayer, "StubEntity", staleAfter, a.Now)

		ek := strings.Join([]string{a.TenantID, subjURI, a.Predicate, objTenant, objURI}, "|")
		e.edges[ek] = &EdgeSnapshot{
			SubjectTenantID:   a.TenantID,
			SubjectURI:        subjURI,
			Predicate:         a.Predicate,
			ObjectTenantID:    objTenant,
			ObjectURI:         objURI,
			HighestSource:     a.SourceConnector,
			FreshnessPolicy:   a.FreshnessPolicy,
			StaleAfterEpochMS: staleAfter,
			Active:            a.Kind == "edge_upsert",
		}
	default:
		return fmt.Errorf("unknown assertion_kind %q", a.Kind)
	}
	return nil
}

func (e *Engine) ensureStubNodeLocked(tenantID, uri, layer, subtype string, staleAfter int64, now time.Time) {
	nk := nodeKey(tenantID, uri)
	if _, exists := e.nodes[nk]; exists {
		return
	}
	if _, ok := allowedSidLabels[layer]; !ok {
		layer = "resource"
	}
	e.nodes[nk] = &NodeSnapshot{
		TenantID:          tenantID,
		SidURI:            uri,
		SidLayer:          layer,
		Subtype:           subtype,
		DisplayName:       uri,
		Environment:       "production",
		FreshnessPolicy:   "connector_heartbeat_ttl",
		StaleAfterEpochMS: staleAfter,
		Active:            true,
		MergedProperties:  make(map[string]any),
		ActiveSources:     make(map[string]SourceContribution),
		UpdatedAt:         now,
	}
}

func recomputeNodeSnapshot(snap *NodeSnapshot, fallbackLayer, fallbackSubtype string, now time.Time) {
	if len(snap.ActiveSources) == 0 {
		snap.Active = false
		snap.UpdatedAt = now
		return
	}
	snap.Active = true
	sources := make([]SourceContribution, 0, len(snap.ActiveSources))
	for _, s := range snap.ActiveSources {
		sources = append(sources, s)
	}
	// Sort ascending by priority so higher-priority connectors overwrite lower-priority fields!
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].SourcePriority != sources[j].SourcePriority {
			return sources[i].SourcePriority < sources[j].SourcePriority
		}
		return sources[i].AssertionID < sources[j].AssertionID
	})

	merged := make(map[string]any)
	var maxStale int64
	freshPolicy := "connector_heartbeat_ttl"
	for _, src := range sources {
		for k, v := range src.Attributes {
			merged[k] = v
		}
		if src.StaleAfterEpochMS > maxStale {
			maxStale = src.StaleAfterEpochMS
		}
		if src.FreshnessPolicy == "human_attested" {
			freshPolicy = "human_attested"
		}
	}

	snap.SidLayer = fallbackLayer
	snap.Subtype = fallbackSubtype
	snap.MergedProperties = merged
	snap.StaleAfterEpochMS = maxStale
	snap.FreshnessPolicy = freshPolicy
	snap.DisplayName = strOrDefault(merged["display_name"], snap.SidURI)
	snap.Environment = strings.ToLower(strOrDefault(merged["environment"], "production"))
	snap.BusinessCriticality = strings.ToLower(strOrDefault(merged["business_criticality"], "high"))
	if b, ok := merged["require_client_prod_cosign"].(bool); ok {
		snap.RequireClientProdCosign = b
	}
	snap.UpdatedAt = now
}

func strOrDefault(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

func cloneAttrMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneNodeSnapshot(n *NodeSnapshot) NodeSnapshot {
	cp := *n
	cp.MergedProperties = cloneAttrMap(n.MergedProperties)
	if n.ActiveSources != nil {
		cp.ActiveSources = make(map[string]SourceContribution, len(n.ActiveSources))
		for k, src := range n.ActiveSources {
			srcCopy := src
			srcCopy.Attributes = cloneAttrMap(src.Attributes)
			cp.ActiveSources[k] = srcCopy
		}
	}
	return cp
}

func (e *Engine) GetNode(tenantID, uri string) (NodeSnapshot, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	resolved := e.resolveURI(tenantID, uri)
	n, ok := e.nodes[nodeKey(tenantID, resolved)]
	if !ok || !n.Active {
		return NodeSnapshot{}, false
	}
	return cloneNodeSnapshot(n), true
}

// NodeFilter matches operational inventory within an authorized set of tenants.
// A URI may be an alias and resolves independently in each tenant.
type NodeFilter struct {
	URI     string
	Layer   string
	Subtype string
}

func (e *Engine) Inventory(tenantIDs []string, filter NodeFilter) []NodeSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	scope := make(map[string]bool, len(tenantIDs))
	for _, tid := range tenantIDs {
		scope[tid] = true
	}
	var out []NodeSnapshot
	appendNode := func(n *NodeSnapshot) {
		if n == nil || !n.Active || (filter.Layer != "" && n.SidLayer != filter.Layer) || (filter.Subtype != "" && n.Subtype != filter.Subtype) {
			return
		}
		out = append(out, cloneNodeSnapshot(n))
	}
	if filter.URI != "" {
		for tid := range scope {
			appendNode(e.nodes[nodeKey(tid, e.resolveURI(tid, filter.URI))])
		}
	} else {
		for _, n := range e.nodes {
			if scope[n.TenantID] {
				appendNode(n)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].SidURI < out[j].SidURI
	})
	return out
}

// ComputeBlastRadius executes the exact semantics of Neo4j `TEMPLATE B` (*0..6
// zero-hop safe, stale-inclusive, deterministic max-SLA ranking, and anonymized
// cross-tenant rollup for unauthorized/JIT-restricted clients).
func (e *Engine) ComputeBlastRadius(targetTenantID string, targetURIs []string, authorizedTenants map[string]bool, now time.Time) BlastRadiusReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMS := now.UnixMilli()

	e.mu.RLock()
	defer e.mu.RUnlock()

	// Build reverse adjacency (`target <- REALIZED_BY | DEPENDS_ON - upstream`)
	type revHop struct {
		srcKey    string
		edgeStale bool
	}
	revAdj := make(map[string][]revHop)
	for _, edge := range e.edges {
		if !edge.Active {
			continue
		}
		if edge.Predicate == "REALIZED_BY" || edge.Predicate == "DEPENDS_ON" {
			dstK := nodeKey(edge.ObjectTenantID, edge.ObjectURI)
			srcK := nodeKey(edge.SubjectTenantID, edge.SubjectURI)
			revAdj[dstK] = append(revAdj[dstK], revHop{
				srcKey:    srcK,
				edgeStale: edge.StaleAfterEpochMS <= nowMS,
			})
		}
	}

	type cfsAccum struct {
		node     *NodeSnapshot
		minHops  int
		anyStale bool
	}
	impactedByKey := make(map[string]*cfsAccum)
	visitedSet := make(map[NodeRef]bool)

	var report BlastRadiusReport
	targets := make(map[string]bool, len(targetURIs))
	for _, rawURI := range targetURIs {
		resolved := e.resolveURI(targetTenantID, rawURI)
		if resolved == "" || targets[resolved] {
			continue
		}
		targets[resolved] = true
		tk := nodeKey(targetTenantID, resolved)
		targetNode, ok := e.nodes[tk]
		if !ok || !targetNode.Active {
			report.RedactedSummary.UnresolvedTargetCount++
			continue
		}
		tStale := targetNode.StaleAfterEpochMS <= nowMS
		if tStale {
			report.TargetIsStale = true
		}

		// BFS up to 6 hops upstream (*0..6 includes 0-hop direct CFS target!)
		type qItem struct {
			key      string
			hops     int
			hasStale bool
		}
		queue := []qItem{{key: tk, hops: 0, hasStale: tStale}}
		// A longer stale route still matters to an approval decision. Keep
		// the shortest distance for each freshness state independently.
		type visit struct {
			key   string
			stale bool
		}
		seen := map[visit]bool{{tk, tStale}: true}

		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			n, exists := e.nodes[curr.key]
			if !exists || !n.Active {
				continue
			}
			if authorizedTenants[n.TenantID] {
				visitedSet[NodeRef{n.TenantID, n.SidURI}] = true
			}
			nodeStale := curr.hasStale || (n.StaleAfterEpochMS <= nowMS)

			if n.SidLayer == "customer_facing_service" {
				acc, seen := impactedByKey[curr.key]
				if !seen {
					impactedByKey[curr.key] = &cfsAccum{node: n, minHops: curr.hops, anyStale: nodeStale}
				} else {
					if curr.hops < acc.minHops {
						acc.minHops = curr.hops
					}
					acc.anyStale = acc.anyStale || nodeStale
				}
			}
			if curr.hops >= 6 {
				continue
			}
			for _, up := range revAdj[curr.key] {
				parent := e.nodes[up.srcKey]
				if parent == nil || !parent.Active {
					continue
				}
				v := visit{up.srcKey, nodeStale || up.edgeStale || parent.StaleAfterEpochMS <= nowMS}
				if !seen[v] {
					seen[v] = true
					queue = append(queue, qItem{key: up.srcKey, hops: curr.hops + 1, hasStale: v.stale})
				}
			}
		}
	}

	redactedTenants := make(map[string]bool)
	for _, acc := range impactedByKey {
		vip := e.cfsHasVIPSubscriberLocked(acc.node.TenantID, acc.node.SidURI)
		sla := e.cfsMaxSLATierLocked(acc.node.TenantID, acc.node.SidURI)
		svc := ImpactedService{
			TenantID:                acc.node.TenantID,
			CFSURI:                  acc.node.SidURI,
			CFSName:                 acc.node.DisplayName,
			Environment:             acc.node.Environment,
			BusinessCriticality:     acc.node.BusinessCriticality,
			SLATier:                 sla,
			VIPSubscriber:           vip,
			RequireClientProdCosign: acc.node.RequireClientProdCosign,
			MinHopDistance:          acc.minHops,
			HasStaleTopologyHop:     acc.anyStale,
		}
		if authorizedTenants[acc.node.TenantID] {
			report.AuthorizedImpacted = append(report.AuthorizedImpacted, svc)
		} else {
			redactedTenants[acc.node.TenantID] = true
			report.RedactedSummary.RedactedTotalCFSCount++
			if svc.Environment == "production" || svc.Environment == "prod" || svc.Environment == "live" {
				report.RedactedSummary.RedactedProductionCFSCount++
			}
			if svc.SLATier == "platinum" || svc.SLATier == "gold" || (svc.SLATier == "unmapped" && svc.Environment == "production") {
				report.RedactedSummary.RedactedPlatinumGoldCount++
			}
			if svc.VIPSubscriber {
				report.RedactedSummary.RedactedVIPCFSCount++
			}
		}
	}
	report.RedactedSummary.RedactedTenantCount = len(redactedTenants)
	sort.Slice(report.AuthorizedImpacted, func(i, j int) bool {
		a, b := report.AuthorizedImpacted[i], report.AuthorizedImpacted[j]
		return cmp.Or(cmp.Compare(a.CFSURI, b.CFSURI), cmp.Compare(a.TenantID, b.TenantID)) < 0
	})
	for u := range visitedSet {
		report.VisitedNodes = append(report.VisitedNodes, u)
	}
	sortRefs(report.VisitedNodes)
	return report
}

func (e *Engine) cfsHasVIPSubscriberLocked(tenantID, cfsURI string) bool {
	for _, edge := range e.edges {
		if !edge.Active || edge.Predicate != "SUBSCRIBES_TO" || edge.ObjectTenantID != tenantID || edge.ObjectURI != cfsURI {
			continue
		}
		if party, ok := e.nodes[nodeKey(edge.SubjectTenantID, edge.SubjectURI)]; ok && party.Active {
			if vip, ok := party.MergedProperties["is_vip"].(bool); ok && vip {
				return true
			}
		}
	}
	return false
}

func (e *Engine) cfsMaxSLATierLocked(tenantID, cfsURI string) string {
	rank := map[string]int{"platinum": 4, "gold": 3, "silver": 2, "bronze": 1}
	bestTier := "unmapped"
	bestRank := 0
	for _, edge := range e.edges {
		if !edge.Active || edge.Predicate != "GOVERNED_BY" || edge.SubjectTenantID != tenantID || edge.SubjectURI != cfsURI {
			continue
		}
		if sla, ok := e.nodes[nodeKey(edge.ObjectTenantID, edge.ObjectURI)]; ok && sla.Active {
			tier := strings.ToLower(strOrDefault(sla.MergedProperties["tier_code"], ""))
			if r := rank[tier]; r > bestRank {
				bestRank = r
				bestTier = tier
			}
		}
	}
	return bestTier
}

// CorrelateRecentChanges implements `TEMPLATE C` (commit-grouped GitOps root-cause correlation).
func (e *Engine) CorrelateRecentChanges(originTenantID, originURI string, traversableTenants map[string]bool, lookback time.Duration, maxHops int, now time.Time) []CorrelatedChange {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if maxHops <= 0 || maxHops > 6 {
		maxHops = 4
	}
	windowStart := now.Add(-lookback)

	e.mu.RLock()
	defer e.mu.RUnlock()

	resolvedOrigin := e.resolveURI(originTenantID, originURI)
	startKey := nodeKey(originTenantID, resolvedOrigin)
	if n, ok := e.nodes[startKey]; !ok || !n.Active {
		return nil
	}

	// Bidirectional DEPENDS_ON / REALIZED_BY neighborhood within `traversableTenants`
	adj := make(map[string][]string)
	for _, edge := range e.edges {
		if !edge.Active {
			continue
		}
		if edge.Predicate == "DEPENDS_ON" || edge.Predicate == "REALIZED_BY" {
			if traversableTenants[edge.SubjectTenantID] && traversableTenants[edge.ObjectTenantID] {
				sk := nodeKey(edge.SubjectTenantID, edge.SubjectURI)
				dk := nodeKey(edge.ObjectTenantID, edge.ObjectURI)
				adj[sk] = append(adj[sk], dk)
				adj[dk] = append(adj[dk], sk)
			}
		}
	}

	dist := map[string]int{startKey: 0}
	queue := []string{startKey}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		d := dist[curr]
		if d >= maxHops {
			continue
		}
		for _, nxt := range adj[curr] {
			if n, ok := e.nodes[nxt]; ok && n.Active {
				if _, seen := dist[nxt]; !seen {
					dist[nxt] = d + 1
					queue = append(queue, nxt)
				}
			}
		}
	}

	byChange := make(map[string]*CorrelatedChange)
	for _, edge := range e.edges {
		if !edge.Active || edge.Predicate != "MODIFIED" {
			continue
		}
		depKey := nodeKey(edge.ObjectTenantID, edge.ObjectURI)
		hopDist, inNeighborhood := dist[depKey]
		if !inNeighborhood {
			continue
		}
		chgNode, ok := e.nodes[nodeKey(edge.SubjectTenantID, edge.SubjectURI)]
		if !ok || !chgNode.Active || chgNode.SidLayer != "change_event" {
			continue
		}
		occurred := chgNode.UpdatedAt
		if occurred.Before(windowStart) || occurred.After(now.Add(time.Minute)) {
			continue
		}
		ck := nodeKey(chgNode.TenantID, chgNode.SidURI)
		cc, exists := byChange[ck]
		if !exists {
			cc = &CorrelatedChange{
				ChangeTenantID:    chgNode.TenantID,
				ChangeURI:         chgNode.SidURI,
				ChangeKind:        chgNode.Subtype,
				CommitOrRunID:     strOrDefault(chgNode.MergedProperties["external_ref"], chgNode.SidURI),
				RepoURL:           strOrDefault(chgNode.MergedProperties["repo_url"], ""),
				RollbackTarget:    strOrDefault(chgNode.MergedProperties["rollback_ref"], ""),
				MinDependencyHops: hopDist,
				AuthorIdentityURI: strOrDefault(chgNode.MergedProperties["author_uri"], ""),
				OccurredAt:        occurred,
			}
			byChange[ck] = cc
		}
		cc.ModifiedNodeURIs = append(cc.ModifiedNodeURIs, edge.ObjectURI)
		if hopDist < cc.MinDependencyHops {
			cc.MinDependencyHops = hopDist
		}
		if depNode := e.nodes[depKey]; depNode != nil && depNode.StaleAfterEpochMS <= now.UnixMilli() {
			cc.AnyModifiedStale = true
		}
	}

	out := make([]CorrelatedChange, 0, len(byChange))
	for _, c := range byChange {
		sort.Strings(c.ModifiedNodeURIs)
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MinDependencyHops != out[j].MinDependencyHops {
			return out[i].MinDependencyHops < out[j].MinDependencyHops
		}
		return out[i].OccurredAt.After(out[j].OccurredAt)
	})
	if len(out) > 15 {
		out = out[:15]
	}
	return out
}

func sortRefs(refs []NodeRef) {
	slices.SortFunc(refs, func(a, b NodeRef) int { return cmp.Or(cmp.Compare(a.URI, b.URI), cmp.Compare(a.TenantID, b.TenantID)) })
}

func sortSubgraph(nodes []NodeSnapshot, edges []EdgeSnapshot) {
	slices.SortFunc(nodes, func(a, b NodeSnapshot) int {
		return cmp.Or(cmp.Compare(a.SidURI, b.SidURI), cmp.Compare(a.TenantID, b.TenantID))
	})
	slices.SortFunc(edges, func(a, b EdgeSnapshot) int {
		return cmp.Or(cmp.Compare(a.SubjectURI, b.SubjectURI), cmp.Compare(a.SubjectTenantID, b.SubjectTenantID), cmp.Compare(a.ObjectURI, b.ObjectURI), cmp.Compare(a.ObjectTenantID, b.ObjectTenantID), cmp.Compare(a.Predicate, b.Predicate))
	})
}

// BlastSubgraph adds just one context hop around the original path. An
// adjacent node must never become a new origin during map iteration.
func (e *Engine) BlastSubgraph(authorizedTenants map[string]bool, refs []NodeRef) ([]NodeSnapshot, []EdgeSnapshot) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	base := make(map[string]bool, len(refs))
	for _, r := range refs {
		k := nodeKey(r.TenantID, r.URI)
		if n := e.nodes[k]; n != nil && n.Active && authorizedTenants[r.TenantID] {
			base[k] = true
		}
	}
	extra := make(map[string]bool)
	for _, edge := range e.edges {
		if !edge.Active || !authorizedTenants[edge.SubjectTenantID] || !authorizedTenants[edge.ObjectTenantID] {
			continue
		}
		sk := nodeKey(edge.SubjectTenantID, edge.SubjectURI)
		dk := nodeKey(edge.ObjectTenantID, edge.ObjectURI)
		if base[sk] {
			extra[dk] = true
		}
		if base[dk] {
			if n := e.nodes[sk]; n != nil && (n.SidLayer == "change_event" || n.SidLayer == "party" || n.SidLayer == "alarm") {
				extra[sk] = true
			}
		}
	}
	for k := range extra {
		if n := e.nodes[k]; n != nil && n.Active {
			base[k] = true
		}
	}
	return e.subgraphLocked(base)
}

func (e *Engine) subgraphLocked(included map[string]bool) ([]NodeSnapshot, []EdgeSnapshot) {
	nodes := make([]NodeSnapshot, 0, len(included))
	for k := range included {
		nodes = append(nodes, cloneNodeSnapshot(e.nodes[k]))
	}
	var edges []EdgeSnapshot
	for _, edge := range e.edges {
		if edge.Active && included[nodeKey(edge.SubjectTenantID, edge.SubjectURI)] && included[nodeKey(edge.ObjectTenantID, edge.ObjectURI)] {
			edges = append(edges, *edge)
		}
	}
	sortSubgraph(nodes, edges)
	return nodes, edges
}

func (e *Engine) SubgraphFromRoot(tenantID, rootURI string, authorizedTenants map[string]bool, maxDepth int) ([]NodeSnapshot, []EdgeSnapshot) {
	if maxDepth <= 0 || maxDepth > 6 {
		maxDepth = 4
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	resolved := e.resolveURI(tenantID, rootURI)
	startKey := nodeKey(tenantID, resolved)
	if n, ok := e.nodes[startKey]; !ok || !n.Active || !authorizedTenants[tenantID] {
		return nil, nil
	}

	adj := make(map[string][]string)
	for _, edge := range e.edges {
		if !edge.Active || !authorizedTenants[edge.SubjectTenantID] || !authorizedTenants[edge.ObjectTenantID] {
			continue
		}
		sk := nodeKey(edge.SubjectTenantID, edge.SubjectURI)
		dk := nodeKey(edge.ObjectTenantID, edge.ObjectURI)
		adj[sk] = append(adj[sk], dk)
		adj[dk] = append(adj[dk], sk)
	}

	dist := map[string]int{startKey: 0}
	queue := []string{startKey}
	included := make(map[string]bool)
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if n := e.nodes[curr]; n == nil || !n.Active {
			continue
		}
		included[curr] = true
		if dist[curr] >= maxDepth {
			continue
		}
		for _, nxt := range adj[curr] {
			if _, seen := dist[nxt]; !seen {
				dist[nxt] = dist[curr] + 1
				queue = append(queue, nxt)
			}
		}
	}
	return e.subgraphLocked(included)
}

// PortalService is the public label for a service subscribed by an active
// party in the same tenant. It deliberately omits topology and attributes.
type PortalService struct {
	URI         string
	DisplayName string
}

func (e *Engine) PortalServices(tenantID string) []PortalService {
	e.mu.RLock()
	defer e.mu.RUnlock()
	seen := make(map[string]bool)
	var out []PortalService
	for _, edge := range e.edges {
		if !edge.Active || edge.Predicate != "SUBSCRIBES_TO" || edge.SubjectTenantID != tenantID || edge.ObjectTenantID != tenantID || seen[edge.ObjectURI] {
			continue
		}
		party, service := e.nodes[nodeKey(tenantID, edge.SubjectURI)], e.nodes[nodeKey(tenantID, edge.ObjectURI)]
		if party == nil || !party.Active || party.SidLayer != "party" || service == nil || !service.Active || service.SidLayer != "customer_facing_service" {
			continue
		}
		seen[edge.ObjectURI] = true
		out = append(out, PortalService{URI: service.SidURI, DisplayName: service.DisplayName})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return out
}
