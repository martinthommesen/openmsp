package graph

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

type Assertion struct {
	TenantID        string
	Kind            string
	SubjectLayer    string
	SubjectURI      string
	SubjectSubtype  string
	Predicate       string
	ObjectTenantID  string
	ObjectLayer     string
	ObjectURI       string
	Attributes      map[string]any
	SourceConnector string
	SourceBindingID string
	SourcePriority  int
	FreshnessPolicy string
	TTLSeconds      int
	ValidFrom       time.Time
	ValidTo         *time.Time
	Confidence      float64
	CallerIsMSP     bool
	Now             time.Time
	// Carry the original deadline across compaction and projection. Retiring
	// a short-lived source must never extend the surviving source's lease.
	StaleAfterEpochMS int64
}

type SourceContribution struct {
	AssertionID       int64          `json:"assertion_id"`
	SourceConnector   string         `json:"source_connector"`
	SourceBindingID   string         `json:"source_binding_id,omitempty"`
	SourcePriority    int            `json:"source_priority"`
	Subtype           string         `json:"subtype"`
	FreshnessPolicy   string         `json:"freshness_policy"`
	TTLSeconds        int            `json:"ttl_seconds"`
	StaleAfterEpochMS int64          `json:"stale_after_epoch_ms"`
	Attributes        map[string]any `json:"attributes"`
}

type AppliedAssertion struct {
	Assertion
	// Projection is the merged snapshot to publish, kept separate from the
	// source assertion that belongs in the history.
	Projection *Assertion
	ID         int64
	Active     bool
	Subtype    string
}

func (a Assertion) IsEdge() bool  { return a.Kind == "edge_upsert" || a.Kind == "edge_retire" }
func (a Assertion) Retires() bool { return a.Kind == "edge_retire" || a.Kind == "node_retire" }

func (a *Assertion) setDefaults() {
	if a.Now.IsZero() {
		a.Now = time.Now().UTC()
	}
	if a.ValidFrom.IsZero() {
		a.ValidFrom = a.Now
	}
	if a.FreshnessPolicy == "" {
		a.FreshnessPolicy = "connector_heartbeat_ttl"
	}
	if a.TTLSeconds == 0 {
		a.TTLSeconds = 3600
	}
	if a.FreshnessPolicy == "human_attested" && a.TTLSeconds < 30*86400 {
		a.TTLSeconds = 90 * 86400
	}
	if a.StaleAfterEpochMS == 0 {
		a.StaleAfterEpochMS = a.Now.Add(time.Duration(a.TTLSeconds) * time.Second).UnixMilli()
		if a.ValidTo != nil {
			a.StaleAfterEpochMS = min(a.StaleAfterEpochMS, a.ValidTo.UnixMilli())
		}
	}
	a.SubjectSubtype = cmp.Or(strings.TrimSpace(a.SubjectSubtype), "GenericEntity")
	a.SourceConnector = cmp.Or(strings.TrimSpace(a.SourceConnector), "manual")
	if a.SourcePriority == 0 {
		a.SourcePriority = 70
	}
}

var ErrInvalidAssertion = errors.New("invalid graph assertion")

func (a *Assertion) Prepare() error {
	a.SubjectURI = strings.TrimSpace(a.SubjectURI)
	a.ObjectURI = strings.TrimSpace(a.ObjectURI)
	a.ObjectTenantID = strings.TrimSpace(a.ObjectTenantID)
	a.Predicate = strings.TrimSpace(a.Predicate)
	a.FreshnessPolicy = strings.TrimSpace(a.FreshnessPolicy)
	if a.TenantID == "" || strings.Contains(a.TenantID, "|") || a.SubjectURI == "" || strings.Contains(a.SubjectURI, "|") || allowedSidLabels[a.SubjectLayer] == "" {
		return fmt.Errorf("%w: tenant, subject URI and a supported subject layer are required", ErrInvalidAssertion)
	}
	switch a.Kind {
	case "node_upsert", "node_retire":
		if a.ObjectURI != "" || a.ObjectLayer != "" || a.Predicate != "" || a.ObjectTenantID != "" && a.ObjectTenantID != a.TenantID {
			return fmt.Errorf("%w: a node cannot specify an edge", ErrInvalidAssertion)
		}
		a.ObjectTenantID = ""
		if a.SubjectLayer == "change_event" && a.Kind == "node_upsert" {
			if raw, provided := a.Attributes["occurred_at_epoch_ms"]; provided {
				if _, valid := epochMillis(raw); !valid {
					return fmt.Errorf("%w: occurred_at_epoch_ms must be an integer UTC millisecond timestamp in years 1–9999", ErrInvalidAssertion)
				}
			}
		}
	case "edge_upsert", "edge_retire":
		if !allowedPredicates[a.Predicate] || a.ObjectURI == "" || strings.Contains(a.ObjectURI, "|") || strings.Contains(a.ObjectTenantID, "|") || allowedSidLabels[a.ObjectLayer] == "" {
			return fmt.Errorf("%w: an edge requires a supported predicate, object URI and layer", ErrInvalidAssertion)
		}
		if a.ObjectTenantID == "" {
			a.ObjectTenantID = a.TenantID
		}
		if a.ObjectTenantID != a.TenantID && !a.CallerIsMSP {
			return fmt.Errorf("%w: cross-tenant edges require an MSP operator", ErrInvalidAssertion)
		}
	default:
		return fmt.Errorf("%w: unsupported kind %q", ErrInvalidAssertion, a.Kind)
	}
	if a.TTLSeconds < 0 || a.TTLSeconds > math.MaxInt32 || a.SourcePriority < 0 || a.SourcePriority > 110 {
		return fmt.Errorf("%w: invalid TTL or source priority", ErrInvalidAssertion)
	}
	if a.Confidence < 0 || a.Confidence > 1 || math.IsNaN(a.Confidence) {
		return fmt.Errorf("%w: confidence must be between zero and one", ErrInvalidAssertion)
	}
	a.setDefaults()
	if a.FreshnessPolicy != "human_attested" && a.FreshnessPolicy != "connector_heartbeat_ttl" {
		return fmt.Errorf("%w: unsupported freshness policy", ErrInvalidAssertion)
	}
	if a.ValidFrom.After(a.Now) || a.ValidTo != nil && !a.ValidTo.After(a.Now) {
		return fmt.Errorf("%w: the validity window must include the current time", ErrInvalidAssertion)
	}
	return nil
}

// Merge updates this entity's contributions and returns the assertion a
// projector should see. A retirement removes only the reporting source.
func (a Assertion) Merge(sources map[string]SourceContribution, id int64, cosign bool) Assertion {
	key := cmp.Or(a.SourceBindingID, a.SourceConnector)
	if a.Retires() {
		delete(sources, key)
	} else {
		sources[key] = SourceContribution{
			AssertionID: id, SourceConnector: a.SourceConnector, SourceBindingID: a.SourceBindingID,
			SourcePriority: a.SourcePriority, Subtype: a.SubjectSubtype, FreshnessPolicy: a.FreshnessPolicy,
			TTLSeconds: a.TTLSeconds, StaleAfterEpochMS: a.StaleAfterEpochMS,
			Attributes: SanitizeAttributes(a.Attributes),
		}
		if v, ok := a.Attributes["require_client_prod_cosign"].(bool); ok && (v || a.CallerIsMSP && a.SourceBindingID == "") {
			cosign = v
		}
	}
	if len(sources) == 0 {
		a.Attributes = nil
		return a
	}
	ordered := make([]SourceContribution, 0, len(sources))
	for _, source := range sources {
		ordered = append(ordered, source)
	}
	slices.SortFunc(ordered, func(a, b SourceContribution) int {
		return cmp.Or(cmp.Compare(a.SourcePriority, b.SourcePriority), cmp.Compare(a.AssertionID, b.AssertionID))
	})
	if a.IsEdge() {
		a.Kind = "edge_upsert"
	} else {
		a.Kind = "node_upsert"
	}
	a.Attributes = make(map[string]any)
	a.SubjectSubtype = "GenericEntity"
	a.FreshnessPolicy = "connector_heartbeat_ttl"
	a.StaleAfterEpochMS = 0
	for _, src := range ordered {
		for k, v := range src.Attributes {
			a.Attributes[k] = v
		}
		if src.Subtype != "" && src.Subtype != "GenericEntity" {
			a.SubjectSubtype = src.Subtype
		}
		if src.FreshnessPolicy == "human_attested" {
			a.FreshnessPolicy = src.FreshnessPolicy
		}
		a.StaleAfterEpochMS = max(a.StaleAfterEpochMS, src.StaleAfterEpochMS)
		a.SourceConnector = src.SourceConnector
		a.SourceBindingID = src.SourceBindingID
		a.SourcePriority = src.SourcePriority
	}
	if cosign {
		a.Attributes["require_client_prod_cosign"] = true
	}
	a.TTLSeconds = max(1, int((a.StaleAfterEpochMS-a.Now.UnixMilli())/1000))
	return a
}

func (a Assertion) Node(sources map[string]SourceContribution) NodeSnapshot {
	cosign, _ := a.Attributes["require_client_prod_cosign"].(bool)
	return NodeSnapshot{
		TenantID: a.TenantID, SidURI: a.SubjectURI, SidLayer: a.SubjectLayer, Subtype: a.SubjectSubtype, DisplayName: strOrDefault(a.Attributes["display_name"], a.SubjectURI),
		Environment: strings.ToLower(strOrDefault(a.Attributes["environment"], "production")), BusinessCriticality: strings.ToLower(strOrDefault(a.Attributes["business_criticality"], "high")),
		RequireClientProdCosign: cosign, FreshnessPolicy: a.FreshnessPolicy, StaleAfterEpochMS: a.StaleAfterEpochMS,
		Active: !a.Retires(), MergedProperties: a.Attributes, ActiveSources: sources, UpdatedAt: a.Now,
	}
}

func (e *Engine) ApplyAssertion(a Assertion) error {
	_, err := e.ApplyAssertions([]Assertion{a})
	return err
}

func (e *Engine) ApplyAssertions(batch []Assertion) ([]AppliedAssertion, error) {
	records := make([]AppliedAssertion, len(batch))
	for i, a := range batch {
		if err := a.Prepare(); err != nil {
			return nil, fmt.Errorf("assertion[%d]: %w", i, err)
		}
		if a.IsEdge() && a.TenantID != a.ObjectTenantID && a.TenantID != e.rootInfraTenantID && a.ObjectTenantID != e.rootInfraTenantID {
			return nil, fmt.Errorf("%w: cross-tenant edges must connect to provider infrastructure", ErrInvalidAssertion)
		}
		records[i].Assertion = a
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	layers := make(map[string]string)
	for i := range records {
		a := &records[i].Assertion
		a.SubjectURI = e.resolveURI(a.TenantID, a.SubjectURI)
		if a.IsEdge() {
			a.ObjectURI = e.resolveURI(a.ObjectTenantID, a.ObjectURI)
			continue
		}
		key := nodeKey(a.TenantID, a.SubjectURI)
		layer := layers[key]
		if prev := e.nodes[key]; prev != nil && len(prev.ActiveSources) > 0 {
			layer = prev.SidLayer
		}
		if layer != "" && layer != a.SubjectLayer {
			return nil, fmt.Errorf("%w: cannot change the layer of an active SID", ErrInvalidAssertion)
		}
		layers[key] = a.SubjectLayer
	}
	e.applyCanonicalLocked(records)
	return records, nil
}

func (e *Engine) applyCanonicalLocked(records []AppliedAssertion) {
	for i := range records {
		record := &records[i]
		e.nextAssertionID++
		record.ID = e.nextAssertionID
		a := record.Assertion
		var sources map[string]SourceContribution
		var cosign bool
		if a.IsEdge() {
			sources = e.edgeSources[a.edgeKey()]
		} else if n := e.nodes[nodeKey(a.TenantID, a.SubjectURI)]; n != nil {
			sources = n.ActiveSources
			cosign = n.RequireClientProdCosign
		}
		if sources == nil {
			sources = make(map[string]SourceContribution)
		}
		merged := a.Merge(sources, record.ID, cosign)
		record.Projection = &merged
		record.Active = !merged.Retires()
		record.Subtype = merged.SubjectSubtype
		e.storeSnapshotLocked(merged, sources)
	}
}

// WithdrawBinding uses the canonical keys recorded at ingestion. Aliases
// may have changed between the last successful discovery and deletion.
func (e *Engine) WithdrawBinding(tenant, binding string) []AppliedAssertion {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().UTC()
	var records []AppliedAssertion
	add := func(a Assertion, src SourceContribution) {
		a.TenantID, a.SourceBindingID, a.SourceConnector = tenant, binding, src.SourceConnector
		a.Now, a.SourcePriority, a.Confidence = now, src.SourcePriority, 1
		a.setDefaults()
		records = append(records, AppliedAssertion{Assertion: a})
	}
	for key, edge := range e.edges {
		if source, ok := e.edgeSources[key][binding]; ok && edge.SubjectTenantID == tenant {
			add(Assertion{
				Kind: "edge_retire", SubjectURI: edge.SubjectURI, SubjectLayer: edge.SubjectLayer,
				Predicate: edge.Predicate, ObjectTenantID: edge.ObjectTenantID, ObjectURI: edge.ObjectURI, ObjectLayer: edge.ObjectLayer,
			}, source)
		}
	}
	for _, n := range e.nodes {
		if source, ok := n.ActiveSources[binding]; ok && n.TenantID == tenant {
			add(Assertion{Kind: "node_retire", SubjectURI: n.SidURI, SubjectLayer: n.SidLayer, SubjectSubtype: source.Subtype}, source)
		}
	}
	e.applyCanonicalLocked(records)
	return records
}

func (a Assertion) edgeKey() string {
	return strings.Join([]string{a.TenantID, a.SubjectURI, a.Predicate, a.ObjectTenantID, a.ObjectURI}, "|")
}

// RestoreSnapshot accepts only canonical, already compacted data. In particular
// an alias added later must not rename a stored node during failover.
func (e *Engine) RestoreSnapshot(a Assertion, sources map[string]SourceContribution) error {
	if err := a.Prepare(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, src := range sources {
		e.nextAssertionID = max(e.nextAssertionID, src.AssertionID)
	}
	e.storeSnapshotLocked(a, sources)
	return nil
}

func (e *Engine) storeSnapshotLocked(a Assertion, sources map[string]SourceContribution) {
	if !a.IsEdge() {
		n := a.Node(sources)
		e.nodes[nodeKey(a.TenantID, a.SubjectURI)] = &n
		return
	}
	// Store edges independently. Traversal can use them once both endpoints
	// have active assertions, regardless of ingestion or restore order.
	ek := a.edgeKey()
	e.edgeSources[ek] = sources
	e.edges[ek] = &EdgeSnapshot{
		SubjectTenantID: a.TenantID, SubjectURI: a.SubjectURI, SubjectLayer: a.SubjectLayer, Predicate: a.Predicate,
		ObjectTenantID: a.ObjectTenantID, ObjectURI: a.ObjectURI, ObjectLayer: a.ObjectLayer,
		HighestSource: a.SourceConnector, FreshnessPolicy: a.FreshnessPolicy,
		StaleAfterEpochMS: a.StaleAfterEpochMS, Active: !a.Retires(),
	}
}

// BeforeID is exclusive. Limit includes the extra row used to detect another page.
type HistoryWindow struct {
	SubjectURI    string
	BeforeID      int64
	Offset, Limit int
	IncludeTotal  bool
}

// A subsequent page must still resolve to the same canonical subject.
func (w HistoryWindow) CheckSubject(uri string) error {
	if w.SubjectURI != "" && w.SubjectURI != uri {
		return fmt.Errorf("%w: history cursor belongs to a different subject. Restart from the first page", ErrInvalidAssertion)
	}
	return nil
}
