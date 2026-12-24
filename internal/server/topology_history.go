package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sort"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type historyCursor struct {
	Tenant  string `json:"tenant"`
	Subject string `json:"subject"`
	Before  int64  `json:"before"`
}

func historyWindow(tenant string, page *v1.PageRequest) (graph.HistoryWindow, error) {
	w := graph.HistoryWindow{BeforeID: math.MaxInt64, Offset: int(page.GetOffset()), Limit: int(page.GetPageSize()), IncludeTotal: page.GetIncludeTotalCount()}
	if w.Offset < 0 || w.Limit < 0 {
		return w, connect.NewError(connect.CodeInvalidArgument, errors.New("page size and offset must be non-negative"))
	}
	if w.Limit == 0 {
		w.Limit = 100
	}
	w.Limit = min(w.Limit, 500) + 1
	if token := page.GetPageToken(); token != "" {
		data, err := base64.RawURLEncoding.DecodeString(token)
		var c historyCursor
		if err != nil || json.Unmarshal(data, &c) != nil || c.Tenant != tenant || c.Subject == "" || c.Before <= 0 || w.Offset != 0 {
			return w, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid assertion page token or offset"))
		}
		w.BeforeID, w.SubjectURI = c.Before, c.Subject
	}
	return w, nil
}

func (s *State) memoryHistory(tenant, uri string, w graph.HistoryWindow) ([]graph.AppliedAssertion, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := s.Graph.ResolveAliases(tenant, []string{uri})[0]
	if err := w.CheckSubject(key); err != nil {
		return nil, 0, err
	}
	history := s.provenanceLog[tenant+"|"+key]
	// Exclude later inserts so concurrent discoveries cannot shift the next page.
	end := sort.Search(len(history), func(i int) bool { return history[i].ID >= w.BeforeID })
	end = max(0, end-w.Offset)
	page := slices.Clone(history[max(0, end-w.Limit):end])
	slices.Reverse(page)
	// The SQL foreign key clears a deleted binding while retaining its connector type.
	for i := range page {
		if b := page[i].SourceBindingID; b != "" && s.connectors[b] == nil {
			page[i].SourceBindingID = ""
		}
	}
	if w.IncludeTotal {
		return page, int64(len(history)), nil
	}
	return page, 0, nil
}

func (s *ControlPlaneServer) ListNodeAssertions(ctx context.Context, req *connect.Request[v1.ListNodeAssertionsRequest]) (*connect.Response[v1.ListNodeAssertionsResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	uri := strings.TrimSpace(req.Msg.SubjectUri)
	if uri == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("subject URI is required"))
	}
	w, err := historyWindow(scope.tenant, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	var records []graph.AppliedAssertion
	var total int64
	if s.State.PGStore != nil {
		records, total, err = s.State.PGStore.ListNodeAssertions(ctx, scope.session, scope.tenant, uri, w)
	} else {
		records, total, err = s.State.memoryHistory(scope.tenant, uri, w)
	}
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	out := &v1.ListNodeAssertionsResponse{Page: &v1.PageResponse{TotalCount: total}}
	if len(records) == w.Limit {
		records = records[:len(records)-1]
		last := records[len(records)-1]
		data, err := json.Marshal(historyCursor{Tenant: scope.tenant, Subject: last.SubjectURI, Before: last.ID})
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		out.Page.NextPageToken = base64.RawURLEncoding.EncodeToString(data)
	}
	for _, r := range records {
		attrs, err := json.Marshal(graph.SanitizeAttributes(r.Attributes))
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		rec := &v1.AssertionProvenanceRecord{AssertionId: r.ID, AssertionKind: assertionKinds[r.Kind], SourceConnector: r.SourceConnector,
			SourcePriority: int32(r.SourcePriority), SourceBindingId: r.SourceBindingID, Confidence: r.Confidence,
			FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_CONNECTOR_HEARTBEAT_TTL, TtlSeconds: int32(r.TTLSeconds),
			AttributesJson: string(attrs), ValidFrom: timestamppb.New(r.ValidFrom), RecordedAt: timestamppb.New(r.Now)}
		if r.FreshnessPolicy == "human_attested" {
			rec.FreshnessPolicy = v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED
		}
		if r.ValidTo != nil {
			rec.ValidTo = timestamppb.New(*r.ValidTo)
		}
		out.Assertions = append(out.Assertions, rec)
	}
	return connect.NewResponse(out), nil
}
