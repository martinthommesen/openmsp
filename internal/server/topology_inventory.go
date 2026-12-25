package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A URI identifies a position even if the underlying record is withdrawn.
// Bind that position to the exact list on which the operator started.
type inventoryKey struct {
	List   string `json:"list"`
	Tenant string `json:"tenant"`
	Layer  string `json:"layer"`
	Filter string `json:"filter"`
}

type inventoryCursor struct {
	inventoryKey
	After string `json:"after"`
}

func (key inventoryKey) window(page *v1.PageRequest) (graph.URIWindow, error) {
	offset, limit, err := cursorBounds(page)
	if err != nil {
		return graph.URIWindow{}, connect.NewError(connect.CodeInvalidArgument, err)
	}
	w := graph.URIWindow{Offset: offset, Limit: limit, IncludeTotal: page.GetIncludeTotalCount()}
	if token := page.GetPageToken(); token != "" {
		data, err := base64.RawURLEncoding.Strict().DecodeString(token)
		var c inventoryCursor
		if err != nil || json.Unmarshal(data, &c) != nil || c.inventoryKey != key || c.After == "" || strings.ContainsAny(c.After, "|\x00") {
			return graph.URIWindow{}, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid inventory token for this tenant or filter"))
		}
		w.After = c.After
	}
	return w, nil
}

func inventoryPage[T any](rows []T, total int64, w graph.URIWindow, key inventoryKey, uri func(T) string) ([]T, *v1.PageResponse, error) {
	info := &v1.PageResponse{TotalCount: total}
	if len(rows) == w.Limit {
		rows = rows[:len(rows)-1]
		data, err := json.Marshal(inventoryCursor{key, uri(rows[len(rows)-1])})
		if err != nil {
			return nil, nil, connect.NewError(connect.CodeInternal, err)
		}
		info.NextPageToken = base64.RawURLEncoding.EncodeToString(data)
	}
	return rows, info, nil
}

func (s *ControlPlaneServer) ListNodes(ctx context.Context, req *connect.Request[v1.ListNodesRequest]) (*connect.Response[v1.ListNodesResponse], error) {
	scope, err := s.State.topologyRead(ctx, req.Header(), req.Msg.TenantId, req.Msg.Consistency)
	if err != nil {
		return nil, err
	}
	layer := sidLayerToString(req.Msg.SidLayer)
	if req.Msg.SidLayer != 0 && layer == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported SID layer"))
	}
	now := time.Now().UTC()
	provider, _ := s.State.ProviderIDs()
	sess := sessionFromAuthMap(scope.caller, map[string]bool{scope.tenant: true}, provider, "")
	key := inventoryKey{List: "nodes", Tenant: scope.tenant, Layer: layer, Filter: strings.TrimSpace(req.Msg.Subtype)}
	window, err := key.window(req.Msg.Page)
	if err != nil {
		return nil, err
	}
	snaps, total, err := s.State.inventoryNodes(ctx, sess, graph.NodeFilter{Layer: layer, Subtype: key.Filter, Page: window})
	if err != nil {
		return nil, err
	}
	snaps, pageResp, err := inventoryPage(snaps, total, window, key, func(n graph.NodeSnapshot) string { return n.SidURI })
	if err != nil {
		return nil, err
	}

	out := make([]*v1.SidGraphNode, 0, len(snaps))
	for _, n := range snaps {
		out = append(out, nodeSnapToProto(n, now))
	}
	return connect.NewResponse(&v1.ListNodesResponse{
		Nodes:       out,
		Page:        pageResp,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ListEntityAliases(ctx context.Context, req *connect.Request[v1.ListEntityAliasesRequest]) (*connect.Response[v1.ListEntityAliasesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	canonical := strings.TrimSpace(req.Msg.CanonicalSidUri)
	key := inventoryKey{List: "aliases", Tenant: scope.tenant, Filter: canonical}
	window, err := key.window(req.Msg.Page)
	if err != nil {
		return nil, err
	}
	var total int64
	var records []graph.Alias
	if s.State.PGStore != nil {
		records, total, err = s.State.PGStore.ListAliases(ctx, scope.session, scope.tenant, canonical, window)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		records, total = s.State.Graph.ListAliases(scope.tenant, canonical, window)
	}
	page, info, err := inventoryPage(records, total, window, key, func(a graph.Alias) string { return a.URI })
	if err != nil {
		return nil, err
	}
	res := &v1.ListEntityAliasesResponse{Page: info}
	for _, a := range page {
		res.Aliases = append(res.Aliases, &v1.EntityAlias{AliasUri: a.URI, CanonicalSidUri: a.CanonicalURI, SourceConnector: a.Source, Revision: a.Revision, UpdatedAt: timestamppb.New(a.UpdatedAt)})
	}
	return connect.NewResponse(res), nil
}
