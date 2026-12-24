package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type topologyScope struct {
	tenant  string
	caller  CallerPrincipal
	session postgres.SessionContext
}

func (s *State) topologyScope(ctx context.Context, h http.Header, tenant string, write bool) (topologyScope, error) {
	caller, err := s.AuthenticateRequest(ctx, h)
	if err != nil {
		return topologyScope{}, err
	}
	tenant = s.ResolveTenantIDContext(ctx, tenant)
	scope := topologyScope{tenant: tenant, caller: caller}
	permission := PermReadOperational
	target := ""
	if write {
		permission = PermManageWorkItemOps
		target = tenant
	}
	token := ExtractMinZedToken(h)
	if err := s.CheckPermissionContext(ctx, caller, tenant, permission, write, token); err != nil {
		return topologyScope{}, err
	}
	if s.PGStore != nil {
		scope.session, err = s.SessionForCallerContext(ctx, caller, permission, target, write, token)
	}
	return scope, err
}

func (s *ControlPlaneServer) UpsertEntityAliases(ctx context.Context, req *connect.Request[v1.UpsertEntityAliasesRequest]) (*connect.Response[v1.UpsertEntityAliasesResponse], error) {
	scope, err := s.State.topologyScope(ctx, req.Header(), req.Msg.TenantId, true)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Msg.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency key is required"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.TopologyServiceUpsertEntityAliasesProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertEntityAliasesResponse, error) {
		edits := make([]graph.Alias, len(req.Msg.Aliases))
		for i, a := range req.Msg.Aliases {
			edits[i] = graph.Alias{URI: a.GetAliasUri(), CanonicalURI: a.GetCanonicalSidUri(), Source: a.GetSourceConnector(), Revision: a.GetRevision()}
		}
		var err error
		if s.State.PGStore != nil {
			err = s.State.PGStore.SaveAliases(ctx, scope.session, scope.tenant, edits)
		} else {
			s.State.mu.Lock()
			err = s.State.Graph.SaveAliases(scope.tenant, edits)
			s.State.mu.Unlock()
		}
		if err != nil {
			return nil, err
		}
		if _, err := s.State.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, "topology.aliases_saved", "openmsp://topology/"+scope.tenant+"/aliases", map[string]any{"aliases": edits}); err != nil {
			return nil, err
		}
		return &v1.UpsertEntityAliasesResponse{UpsertedCount: int32(len(edits))}, nil
	})
}

func (s *ControlPlaneServer) ListEntityAliases(ctx context.Context, req *connect.Request[v1.ListEntityAliasesRequest]) (*connect.Response[v1.ListEntityAliasesResponse], error) {
	scope, err := s.State.topologyScope(ctx, req.Header(), req.Msg.TenantId, false)
	if err != nil {
		return nil, err
	}
	canonical := strings.TrimSpace(req.Msg.CanonicalSidUri)
	var records []graph.Alias
	if s.State.PGStore != nil {
		records, err = s.State.PGStore.ListAliases(ctx, scope.session, scope.tenant, canonical)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		records = s.State.Graph.ListAliases(scope.tenant, canonical)
	}
	page, info, err := paginateSlice(records, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	res := &v1.ListEntityAliasesResponse{Page: info}
	for _, a := range page {
		res.Aliases = append(res.Aliases, &v1.EntityAlias{AliasUri: a.URI, CanonicalSidUri: a.CanonicalURI, SourceConnector: a.Source, Revision: a.Revision, UpdatedAt: timestamppb.New(a.UpdatedAt)})
	}
	return connect.NewResponse(res), nil
}

func (s *ControlPlaneServer) DeleteEntityAlias(ctx context.Context, req *connect.Request[v1.DeleteEntityAliasRequest]) (*connect.Response[v1.DeleteEntityAliasResponse], error) {
	scope, err := s.State.topologyScope(ctx, req.Header(), req.Msg.TenantId, true)
	if err != nil {
		return nil, err
	}
	uri := strings.TrimSpace(req.Msg.AliasUri)
	revision := req.Msg.ExpectedRevision
	if uri == "" || !id.IsUUID(revision) || strings.TrimSpace(req.Msg.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("alias URI, expected revision and idempotency key are required"))
	}
	return runIdempotent(ctx, s.State, scope.caller, scope.tenant, openmspv1connect.TopologyServiceDeleteEntityAliasProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.DeleteEntityAliasResponse, error) {
		var err error
		if s.State.PGStore != nil {
			err = s.State.PGStore.DeleteAlias(ctx, scope.session, scope.tenant, uri, revision)
		} else {
			s.State.mu.Lock()
			err = s.State.Graph.DeleteAlias(scope.tenant, uri, revision)
			s.State.mu.Unlock()
		}
		if err != nil {
			return nil, err
		}
		seal, err := s.State.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, "topology.alias_deleted", "openmsp://topology/"+scope.tenant+"/aliases", map[string]any{"alias_uri": uri, "revision": revision})
		if err != nil {
			return nil, err
		}
		return &v1.DeleteEntityAliasResponse{AuditSeal: seal}, nil
	})
}
