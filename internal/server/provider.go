package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) GetProvider(ctx context.Context, req *connect.Request[v1.GetProviderRequest]) (*connect.Response[v1.GetProviderResponse], error) {
	if _, err := s.State.AuthenticateRequest(ctx, req.Header()); err != nil {
		return nil, err
	}
	if _, err := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency); err != nil {
		return nil, err
	}
	prov, err := s.State.ProviderMetadata(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.GetProviderResponse{
		Provider: prov,
	}), nil
}

// The role is an upper bound in both modes. A live provider grant is also
// required when the control plane is configured to use SpiceDB.
func (s *State) checkProviderPermission(ctx context.Context, caller CallerPrincipal, permission string) error {
	if !caller.IsMSP() || permission != "global_triage" && caller.Role != "msp_lead" {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("%s cannot perform provider operation %s", caller.Role, permission))
	}
	if s.Drivers.Authz != drivers.AuthzSpiceDB {
		return nil
	}
	if s.Authz == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
	}
	provider, _ := s.ProviderIDs()
	allowed, zed, err := s.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeProviderOrg,
		ResourceID:   provider,
		Permission:   permission,
		SubjectType:  authz.TypeUser,
		SubjectID:    caller.SubjectID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          time.Now().UTC(),
	})
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, err)
	}
	s.RecordZedToken(zed)
	if !allowed {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("provider_org#%s permission required", permission))
	}
	return nil
}

func (s *ControlPlaneServer) UpdateProvider(ctx context.Context, req *connect.Request[v1.UpdateProviderRequest]) (*connect.Response[v1.UpdateProviderResponse], error) {
	state := s.State
	caller, err := state.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if err := state.checkProviderPermission(ctx, caller, "administer_platform"); err != nil {
		return nil, err
	}
	provider, root := state.ProviderIDs()
	msg := req.Msg
	name := strings.TrimSpace(msg.DisplayName)
	if !strings.EqualFold(strings.TrimSpace(msg.ProviderId), provider) || name == "" || strings.ContainsRune(name, 0) || msg.ExpectedVersion <= 0 || strings.TrimSpace(msg.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("supply the configured provider ID, a display name, a positive expected version and an idempotency key"))
	}
	return runIdempotent(ctx, state, caller, root, openmspv1connect.PartyServiceUpdateProviderProcedure, msg.IdempotencyKey, msg, func(ctx context.Context) (*v1.UpdateProviderResponse, error) {
		sess := sessionFromAuthMap(caller, map[string]bool{root: true}, provider, root)
		var next *v1.Provider
		if state.PGStore != nil {
			updated, err := state.PGStore.RenameProvider(ctx, sess, name, msg.ExpectedVersion)
			if err != nil {
				return nil, err
			}
			next = updated
		} else {
			state.mu.Lock()
			defer state.mu.Unlock()
			if state.provider.GetVersion() != msg.ExpectedVersion {
				return nil, postgres.ErrVersionConflict
			}
			next = proto.CloneOf(state.provider)
			next.DisplayName = name
			next.Version++
			next.UpdatedAt = timestamppb.Now()
		}
		seal, err := state.AppendAuditContext(ctx, sess, root, caller, "provider.renamed", "openmsp://provider/"+provider, map[string]any{"version": next.Version, "display_name": name})
		if err != nil {
			return nil, err
		}
		if state.PGStore == nil {
			state.provider = proto.CloneOf(next)
		}
		return &v1.UpdateProviderResponse{Provider: next, AuditSeal: seal}, nil
	})
}
