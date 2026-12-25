package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *State) scimAdminScope(ctx context.Context, h http.Header, tenant string, write bool) (tenantScope, error) {
	scope, err := s.tenantScope(ctx, h, tenant, PermManageTenantAdmin, write)
	if err != nil {
		return tenantScope{}, err
	}
	if !scope.caller.IsMSP() && scope.caller.Role != "client_admin" {
		return tenantScope{}, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant administrators may manage SCIM"))
	}
	return scope, nil
}

func (s *State) scimCommandScope(ctx context.Context, h http.Header, tenant, key string) (tenantScope, error) {
	if strings.TrimSpace(key) == "" {
		return tenantScope{}, connect.NewError(connect.CodeInvalidArgument, errors.New("SCIM commands require an idempotency key"))
	}
	return s.scimAdminScope(ctx, h, tenant, true)
}

func mintSCIMPlaintextToken(tenantID string) (plaintext string, prefix string, shaHex string, err error) {
	secretBytes := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, secretBytes); err != nil {
		return "", "", "", err
	}
	secretHex := hex.EncodeToString(secretBytes)
	plaintext = fmt.Sprintf("omsp_scim_%s_%s", strings.ToLower(strings.TrimSpace(tenantID)), secretHex)
	sum := sha256.Sum256([]byte(plaintext))
	shaHex = hex.EncodeToString(sum[:])
	prefix = fmt.Sprintf("omsp_scim_%s_%s...", tenantID[:8], secretHex[:6])
	return plaintext, prefix, shaHex, nil
}

func parseSCIMPlaintextToken(rawBearer string) (tenantID string, shaHex string, ok bool) {
	trimmed := strings.TrimSpace(rawBearer)
	const hdr = "omsp_scim_"
	if !strings.HasPrefix(trimmed, hdr) {
		return "", "", false
	}
	rest := strings.TrimPrefix(trimmed, hdr)
	if len(rest) != 36+1+48 || rest[36] != '_' {
		return "", "", false
	}
	tid := rest[:36]
	secretPart := rest[37:]
	if _, err := hex.DecodeString(secretPart); !id.IsUUID(tid) || err != nil {
		return "", "", false
	}
	sum := sha256.Sum256([]byte(trimmed))
	return strings.ToLower(tid), hex.EncodeToString(sum[:]), true
}

func (s *ControlPlaneServer) CreateScimToken(ctx context.Context, req *connect.Request[v1.CreateScimTokenRequest]) (*connect.Response[v1.CreateScimTokenResponse], error) {
	m := req.Msg
	scope, err := s.State.scimCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if m.TtlSeconds < 0 || m.TtlSeconds > math.MaxInt64/int64(time.Second) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("ttl_seconds must fit a nonnegative duration"))
	}
	desc := strings.TrimSpace(m.Description)
	if desc == "" {
		desc = "SCIM provisioning token"
	}
	tenant, caller := scope.tenant, scope.caller
	var bearer string
	reply, err := runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.PartyServiceCreateScimTokenProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.CreateScimTokenResponse, error) {
		secret, prefix, digest, err := mintSCIMPlaintextToken(tenant)
		if err != nil {
			return nil, err
		}
		bearer = secret
		now := time.Now().UTC()
		token := &v1.ScimToken{Id: id.NewV7(), TenantId: tenant, Description: desc, TokenPrefix: prefix, CreatedByPseudonymId: caller.SubjectID, CreatedAt: timestamppb.New(now)}
		if m.TtlSeconds > 0 {
			token.ExpiresAt = timestamppb.New(now.Add(time.Duration(m.TtlSeconds) * time.Second))
		}
		const action = "scim.token_created"
		target := "openmsp://scim_token/" + token.Id
		fields := map[string]any{"ttl_seconds": m.TtlSeconds}
		var seal *v1.AuditSeal
		if db := s.State.PGStore; db != nil {
			if err := db.InsertScimToken(ctx, scope.session, token, digest); err != nil {
				return nil, err
			}
			seal, err = s.State.AppendAuditContext(ctx, scope.session, tenant, caller, action, target, fields)
			if err != nil {
				return nil, err
			}
		} else {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			if err := s.State.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			record := &memScimTokenRecord{Meta: token, TokenSHA256: digest}
			s.State.scimTokens[tenant] = append([]*memScimTokenRecord{record}, s.State.scimTokens[tenant]...)
			seal = s.State.appendAuditLocked(tenant, caller, action, target, fields)
		}
		return &v1.CreateScimTokenResponse{TokenId: token.Id, AuditSeal: seal}, nil
	})
	if err != nil {
		return nil, err
	}
	// The ledger has already serialized the receipt. A replay skips issuance and
	// can identify the credential to revoke without retrieving the secret.
	reply.Msg.PlaintextBearerToken = bearer
	reply.Header().Set("Cache-Control", "no-store")
	return reply, nil
}

func (s *ControlPlaneServer) ListScimTokens(ctx context.Context, req *connect.Request[v1.ListScimTokensRequest]) (*connect.Response[v1.ListScimTokensResponse], error) {
	scope, err := s.State.scimAdminScope(ctx, req.Header(), req.Msg.TenantId, false)
	if err != nil {
		return nil, err
	}
	var tokens []*v1.ScimToken
	if db := s.State.PGStore; db != nil {
		tokens, err = db.ListScimTokens(ctx, scope.session, scope.tenant)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		for _, r := range s.State.scimTokens[scope.tenant] {
			tokens = append(tokens, proto.Clone(r.Meta).(*v1.ScimToken))
		}
	}
	return connect.NewResponse(&v1.ListScimTokensResponse{Tokens: tokens}), nil
}

func (s *ControlPlaneServer) RevokeScimToken(ctx context.Context, req *connect.Request[v1.RevokeScimTokenRequest]) (*connect.Response[v1.RevokeScimTokenResponse], error) {
	m := req.Msg
	scope, err := s.State.scimCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tokenID := strings.ToLower(strings.TrimSpace(m.TokenId))
	if !id.IsUUID(tokenID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid SCIM token ID is required"))
	}
	tenant, caller := scope.tenant, scope.caller
	return runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.PartyServiceRevokeScimTokenProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.RevokeScimTokenResponse, error) {
		const action = "scim.token_revoked"
		target := "openmsp://scim_token/" + tokenID
		fields := map[string]any{"token_id": tokenID}
		if db := s.State.PGStore; db != nil {
			if err := db.RevokeScimToken(ctx, scope.session, tenant, tokenID); err != nil {
				return nil, err
			}
			seal, err := s.State.AppendAuditContext(ctx, scope.session, tenant, caller, action, target, fields)
			if err != nil {
				return nil, err
			}
			return &v1.RevokeScimTokenResponse{AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		for _, rec := range s.State.scimTokens[tenant] {
			if rec.Meta.Id == tokenID {
				if rec.Meta.RevokedAt == nil {
					rec.Meta.RevokedAt = timestamppb.Now()
				}
				seal := s.State.appendAuditLocked(tenant, caller, action, target, fields)
				return &v1.RevokeScimTokenResponse{AuditSeal: seal}, nil
			}
		}
		return nil, connect.NewError(connect.CodeNotFound, errors.New("SCIM token not found"))
	})
}

func (s *ControlPlaneServer) authenticateSCIMRequest(ctx context.Context, r *http.Request) (tenantID string, tokenID string, err error) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) < 8 || !strings.EqualFold(authHdr[:7], "Bearer ") {
		return "", "", errors.New("missing Bearer SCIM token")
	}
	rawTok := strings.TrimSpace(authHdr[7:])
	tid, shaHex, ok := parseSCIMPlaintextToken(rawTok)
	if !ok {
		return "", "", errors.New("malformed SCIM bearer token")
	}
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		tok, vErr := s.State.PGStore.VerifyAndTouchScimToken(ctx, provID, tid, shaHex)
		if vErr != nil || tok == "" {
			return "", "", errors.New("invalid, expired, or revoked SCIM bearer token")
		}
		return tid, tok, nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	now := time.Now().UTC()
	t, exists := s.State.tenants[tid]
	if !exists || t == nil || t.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		return "", "", errors.New("tenant is not active")
	}
	for _, rec := range s.State.scimTokens[tid] {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(rec.TokenSHA256)), []byte(shaHex)) == 1 {
			if rec.Meta.RevokedAt != nil {
				return "", "", errors.New("SCIM token has been revoked")
			}
			if rec.Meta.ExpiresAt != nil && !now.Before(rec.Meta.ExpiresAt.AsTime().UTC()) {
				return "", "", errors.New("SCIM token has expired")
			}
			rec.Meta.LastUsedAt = timestamppb.New(now)
			return tid, rec.Meta.Id, nil
		}
	}
	return "", "", errors.New("invalid SCIM bearer token")
}
