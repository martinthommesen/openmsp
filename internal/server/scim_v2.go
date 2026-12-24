package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	scimMediaType      = "application/scim+json; charset=utf-8"
	maxSCIMBodyLen     = 1 << 20 // 1 MiB
	maxSCIMPageResults = 200
	oidcClientCacheTTL = 30 * time.Second
)

var allowedSCIMGroupRelations = map[string]bool{
	"client_admin":            true,
	"client_operator":         true,
	"client_approver":         true,
	"client_requester":        true,
	"client_lockbox_approver": true,
}

var teamSlugSanitizeRe = regexp.MustCompile(`[^a-z0-9-]+`)

func slugifySCIMGroupName(displayName, fallbackID string) string {
	lower := strings.ToLower(strings.TrimSpace(displayName))
	lower = strings.ReplaceAll(lower, "_", "-")
	lower = strings.ReplaceAll(lower, " ", "-")
	lower = teamSlugSanitizeRe.ReplaceAllString(lower, "-")
	lower = strings.Trim(lower, "-")
	if len(lower) < 3 {
		short := strings.ReplaceAll(fallbackID, "-", "")
		if len(short) > 12 {
			short = short[:12]
		}
		lower = "scim-grp-" + strings.ToLower(short)
	}
	if len(lower) > 56 {
		lower = strings.Trim(lower[:56], "-")
	}
	return lower
}

type memScimTokenRecord struct {
	Meta        *v1.ScimToken
	TokenSHA256 string
}

// ResolveOIDCWebClientID returns explicit `OPENMSP_OIDC_CLIENT_ID` when configured,
// otherwise resolving `providers.oidc_web_client_id` (falling back to `"openmsp-web"`)
// behind a 30-second TTL cache with singleflight request coalescing (`M5-P2-01`).
func (s *State) ResolveOIDCWebClientID(ctx context.Context) string {
	if s == nil {
		return "openmsp-web"
	}
	if explicit := strings.TrimSpace(s.Config.OIDCClientID); explicit != "" {
		if s.TokenAuth != nil {
			s.TokenAuth.SetAdditionalAudiences(explicit)
		}
		return explicit
	}

	now := time.Now().UTC()
	for {
		s.oidcClientCacheMu.Lock()
		if !s.oidcClientCachedAt.IsZero() && now.Sub(s.oidcClientCachedAt) < oidcClientCacheTTL && s.oidcClientCachedID != "" {
			cached := s.oidcClientCachedID
			s.oidcClientCacheMu.Unlock()
			return cached
		}
		if s.oidcClientInFlight != nil {
			waitCh := s.oidcClientInFlight
			s.oidcClientCacheMu.Unlock()
			select {
			case <-waitCh:
				now = time.Now().UTC()
				continue
			case <-ctx.Done():
				return "openmsp-web"
			}
		}
		waitCh := make(chan struct{})
		s.oidcClientInFlight = waitCh
		s.oidcClientCacheMu.Unlock()

		resolved := ""
		projectID := ""
		if s.PGStore != nil {
			qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			prov, err := s.PGStore.GetRootProvider(qCtx)
			cancel()
			if err == nil && prov != nil {
				resolved = strings.TrimSpace(prov.OidcWebClientId)
				projectID = strings.TrimSpace(prov.ZitadelProjectId)
				s.mu.Lock()
				if s.provider != nil {
					s.provider.OidcWebClientId = resolved
					if projectID != "" {
						s.provider.ZitadelProjectId = projectID
					}
				}
				s.mu.Unlock()
			}
		} else {
			s.mu.RLock()
			if s.provider != nil {
				resolved = strings.TrimSpace(s.provider.OidcWebClientId)
				projectID = strings.TrimSpace(s.provider.ZitadelProjectId)
			}
			s.mu.RUnlock()
		}
		if s.TokenAuth != nil {
			s.TokenAuth.SetAdditionalAudiences(resolved, projectID)
		}
		if resolved == "" {
			resolved = "openmsp-web"
		}

		s.oidcClientCacheMu.Lock()
		s.oidcClientCachedID = resolved
		s.oidcClientCachedAt = time.Now().UTC()
		s.oidcClientInFlight = nil
		close(waitCh)
		s.oidcClientCacheMu.Unlock()
		return resolved
	}
}

func (s *State) SetProviderOIDCMetadata(oidcWebClientID, zitadelProjectID string) {
	if s == nil {
		return
	}
	cleanClient := strings.TrimSpace(oidcWebClientID)
	cleanProj := strings.TrimSpace(zitadelProjectID)
	s.mu.Lock()
	if s.provider != nil {
		s.provider.OidcWebClientId = cleanClient
		s.provider.ZitadelProjectId = cleanProj
	}
	s.mu.Unlock()
	if s.TokenAuth != nil {
		s.TokenAuth.SetAdditionalAudiences(cleanClient, cleanProj)
	}
	eff := cleanClient
	if eff == "" {
		eff = "openmsp-web"
	}
	s.oidcClientCacheMu.Lock()
	s.oidcClientCachedID = eff
	s.oidcClientCachedAt = time.Now().UTC()
	s.oidcClientCacheMu.Unlock()
}

// =============================================================================
// 1. ConnectRPC `PartyService` SCIM Token & Group-Role Mapping Management
// =============================================================================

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
	if len(rest) < 36+1+32 || rest[36] != '_' {
		return "", "", false
	}
	tid := rest[:36]
	secretPart := rest[37:]
	if !id.IsUUID(tid) || len(secretPart) < 32 {
		return "", "", false
	}
	sum := sha256.Sum256([]byte(trimmed))
	return strings.ToLower(tid), hex.EncodeToString(sum[:]), true
}

func (s *ControlPlaneServer) CreateScimToken(ctx context.Context, req *connect.Request[v1.CreateScimTokenRequest]) (*connect.Response[v1.CreateScimTokenResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may issue SCIM 2.0 tokens"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	desc := strings.TrimSpace(req.Msg.Description)
	if desc == "" {
		desc = "SCIM 2.0 Provisioning Token"
	}
	if req.Msg.TtlSeconds < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("ttl_seconds cannot be negative"))
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceCreateScimTokenProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.CreateScimTokenResponse, error) {
		plaintext, prefix, shaHex, mErr := mintSCIMPlaintextToken(tenantID)
		if mErr != nil {
			return nil, connect.NewError(connect.CodeInternal, mErr)
		}
		now := time.Now().UTC()
		tok := &v1.ScimToken{
			Id:                   id.NewV7(),
			TenantId:             tenantID,
			Description:          desc,
			TokenPrefix:          prefix,
			CreatedByPseudonymId: caller.SubjectID,
			CreatedAt:            timestamppb.New(now),
		}
		if req.Msg.TtlSeconds > 0 {
			tok.ExpiresAt = timestamppb.New(now.Add(time.Duration(req.Msg.TtlSeconds) * time.Second))
		}

		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			saved, iErr := s.State.PGStore.InsertScimToken(ctx, sess, tok, shaHex)
			if iErr != nil {
				return nil, connect.NewError(connect.CodeInternal, iErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "scim.token_created", "openmsp://scim_token/"+saved.Id, map[string]any{"description": desc, "prefix": prefix})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.CreateScimTokenResponse{
				Token:                saved,
				PlaintextBearerToken: plaintext,
				AuditSeal:            seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		s.State.scimTokens[tenantID] = append(s.State.scimTokens[tenantID], &memScimTokenRecord{
			Meta:        proto.Clone(tok).(*v1.ScimToken),
			TokenSHA256: shaHex,
		})
		seal := s.State.appendAuditLocked(tenantID, caller, "scim.token_created", "openmsp://scim_token/"+tok.Id, map[string]any{"description": desc, "prefix": prefix})
		return &v1.CreateScimTokenResponse{
			Token:                proto.Clone(tok).(*v1.ScimToken),
			PlaintextBearerToken: plaintext,
			AuditSeal:            seal,
		}, nil
	})
}

func (s *ControlPlaneServer) ListScimTokens(ctx context.Context, req *connect.Request[v1.ListScimTokensRequest]) (*connect.Response[v1.ListScimTokensResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may list SCIM 2.0 tokens"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, "", false)
		if sErr != nil {
			return nil, sErr
		}
		list, lErr := s.State.PGStore.ListScimTokens(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListScimTokensResponse{Tokens: list}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.ScimToken
	for _, r := range s.State.scimTokens[tenantID] {
		out = append(out, proto.Clone(r.Meta).(*v1.ScimToken))
	}
	return connect.NewResponse(&v1.ListScimTokensResponse{Tokens: out}), nil
}

func (s *ControlPlaneServer) RevokeScimToken(ctx context.Context, req *connect.Request[v1.RevokeScimTokenRequest]) (*connect.Response[v1.RevokeScimTokenResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may revoke SCIM 2.0 tokens"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if rErr := s.State.PGStore.RevokeScimToken(ctx, sess, tenantID, req.Msg.TokenId); rErr != nil {
			if errors.Is(rErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("SCIM token not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, rErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "scim.token_revoked", "openmsp://scim_token/"+req.Msg.TokenId, map[string]any{"token_id": req.Msg.TokenId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.RevokeScimTokenResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	found := false
	now := timestamppb.Now()
	for _, rec := range s.State.scimTokens[tenantID] {
		if rec.Meta.Id == req.Msg.TokenId {
			found = true
			if rec.Meta.RevokedAt == nil {
				rec.Meta.RevokedAt = now
			}
			break
		}
	}
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("SCIM token not found"))
	}
	seal := s.State.appendAuditLocked(tenantID, caller, "scim.token_revoked", "openmsp://scim_token/"+req.Msg.TokenId, map[string]any{"token_id": req.Msg.TokenId})
	return connect.NewResponse(&v1.RevokeScimTokenResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertScimGroupRoleMapping(ctx context.Context, req *connect.Request[v1.UpsertScimGroupRoleMappingRequest]) (*connect.Response[v1.UpsertScimGroupRoleMappingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may configure SCIM group role mappings"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	grpKey := strings.TrimSpace(req.Msg.ScimGroupKey)
	rel := strings.TrimSpace(req.Msg.SpicedbRelation)
	if grpKey == "" || !allowedSCIMGroupRelations[rel] {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("scim_group_key is required and spicedb_relation must be one of client_admin, client_operator, client_approver, client_requester, client_lockbox_approver"))
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpsertScimGroupRoleMappingProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertScimGroupRoleMappingResponse, error) {
		now := timestamppb.Now()
		m := &v1.ScimGroupRoleMapping{
			Id:              id.NewV7(),
			TenantId:        tenantID,
			ScimGroupKey:    grpKey,
			SpicedbRelation: rel,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			saved, uErr := s.State.PGStore.UpsertScimGroupRoleMapping(ctx, sess, m)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			if rErr := s.reconcileTenantSCIMGroupRoleTuples(ctx, sess, tenantID); rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, rErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "scim.group_mapping_upserted", "openmsp://scim_mapping/"+saved.Id, map[string]any{"scim_group_key": grpKey, "spicedb_relation": rel})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertScimGroupRoleMappingResponse{Mapping: saved, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		var savedMapping *v1.ScimGroupRoleMapping
		for idx, existing := range s.State.scimGroupMappings[tenantID] {
			if existing.ScimGroupKey == grpKey && existing.SpicedbRelation == rel {
				existing.UpdatedAt = now
				s.State.scimGroupMappings[tenantID][idx] = existing
				savedMapping = proto.Clone(existing).(*v1.ScimGroupRoleMapping)
				break
			}
		}
		if savedMapping == nil {
			s.State.scimGroupMappings[tenantID] = append(s.State.scimGroupMappings[tenantID], proto.Clone(m).(*v1.ScimGroupRoleMapping))
			savedMapping = proto.Clone(m).(*v1.ScimGroupRoleMapping)
		}
		s.State.mu.Unlock()

		if rErr := s.reconcileTenantSCIMGroupRoleTuples(ctx, postgres.SessionContext{}, tenantID); rErr != nil {
			return nil, connect.NewError(connect.CodeInternal, rErr)
		}
		s.State.mu.Lock()
		seal := s.State.appendAuditLocked(tenantID, caller, "scim.group_mapping_upserted", "openmsp://scim_mapping/"+savedMapping.Id, map[string]any{"scim_group_key": grpKey, "spicedb_relation": rel})
		s.State.mu.Unlock()
		return &v1.UpsertScimGroupRoleMappingResponse{Mapping: savedMapping, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListScimGroupRoleMappings(ctx context.Context, req *connect.Request[v1.ListScimGroupRoleMappingsRequest]) (*connect.Response[v1.ListScimGroupRoleMappingsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may list SCIM group role mappings"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, "", false)
		if sErr != nil {
			return nil, sErr
		}
		list, lErr := s.State.PGStore.ListScimGroupRoleMappings(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListScimGroupRoleMappingsResponse{Mappings: list}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.ScimGroupRoleMapping
	for _, m := range s.State.scimGroupMappings[tenantID] {
		out = append(out, proto.Clone(m).(*v1.ScimGroupRoleMapping))
	}
	return connect.NewResponse(&v1.ListScimGroupRoleMappingsResponse{Mappings: out}), nil
}

func (s *ControlPlaneServer) DeleteScimGroupRoleMapping(ctx context.Context, req *connect.Request[v1.DeleteScimGroupRoleMappingRequest]) (*connect.Response[v1.DeleteScimGroupRoleMappingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may delete SCIM group role mappings"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if dErr := s.State.PGStore.DeleteScimGroupRoleMapping(ctx, sess, tenantID, req.Msg.MappingId); dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("SCIM group role mapping not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		if rErr := s.reconcileTenantSCIMGroupRoleTuples(ctx, sess, tenantID); rErr != nil {
			return nil, connect.NewError(connect.CodeInternal, rErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "scim.group_mapping_deleted", "openmsp://scim_mapping/"+req.Msg.MappingId, map[string]any{"mapping_id": req.Msg.MappingId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteScimGroupRoleMappingResponse{AuditSeal: seal}), nil
	}

	s.State.mu.Lock()
	list := s.State.scimGroupMappings[tenantID]
	found := false
	for i, m := range list {
		if m.Id == req.Msg.MappingId {
			found = true
			s.State.scimGroupMappings[tenantID] = append(list[:i], list[i+1:]...)
			break
		}
	}
	s.State.mu.Unlock()
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("SCIM group role mapping not found"))
	}
	if rErr := s.reconcileTenantSCIMGroupRoleTuples(ctx, postgres.SessionContext{}, tenantID); rErr != nil {
		return nil, connect.NewError(connect.CodeInternal, rErr)
	}
	s.State.mu.Lock()
	seal := s.State.appendAuditLocked(tenantID, caller, "scim.group_mapping_deleted", "openmsp://scim_mapping/"+req.Msg.MappingId, map[string]any{"mapping_id": req.Msg.MappingId})
	s.State.mu.Unlock()
	return connect.NewResponse(&v1.DeleteScimGroupRoleMappingResponse{AuditSeal: seal}), nil
}

// =============================================================================
// 2. RFC 7643 / 7644 SCIM 2.0 HTTP Provisioning Server (`/scim/v2/*`)
// =============================================================================

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", scimMediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(payload)
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	body := map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	}
	if scimType != "" {
		body["scimType"] = scimType
	}
	writeSCIMJSON(w, status, body)
}

func isPostgresUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return true
	}
	return err != nil && strings.Contains(err.Error(), "23505")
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
	now := time.Now().UTC()
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		tok, vErr := s.State.PGStore.VerifyAndTouchScimToken(ctx, provID, tid, shaHex, now)
		if vErr != nil || tok == nil {
			return "", "", errors.New("invalid, expired, or revoked SCIM bearer token")
		}
		return tid, tok.Id, nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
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

func scimSystemSession(providerID, tenantID, tokenID string) postgres.SessionContext {
	return postgres.SessionContext{
		ProviderID:          providerID,
		ScopeMode:           "system_projector",
		ActorRole:           "client_admin",
		ActorPseudonymID:    id.CanonicalOrV5("actor", "scim-token-"+tokenID),
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}
}

func scimSystemCaller(tenantID, tokenID string) CallerPrincipal {
	return CallerPrincipal{
		SubjectID:     id.CanonicalOrV5("actor", "scim-token-"+tokenID),
		Role:          "client_admin",
		BoundTenantID: tenantID,
	}
}

// deprovisionSCIMSubject immediately revokes all SpiceDB tenant_org & team tuples,
// revokes active JIT grants, marks PartyRoles revoked, and rotates the NATS KV browser
// cache session nonce—while preserving the NIS2 forensic pseudonym & Subject PII DEK.
func (s *ControlPlaneServer) deprovisionSCIMSubject(ctx context.Context, tenantID, tokenID, subjectID string) error {
	provID, _ := s.State.ProviderIDs()
	sess := scimSystemSession(provID, tenantID, tokenID)
	caller := scimSystemCaller(tenantID, tokenID)

	var teamIDs []string
	if s.State.PGStore != nil {
		teams, tErr := s.State.PGStore.ListTeamsByTenant(ctx, sess, tenantID)
		if tErr != nil {
			return tErr
		}
		for _, tm := range teams {
			teamIDs = append(teamIDs, tm.Id)
		}
		if err := s.State.PGStore.DeprovisionTenantSubjectAccess(ctx, sess, tenantID, subjectID); err != nil {
			return err
		}
	} else {
		s.State.mu.Lock()
		for _, tm := range s.State.teams[tenantID] {
			teamIDs = append(teamIDs, tm.Id)
		}
		for _, pr := range s.State.partyRoles[tenantID] {
			if pr.EngagedSubjectId == subjectID {
				pr.Status = "revoked"
			}
		}
		delete(s.State.jitGrants, tenantID+"|"+subjectID)
		for idx, rec := range s.State.scimExternalIds[tenantID] {
			if rec.ResourceKind == "User" && rec.InternalEntityID == subjectID {
				rec.Active = false
				rec.UpdatedAt = time.Now().UTC()
				if entry := s.State.subjects[tenantID][subjectID]; entry != nil {
					entry.directoryHistory.record(rec.UpdatedAt, false)
				}
				s.State.scimExternalIds[tenantID][idx] = rec
			}
			if rec.ResourceKind == "Group" {
				var filtered []string
				for _, m := range rec.MemberIDs {
					if m != subjectID {
						filtered = append(filtered, m)
					}
				}
				rec.MemberIDs = filtered
				s.State.scimExternalIds[tenantID][idx] = rec
			}
		}
		s.State.mu.Unlock()
	}

	if s.State.Authz != nil {
		var delTuples []authz.Relationship
		for _, rel := range []string{
			"client_admin",
			"client_operator",
			"client_approver",
			"client_requester",
			"client_lockbox_approver",
			"eligible_jit_operator",
			"msp_jit_peer_approver",
		} {
			delTuples = append(delTuples, authz.Relationship{
				ResourceType: authz.TypeTenantOrg,
				ResourceID:   tenantID,
				Relation:     rel,
				SubjectType:  authz.TypeUser,
				SubjectID:    subjectID,
			})
		}
		for _, tid := range teamIDs {
			for _, trel := range []string{"member", "lead"} {
				delTuples = append(delTuples, authz.Relationship{
					ResourceType: authz.TypeTeam,
					ResourceID:   tid,
					Relation:     trel,
					SubjectType:  authz.TypeUser,
					SubjectID:    subjectID,
				})
			}
		}
		zed, err := s.State.Authz.DeleteRelationships(ctx, delTuples)
		if err != nil {
			return fmt.Errorf("revoke SpiceDB relationships on SCIM deprovision: %w", err)
		}
		if zed != "" {
			s.State.RecordZedToken(zed)
		}
		jitZed, err := s.State.Authz.RevokeJITElevation(ctx, tenantID, subjectID)
		if err != nil {
			return fmt.Errorf("revoke SpiceDB JIT elevation on SCIM deprovision: %w", err)
		}
		if jitZed != "" {
			s.State.RecordZedToken(jitZed)
		}
	}

	if err := s.State.RotateBrowserCacheNonce(ctx, subjectID); err != nil {
		return fmt.Errorf("rotate browser cache on SCIM deprovision: %w", err)
	}

	if s.State.PGStore != nil {
		if _, err := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "scim.user_deprovisioned", "openmsp://subject/"+subjectID, map[string]any{
			"subject_pseudonym_id":        subjectID,
			"spicedb_relations_revoked":   true,
			"browser_cache_nonce_rotated": true,
			"nis2_pseudonym_preserved":    true,
		}); err != nil {
			return err
		}
	} else {
		s.State.mu.Lock()
		s.State.appendAuditLocked(tenantID, caller, "scim.user_deprovisioned", "openmsp://subject/"+subjectID, map[string]any{
			"subject_pseudonym_id":        subjectID,
			"spicedb_relations_revoked":   true,
			"browser_cache_nonce_rotated": true,
			"nis2_pseudonym_preserved":    true,
		})
		s.State.mu.Unlock()
	}
	return nil
}

type scimUserPayload struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Active      *bool    `json:"active,omitempty"`
	Name        struct {
		Formatted  string `json:"formatted,omitempty"`
		GivenName  string `json:"givenName,omitempty"`
		FamilyName string `json:"familyName,omitempty"`
	} `json:"name,omitempty"`
	Emails []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary,omitempty"`
	} `json:"emails,omitempty"`
}

func extractSCIMUserFields(in scimUserPayload, defaultActive bool) (externalID, email, displayName string, active bool) {
	active = defaultActive
	if in.Active != nil {
		active = *in.Active
	}
	for _, em := range in.Emails {
		if strings.TrimSpace(em.Value) != "" {
			email = strings.ToLower(strings.TrimSpace(em.Value))
			if em.Primary {
				break
			}
		}
	}
	if email == "" && strings.Contains(in.UserName, "@") {
		email = strings.ToLower(strings.TrimSpace(in.UserName))
	}
	displayName = strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName = strings.TrimSpace(in.Name.Formatted)
	}
	if displayName == "" && (in.Name.GivenName != "" || in.Name.FamilyName != "") {
		displayName = strings.TrimSpace(in.Name.GivenName + " " + in.Name.FamilyName)
	}
	if displayName == "" {
		displayName = strings.TrimSpace(in.UserName)
	}
	if displayName == "" {
		displayName = email
	}
	externalID = strings.TrimSpace(in.ExternalID)
	if externalID == "" {
		externalID = strings.TrimSpace(in.UserName)
	}
	if externalID == "" {
		externalID = email
	}
	return externalID, email, displayName, active
}

func parseSCIMPatchBool(raw json.RawMessage) (bool, bool) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

type scimUserAttrs struct {
	ID          string
	ExternalID  string
	UserName    string
	DisplayName string
	Email       string
	Active      bool
}

func resolveSCIMUserAttributes(rec postgres.ScimExternalIdentityRecord, resolved *v1.ResolvedSubject) scimUserAttrs {
	displayName := rec.DisplayLabel
	email := ""
	userName := ""
	if resolved != nil {
		if resolved.Email != "" {
			email = resolved.Email
			userName = resolved.Email
		}
		if resolved.DisplayName != "" {
			displayName = resolved.DisplayName
		}
	}
	if userName == "" {
		userName = rec.ScimExternalID
	}
	return scimUserAttrs{
		ID:          rec.InternalEntityID,
		ExternalID:  rec.ScimExternalID,
		UserName:    userName,
		DisplayName: displayName,
		Email:       email,
		Active:      rec.Active,
	}
}

func formatSCIMUserResource(rec postgres.ScimExternalIdentityRecord, resolved *v1.ResolvedSubject) map[string]any {
	attrs := resolveSCIMUserAttributes(rec, resolved)
	out := map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"id":          attrs.ID,
		"externalId":  attrs.ExternalID,
		"userName":    attrs.UserName,
		"displayName": attrs.DisplayName,
		"active":      attrs.Active,
		"meta": map[string]any{
			"resourceType": "User",
			"created":      rec.CreatedAt.UTC().Format(time.RFC3339),
			"lastModified": rec.UpdatedAt.UTC().Format(time.RFC3339),
			"location":     "/scim/v2/Users/" + attrs.ID,
		},
	}
	if attrs.Email != "" {
		out["emails"] = []map[string]any{
			{"value": attrs.Email, "primary": true, "type": "work"},
		}
	}
	return out
}

func formatSCIMGroupResource(rec postgres.ScimExternalIdentityRecord) map[string]any {
	members := make([]map[string]any, 0, len(rec.MemberIDs))
	for _, mid := range rec.MemberIDs {
		members = append(members, map[string]any{
			"value": mid,
			"$ref":  "/scim/v2/Users/" + mid,
		})
	}
	return map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"id":          rec.InternalEntityID,
		"externalId":  rec.ScimExternalID,
		"displayName": rec.DisplayLabel,
		"members":     members,
		"meta": map[string]any{
			"resourceType": "Group",
			"created":      rec.CreatedAt.UTC().Format(time.RFC3339),
			"lastModified": rec.UpdatedAt.UTC().Format(time.RFC3339),
			"location":     "/scim/v2/Groups/" + rec.InternalEntityID,
		},
	}
}

// loadTenantUserActivityMap returns `subjectID -> isActive` across all SCIM User records
// (recording BOTH `active == true` AND `active == false`!) plus any direct tenant subjects,
// so deactivated or cross-tenant UUIDs NEVER receive SpiceDB permissions (`M5-P0-01`).
func (s *ControlPlaneServer) loadTenantUserActivityMap(ctx context.Context, sess postgres.SessionContext, tenantID string) (map[string]bool, error) {
	statusBySubject := make(map[string]bool)
	if s.State.PGStore != nil {
		users, err := s.State.PGStore.ListScimExternalIdentities(ctx, sess, tenantID, "User")
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			statusBySubject[u.InternalEntityID] = u.Active
		}
		if pRoles, pErr := s.State.PGStore.ListPartyRoles(ctx, sess, tenantID); pErr == nil {
			for _, pr := range pRoles {
				st := strings.ToLower(strings.TrimSpace(pr.GetStatus()))
				if _, seen := statusBySubject[pr.EngagedSubjectId]; !seen && (st == "approved" || st == "active") {
					statusBySubject[pr.EngagedSubjectId] = true
				}
			}
		}
		return statusBySubject, nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for subjID, entry := range s.State.subjects[tenantID] {
		if entry != nil && (entry.Resolved == nil || !entry.Resolved.IsShredded) {
			statusBySubject[subjID] = true
		}
	}
	for _, pr := range s.State.partyRoles[tenantID] {
		st := strings.ToLower(strings.TrimSpace(pr.GetStatus()))
		if pr != nil && (st == "approved" || st == "active") {
			statusBySubject[pr.EngagedSubjectId] = true
		}
	}
	for _, u := range s.State.scimExternalIds[tenantID] {
		if u.ResourceKind == "User" {
			statusBySubject[u.InternalEntityID] = u.Active
		}
	}
	return statusBySubject, nil
}

// validateAndCanonicalizeSCIMGroupMembers rejects non-UUID or cross-tenant/unknown member IDs
// (`400 invalidValue`) and strips deactivated (`active == false`) SCIM users from active membership (`M5-P0-01`).
func (s *ControlPlaneServer) validateAndCanonicalizeSCIMGroupMembers(ctx context.Context, sess postgres.SessionContext, tenantID string, rawMembers []string) ([]string, map[string]bool, error) {
	userActivity, err := s.loadTenantUserActivityMap(ctx, sess, tenantID)
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]bool, len(rawMembers))
	var activeMembers []string
	for _, raw := range rawMembers {
		clean := strings.ToLower(strings.TrimSpace(raw))
		if clean == "" {
			continue
		}
		if !id.IsUUID(clean) {
			return nil, nil, fmt.Errorf("invalid SCIM member UUID %q", raw)
		}
		isActive, knownInTenant := userActivity[clean]
		if !knownInTenant && s.State.PGStore != nil {
			if resolved, rErr := s.State.PGStore.ResolveSubject(ctx, sess, tenantID, clean); rErr == nil && resolved != nil && !resolved.IsShredded {
				knownInTenant = true
				isActive = true
				userActivity[clean] = true
			}
		}
		if !knownInTenant {
			return nil, nil, fmt.Errorf("SCIM member %q is not a provisioned subject in tenant", clean)
		}
		if !isActive || seen[clean] {
			continue
		}
		seen[clean] = true
		activeMembers = append(activeMembers, clean)
	}
	sort.Strings(activeMembers)
	return activeMembers, userActivity, nil
}

// reconcileTenantSCIMGroupRoleTuples synchronizes indirect SpiceDB group-role tuples
// (`tenant_org:<tenantID>#<spicedb_relation>@team:<teamID>#membership`) across all SCIM groups
// and `ScimGroupRoleMapping` rows in `tenantID`. Because mappings target `team#membership` (`Round 1 A1`),
// direct `user:<subjectID>` grants (`UpsertPartyRole` / bootstrap CISO) are NEVER clobbered, and
// deleting the last mapping revokes all `team#membership` tuples cleanly (`M5-P0-03`, `M5-P1-04`).
func (s *ControlPlaneServer) reconcileTenantSCIMGroupRoleTuples(ctx context.Context, sess postgres.SessionContext, tenantID string) error {
	if s.State.Authz == nil {
		return nil
	}
	provID, _ := s.State.ProviderIDs()
	effSess := sess
	if effSess.ScopeMode == "" {
		effSess = scimSystemSession(provID, tenantID, "reconcile")
	}

	var allGroups []postgres.ScimExternalIdentityRecord
	var mappings []*v1.ScimGroupRoleMapping
	if s.State.PGStore != nil {
		var err error
		allGroups, err = s.State.PGStore.ListScimExternalIdentities(ctx, effSess, tenantID, "Group")
		if err != nil {
			return err
		}
		mappings, err = s.State.PGStore.ListScimGroupRoleMappings(ctx, effSess, tenantID)
		if err != nil {
			return err
		}
	} else {
		s.State.mu.RLock()
		for _, rec := range s.State.scimExternalIds[tenantID] {
			if rec.ResourceKind == "Group" {
				allGroups = append(allGroups, rec)
			}
		}
		for _, m := range s.State.scimGroupMappings[tenantID] {
			mappings = append(mappings, proto.Clone(m).(*v1.ScimGroupRoleMapping))
		}
		s.State.mu.RUnlock()
	}

	groupMatchesKey := func(g postgres.ScimExternalIdentityRecord, key string) bool {
		k := strings.TrimSpace(key)
		return strings.EqualFold(strings.TrimSpace(g.ScimExternalID), k) ||
			strings.EqualFold(strings.TrimSpace(g.DisplayLabel), k)
	}

	var grantTuples, revokeTuples []authz.Relationship
	for _, g := range allGroups {
		teamID := strings.TrimSpace(g.InternalEntityID)
		if teamID == "" {
			continue
		}
		desiredRels := make(map[string]bool)
		if g.Active {
			for _, m := range mappings {
				if m != nil && allowedSCIMGroupRelations[m.SpicedbRelation] && groupMatchesKey(g, m.ScimGroupKey) {
					desiredRels[m.SpicedbRelation] = true
				}
			}
		}
		for rel := range allowedSCIMGroupRelations {
			tuple := authz.Relationship{
				ResourceType:    authz.TypeTenantOrg,
				ResourceID:      tenantID,
				Relation:        rel,
				SubjectType:     authz.TypeTeam,
				SubjectID:       teamID,
				SubjectRelation: "membership",
			}
			if desiredRels[rel] {
				grantTuples = append(grantTuples, tuple)
			} else {
				revokeTuples = append(revokeTuples, tuple)
			}
		}
	}

	if len(revokeTuples) > 0 {
		zed, err := s.State.Authz.DeleteRelationships(ctx, revokeTuples)
		if err != nil {
			return fmt.Errorf("revoke stale SCIM group-role SpiceDB tuples: %w", err)
		}
		if zed != "" {
			s.State.RecordZedToken(zed)
		}
	}
	if len(grantTuples) > 0 {
		zed, err := s.State.Authz.UpsertRelationships(ctx, grantTuples)
		if err != nil {
			return fmt.Errorf("grant SCIM group-role SpiceDB tuples: %w", err)
		}
		if zed != "" {
			s.State.RecordZedToken(zed)
		}
	}
	return nil
}

func (s *ControlPlaneServer) reconcileSCIMGroupMembershipsAndRoles(
	ctx context.Context,
	tenantID, tokenID string,
	prevRec *postgres.ScimExternalIdentityRecord,
	newRec *postgres.ScimExternalIdentityRecord,
	userActivity map[string]bool,
) error {
	provID, _ := s.State.ProviderIDs()
	sess := scimSystemSession(provID, tenantID, tokenID)
	if userActivity == nil {
		var err error
		userActivity, err = s.loadTenantUserActivityMap(ctx, sess, tenantID)
		if err != nil {
			return err
		}
	}

	prevSet := make(map[string]bool)
	if prevRec != nil {
		for _, mid := range prevRec.MemberIDs {
			prevSet[mid] = true
		}
	}
	newSet := make(map[string]bool)
	var teamID string
	if newRec != nil {
		teamID = newRec.InternalEntityID
		for _, mid := range newRec.MemberIDs {
			if isActive, exists := userActivity[mid]; exists && isActive {
				newSet[mid] = true
			}
		}
	} else if prevRec != nil {
		teamID = prevRec.InternalEntityID
	}

	if s.State.Authz != nil && teamID != "" {
		if newRec == nil {
			// Group deleted: purge all SpiceDB relationships referencing or targeting `team:<teamID>`!
			zed, err := s.State.Authz.PurgeTeamRelationships(ctx, teamID)
			if err != nil {
				return err
			}
			if zed != "" {
				s.State.RecordZedToken(zed)
			}
			return nil
		}

		var addTuples, delTuples []authz.Relationship
		for mid := range newSet {
			addTuples = append(addTuples, authz.Relationship{
				ResourceType: authz.TypeTeam,
				ResourceID:   teamID,
				Relation:     "member",
				SubjectType:  authz.TypeUser,
				SubjectID:    mid,
			})
		}
		for mid := range prevSet {
			if !newSet[mid] {
				delTuples = append(delTuples, authz.Relationship{
					ResourceType: authz.TypeTeam,
					ResourceID:   teamID,
					Relation:     "member",
					SubjectType:  authz.TypeUser,
					SubjectID:    mid,
				})
			}
		}
		if len(delTuples) > 0 {
			zed, err := s.State.Authz.DeleteRelationships(ctx, delTuples)
			if err != nil {
				return fmt.Errorf("delete SCIM team#member SpiceDB tuples: %w", err)
			}
			if zed != "" {
				s.State.RecordZedToken(zed)
			}
		}
		if len(addTuples) > 0 {
			zed, err := s.State.Authz.UpsertRelationships(ctx, addTuples)
			if err != nil {
				return fmt.Errorf("upsert SCIM team#member SpiceDB tuples: %w", err)
			}
			if zed != "" {
				s.State.RecordZedToken(zed)
			}
		}
	}

	return s.reconcileTenantSCIMGroupRoleTuples(ctx, sess, tenantID)
}

func (s *ControlPlaneServer) listSCIMIdentities(ctx context.Context, sess postgres.SessionContext, tenantID, kind string) ([]postgres.ScimExternalIdentityRecord, error) {
	if s.State.PGStore != nil {
		return s.State.PGStore.ListScimExternalIdentities(ctx, sess, tenantID, kind)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []postgres.ScimExternalIdentityRecord
	for _, rec := range s.State.scimExternalIds[tenantID] {
		if rec.ResourceKind == kind {
			cp := rec
			cp.MemberIDs = append([]string(nil), rec.MemberIDs...)
			out = append(out, cp)
		}
	}
	return out, nil
}

func (s *ControlPlaneServer) lookupSCIMIdentityByIDOrEntity(ctx context.Context, sess postgres.SessionContext, tenantID, kind, targetID string) (*postgres.ScimExternalIdentityRecord, error) {
	if s.State.PGStore != nil {
		rec, err := s.State.PGStore.GetScimExternalIdentityByIDOrEntity(ctx, sess, tenantID, kind, targetID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return rec, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for _, rec := range s.State.scimExternalIds[tenantID] {
		if rec.ResourceKind == kind && (rec.InternalEntityID == targetID || rec.ID == targetID) {
			cp := rec
			cp.MemberIDs = append([]string(nil), rec.MemberIDs...)
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *ControlPlaneServer) checkSCIMExternalIDConflict(ctx context.Context, sess postgres.SessionContext, tenantID, kind, extID, allowedInternalEntityID string) (bool, error) {
	cleanExt := strings.TrimSpace(extID)
	if cleanExt == "" {
		return false, nil
	}
	if s.State.PGStore != nil {
		rec, err := s.State.PGStore.GetScimExternalIdentityByExternalID(ctx, sess, tenantID, kind, cleanExt)
		if errors.Is(err, pgx.ErrNoRows) || rec == nil {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return rec.InternalEntityID != allowedInternalEntityID, nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for _, rec := range s.State.scimExternalIds[tenantID] {
		if rec.ResourceKind == kind && strings.EqualFold(rec.ScimExternalID, cleanExt) && rec.InternalEntityID != allowedInternalEntityID {
			return true, nil
		}
	}
	return false, nil
}

func (s *ControlPlaneServer) saveSCIMIdentity(ctx context.Context, sess postgres.SessionContext, rec postgres.ScimExternalIdentityRecord) (postgres.ScimExternalIdentityRecord, error) {
	if s.State.PGStore != nil {
		return s.State.PGStore.UpsertScimExternalIdentity(ctx, sess, rec)
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	now := time.Now().UTC()
	if rec.ID == "" {
		rec.ID = id.NewV7()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	rec.MemberIDs = append([]string(nil), rec.MemberIDs...)
	list := s.State.scimExternalIds[rec.TenantID]
	for _, existing := range list {
		if existing.ResourceKind == rec.ResourceKind && strings.EqualFold(existing.ScimExternalID, rec.ScimExternalID) && existing.InternalEntityID != rec.InternalEntityID {
			return postgres.ScimExternalIdentityRecord{}, errors.New("SQLSTATE 23505: duplicate scim_external_id")
		}
	}
	if rec.ResourceKind == "User" {
		if entry := s.State.subjects[rec.TenantID][rec.InternalEntityID]; entry != nil {
			entry.directoryHistory.record(now, rec.Active)
		}
	}
	for idx, existing := range list {
		if existing.ResourceKind == rec.ResourceKind && existing.InternalEntityID == rec.InternalEntityID {
			rec.ID = existing.ID
			rec.CreatedAt = existing.CreatedAt
			list[idx] = rec
			s.State.scimExternalIds[rec.TenantID] = list
			return rec, nil
		}
	}
	s.State.scimExternalIds[rec.TenantID] = append(list, rec)
	return rec, nil
}

func (s *ControlPlaneServer) resolveSubjectForSCIM(ctx context.Context, sess postgres.SessionContext, tenantID, subjectID string) *v1.ResolvedSubject {
	if s.State.PGStore != nil {
		res, err := s.State.PGStore.ResolveSubject(ctx, sess, tenantID, subjectID)
		if err == nil {
			return res
		}
		return nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if m := s.State.subjects[tenantID]; m != nil {
		if entry := m[subjectID]; entry != nil && entry.Resolved != nil {
			return proto.Clone(entry.Resolved).(*v1.ResolvedSubject)
		}
	}
	return nil
}

func (s *ControlPlaneServer) upsertSubjectForSCIM(ctx context.Context, sess postgres.SessionContext, tenantID, subjectID, externalID, email, displayName string) (*v1.ResolvedSubject, error) {
	emailHMAC := ""
	if email != "" {
		emailHMAC = crypto.BlindEmailHMAC(s.State.emailPepper, tenantID, email)
	}
	if s.State.PGStore != nil {
		return s.State.PGStore.RegisterSubject(ctx, sess, tenantID, subjectID, externalID, emailHMAC, displayName, email, nil)
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if s.State.subjects[tenantID] == nil {
		s.State.subjects[tenantID] = make(map[string]*subjectVaultEntry)
	}
	// Reuse existing subject pseudonym if emailHMAC already exists in memory mode
	if emailHMAC != "" {
		for existingSubID, entry := range s.State.subjects[tenantID] {
			if entry != nil && entry.EmailHMAC == emailHMAC {
				subjectID = existingSubID
				break
			}
		}
	}
	entry := s.State.subjects[tenantID][subjectID]
	if entry == nil {
		entry = &subjectVaultEntry{}
	}
	if len(entry.DEK) == 0 {
		dek := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, dek); err != nil {
			return nil, err
		}
		entry.DEK = dek
		entry.keyHistory.record(time.Now().UTC(), true)
	}
	resolved := &v1.ResolvedSubject{
		SubjectPseudonymId: subjectID,
		DisplayName:        displayName,
		Email:              email,
	}
	entry.Resolved = resolved
	entry.EmailHMAC = emailHMAC
	s.State.subjects[tenantID][subjectID] = entry
	return proto.Clone(resolved).(*v1.ResolvedSubject), nil
}

// =============================================================================
// 2A. RFC 7644 SCIM 2.0 Filter Lexer, Recursive-Descent AST Parser & Evaluator (`B29`)
// =============================================================================

type scimAttrKind int

const (
	scimAttrKindString scimAttrKind = iota + 1
	scimAttrKindBool
)

var scimUserFilterSchema = map[string]scimAttrKind{
	"username":       scimAttrKindString,
	"externalid":     scimAttrKindString,
	"displayname":    scimAttrKindString,
	"active":         scimAttrKindBool,
	"emails.value":   scimAttrKindString,
	"id":             scimAttrKindString,
	"name.formatted": scimAttrKindString,
}

var scimGroupFilterSchema = map[string]scimAttrKind{
	"displayname": scimAttrKindString,
	"externalid":  scimAttrKindString,
	"id":          scimAttrKindString,
}

type scimFilterTokenKind int

const (
	scimTokEOF scimFilterTokenKind = iota
	scimTokLParen
	scimTokRParen
	scimTokString
	scimTokIdent
)

type scimFilterToken struct {
	kind scimFilterTokenKind
	val  string
	pos  int
}

func lexSCIMFilter(input string) ([]scimFilterToken, error) {
	var tokens []scimFilterToken
	n := len(input)
	i := 0
	for i < n {
		c := input[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '(' {
			tokens = append(tokens, scimFilterToken{kind: scimTokLParen, val: "(", pos: i})
			i++
			continue
		}
		if c == ')' {
			tokens = append(tokens, scimFilterToken{kind: scimTokRParen, val: ")", pos: i})
			i++
			continue
		}
		if c == '"' {
			start := i
			i++
			escaped := false
			closed := false
			for i < n {
				ch := input[i]
				if escaped {
					escaped = false
					i++
					continue
				}
				if ch == '\\' {
					escaped = true
					i++
					continue
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal at position %d", start)
			}
			var decoded string
			if err := json.Unmarshal([]byte(input[start:i]), &decoded); err != nil {
				return nil, fmt.Errorf("invalid quoted string at position %d: %w", start, err)
			}
			tokens = append(tokens, scimFilterToken{kind: scimTokString, val: decoded, pos: start})
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			start := i
			i++
			for i < n {
				ch := input[i]
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
					ch == '_' || ch == '-' || ch == '.' || ch == ':' {
					i++
					continue
				}
				break
			}
			tokens = append(tokens, scimFilterToken{kind: scimTokIdent, val: input[start:i], pos: start})
			continue
		}
		return nil, fmt.Errorf("unexpected character %q at position %d in SCIM filter", c, i)
	}
	tokens = append(tokens, scimFilterToken{kind: scimTokEOF, pos: n})
	return tokens, nil
}

type scimFilterExpr interface {
	needsResolvedSubject() bool
}

type scimFilterOr struct {
	left, right scimFilterExpr
}

func (n *scimFilterOr) needsResolvedSubject() bool {
	return n.left.needsResolvedSubject() || n.right.needsResolvedSubject()
}

type scimFilterAnd struct {
	left, right scimFilterExpr
}

func (n *scimFilterAnd) needsResolvedSubject() bool {
	return n.left.needsResolvedSubject() || n.right.needsResolvedSubject()
}

type scimFilterNot struct {
	inner scimFilterExpr
}

func (n *scimFilterNot) needsResolvedSubject() bool {
	return n.inner.needsResolvedSubject()
}

type scimFilterAttr struct {
	attr    string // canonical lowercase attribute name
	op      string // eq, ne, co, sw, ew, pr
	strVal  string
	boolVal bool
	isBool  bool
}

func (n *scimFilterAttr) needsResolvedSubject() bool {
	switch n.attr {
	case "id", "externalid", "active":
		return false
	default:
		return true
	}
}

type scimFilterParser struct {
	tokens       []scimFilterToken
	pos          int
	schema       map[string]scimAttrKind
	schemaPrefix string
	depth        int
}

const maxSCIMFilterDepth = 32

func (p *scimFilterParser) peek() scimFilterToken {
	if p.pos >= len(p.tokens) {
		return scimFilterToken{kind: scimTokEOF}
	}
	return p.tokens[p.pos]
}

func (p *scimFilterParser) next() scimFilterToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *scimFilterParser) parseOr() (scimFilterExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == scimTokIdent && strings.EqualFold(p.peek().val, "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &scimFilterOr{left: left, right: right}
	}
	return left, nil
}

func (p *scimFilterParser) parseAnd() (scimFilterExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == scimTokIdent && strings.EqualFold(p.peek().val, "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &scimFilterAnd{left: left, right: right}
	}
	return left, nil
}

func (p *scimFilterParser) parseNot() (scimFilterExpr, error) {
	if p.peek().kind == scimTokIdent && strings.EqualFold(p.peek().val, "not") {
		p.next()
		p.depth++
		if p.depth > maxSCIMFilterDepth {
			return nil, errors.New("SCIM filter exceeds maximum nesting depth")
		}
		defer func() { p.depth-- }()
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &scimFilterNot{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *scimFilterParser) parsePrimary() (scimFilterExpr, error) {
	tok := p.peek()
	if tok.kind == scimTokLParen {
		p.next()
		p.depth++
		if p.depth > maxSCIMFilterDepth {
			return nil, errors.New("SCIM filter exceeds maximum nesting depth")
		}
		defer func() { p.depth-- }()
		if p.peek().kind == scimTokRParen {
			return nil, fmt.Errorf("empty parenthesized expression at position %d", tok.pos)
		}
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != scimTokRParen {
			return nil, fmt.Errorf("expected closing ')' at position %d", p.peek().pos)
		}
		p.next()
		return inner, nil
	}
	if tok.kind != scimTokIdent {
		return nil, fmt.Errorf("expected SCIM attribute path at position %d", tok.pos)
	}
	attrTok := p.next()
	attrLower := strings.ToLower(attrTok.val)
	switch attrLower {
	case "and", "or", "not", "true", "false", "null":
		return nil, fmt.Errorf("unexpected keyword %q where attribute path was expected at position %d", attrTok.val, attrTok.pos)
	}
	if p.schemaPrefix != "" && strings.HasPrefix(attrLower, p.schemaPrefix) {
		attrLower = strings.TrimPrefix(attrLower, p.schemaPrefix)
	}
	attrKind, allowed := p.schema[attrLower]
	if !allowed {
		return nil, fmt.Errorf("unsupported SCIM filter attribute %q", attrTok.val)
	}

	opTok := p.next()
	if opTok.kind != scimTokIdent {
		return nil, fmt.Errorf("expected SCIM filter operator after %q at position %d", attrTok.val, opTok.pos)
	}
	opLower := strings.ToLower(opTok.val)
	switch opLower {
	case "pr":
		return &scimFilterAttr{
			attr:   attrLower,
			op:     "pr",
			isBool: attrKind == scimAttrKindBool,
		}, nil
	case "eq", "ne", "co", "sw", "ew":
	default:
		return nil, fmt.Errorf("unsupported SCIM filter operator %q", opTok.val)
	}

	if attrKind == scimAttrKindBool {
		if opLower != "eq" && opLower != "ne" {
			return nil, fmt.Errorf("SCIM operator %q is not supported for boolean attribute %q", opTok.val, attrTok.val)
		}
		valTok := p.next()
		if valTok.kind != scimTokIdent {
			return nil, fmt.Errorf("boolean attribute %q requires true or false literal at position %d", attrTok.val, valTok.pos)
		}
		var bVal bool
		switch strings.ToLower(valTok.val) {
		case "true":
			bVal = true
		case "false":
			bVal = false
		default:
			return nil, fmt.Errorf("boolean attribute %q requires true or false literal, got %q", attrTok.val, valTok.val)
		}
		return &scimFilterAttr{
			attr:    attrLower,
			op:      opLower,
			boolVal: bVal,
			isBool:  true,
		}, nil
	}

	valTok := p.next()
	if valTok.kind != scimTokString {
		return nil, fmt.Errorf("string attribute %q requires a double-quoted string value at position %d", attrTok.val, valTok.pos)
	}
	return &scimFilterAttr{
		attr:   attrLower,
		op:     opLower,
		strVal: valTok.val,
	}, nil
}

func parseSCIMFilter(raw string, schema map[string]scimAttrKind, schemaPrefix string) (scimFilterExpr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	tokens, err := lexSCIMFilter(trimmed)
	if err != nil {
		return nil, err
	}
	p := &scimFilterParser{
		tokens:       tokens,
		schema:       schema,
		schemaPrefix: strings.ToLower(schemaPrefix),
	}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != scimTokEOF {
		return nil, fmt.Errorf("unexpected trailing token %q at position %d", p.peek().val, p.peek().pos)
	}
	return expr, nil
}

func evalSCIMStringCompare(op, actual, target string) bool {
	switch op {
	case "pr":
		return strings.TrimSpace(actual) != ""
	case "eq":
		return strings.EqualFold(actual, target)
	case "ne":
		return !strings.EqualFold(actual, target)
	case "co":
		return strings.Contains(strings.ToLower(actual), strings.ToLower(target))
	case "sw":
		return strings.HasPrefix(strings.ToLower(actual), strings.ToLower(target))
	case "ew":
		return strings.HasSuffix(strings.ToLower(actual), strings.ToLower(target))
	default:
		return false
	}
}

func evalSCIMUserFilter(expr scimFilterExpr, rec postgres.ScimExternalIdentityRecord, resolved *v1.ResolvedSubject) bool {
	if expr == nil {
		return true
	}
	switch node := expr.(type) {
	case *scimFilterOr:
		return evalSCIMUserFilter(node.left, rec, resolved) || evalSCIMUserFilter(node.right, rec, resolved)
	case *scimFilterAnd:
		return evalSCIMUserFilter(node.left, rec, resolved) && evalSCIMUserFilter(node.right, rec, resolved)
	case *scimFilterNot:
		return !evalSCIMUserFilter(node.inner, rec, resolved)
	case *scimFilterAttr:
		attrs := resolveSCIMUserAttributes(rec, resolved)
		switch node.attr {
		case "id":
			return evalSCIMStringCompare(node.op, attrs.ID, node.strVal)
		case "externalid":
			return evalSCIMStringCompare(node.op, attrs.ExternalID, node.strVal)
		case "username":
			return evalSCIMStringCompare(node.op, attrs.UserName, node.strVal)
		case "displayname", "name.formatted":
			return evalSCIMStringCompare(node.op, attrs.DisplayName, node.strVal)
		case "emails.value":
			if attrs.Email == "" {
				return false
			}
			return evalSCIMStringCompare(node.op, attrs.Email, node.strVal)
		case "active":
			switch node.op {
			case "pr":
				return true
			case "eq":
				return attrs.Active == node.boolVal
			case "ne":
				return attrs.Active != node.boolVal
			}
		}
	}
	return false
}

func evalSCIMGroupFilter(expr scimFilterExpr, rec postgres.ScimExternalIdentityRecord) bool {
	if expr == nil {
		return true
	}
	switch node := expr.(type) {
	case *scimFilterOr:
		return evalSCIMGroupFilter(node.left, rec) || evalSCIMGroupFilter(node.right, rec)
	case *scimFilterAnd:
		return evalSCIMGroupFilter(node.left, rec) && evalSCIMGroupFilter(node.right, rec)
	case *scimFilterNot:
		return !evalSCIMGroupFilter(node.inner, rec)
	case *scimFilterAttr:
		switch node.attr {
		case "id":
			return evalSCIMStringCompare(node.op, rec.InternalEntityID, node.strVal)
		case "externalid":
			return evalSCIMStringCompare(node.op, rec.ScimExternalID, node.strVal)
		case "displayname":
			return evalSCIMStringCompare(node.op, rec.DisplayLabel, node.strVal)
		}
	}
	return false
}

// =============================================================================
// 2B. Atomic SCIM 2.0 PATCH Pre-Validators (`B30`)
// =============================================================================

type scimPatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type scimPatchErr struct {
	scimType string
	detail   string
}

func decodeStrictSCIMNonEmptyString(raw json.RawMessage, attrName string) (string, *scimPatchErr) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", &scimPatchErr{scimType: "invalidValue", detail: fmt.Sprintf("SCIM attribute %q must be a JSON string", attrName)}
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", &scimPatchErr{scimType: "invalidValue", detail: fmt.Sprintf("SCIM attribute %q cannot be empty", attrName)}
	}
	return trimmed, nil
}

func decodeStrictSCIMString(raw json.RawMessage, attrName string) (string, *scimPatchErr) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", &scimPatchErr{scimType: "invalidValue", detail: fmt.Sprintf("SCIM attribute %q must be a JSON string", attrName)}
	}
	return strings.TrimSpace(s), nil
}

func isAllowedSCIMUserEmailValueFilterPath(pathLower string) bool {
	if pathLower == "emails.value" {
		return true
	}
	if !strings.HasPrefix(pathLower, "emails[") || !strings.HasSuffix(pathLower, "].value") {
		return false
	}
	inner := strings.TrimSpace(pathLower[len("emails[") : len(pathLower)-len("].value")])
	if inner == "" {
		return false
	}
	// Accept common RFC 7644 IdP email valuePath selectors such as `type eq "work"` or `primary eq true`.
	tokens, err := lexSCIMFilter(inner)
	if err != nil || len(tokens) != 4 || tokens[0].kind != scimTokIdent || tokens[1].kind != scimTokIdent || !strings.EqualFold(tokens[1].val, "eq") {
		return false
	}
	attr := strings.ToLower(tokens[0].val)
	if attr == "type" && tokens[2].kind == scimTokString {
		return true
	}
	if attr == "primary" && tokens[2].kind == scimTokIdent && (strings.EqualFold(tokens[2].val, "true") || strings.EqualFold(tokens[2].val, "false")) {
		return true
	}
	return false
}

func validateAndStageSCIMUserPatch(
	ops []scimPatchOperation,
	matched postgres.ScimExternalIdentityRecord,
	resolved *v1.ResolvedSubject,
) (newActive bool, newExtID, newDisplay, newEmail string, pErr *scimPatchErr) {
	if len(ops) == 0 {
		return false, "", "", "", &scimPatchErr{scimType: "invalidSyntax", detail: "SCIM PatchOp Operations array must not be empty"}
	}
	newActive = matched.Active
	newDisplay = matched.DisplayLabel
	newExtID = matched.ScimExternalID
	if resolved != nil {
		newEmail = resolved.Email
		if resolved.DisplayName != "" {
			newDisplay = resolved.DisplayName
		}
	}
	var givenName, familyName string
	namePartsModified := false
	explicitDisplaySetAfterParts := false

	applyUserAttr := func(rawPath string, rawVal json.RawMessage) *scimPatchErr {
		trimmedVal := bytes.TrimSpace(rawVal)
		if len(trimmedVal) == 0 {
			return &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("SCIM PATCH attribute %q requires a value", rawPath)}
		}
		pathLower := strings.ToLower(strings.TrimSpace(rawPath))
		pathLower = strings.TrimPrefix(pathLower, "urn:ietf:params:scim:schemas:core:2.0:user:")

		switch {
		case pathLower == "active":
			b, ok := parseSCIMPatchBool(trimmedVal)
			if !ok {
				return &scimPatchErr{scimType: "invalidValue", detail: "SCIM attribute \"active\" must be a boolean"}
			}
			newActive = b
		case pathLower == "displayname" || pathLower == "name.formatted":
			sv, err := decodeStrictSCIMNonEmptyString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			newDisplay = sv
			explicitDisplaySetAfterParts = true
		case pathLower == "name.givenname":
			sv, err := decodeStrictSCIMString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			givenName = sv
			namePartsModified = true
			explicitDisplaySetAfterParts = false
		case pathLower == "name.familyname":
			sv, err := decodeStrictSCIMString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			familyName = sv
			namePartsModified = true
			explicitDisplaySetAfterParts = false
		case pathLower == "name":
			var nameObj map[string]json.RawMessage
			if err := json.Unmarshal(trimmedVal, &nameObj); err != nil || len(nameObj) == 0 {
				return &scimPatchErr{scimType: "invalidValue", detail: "SCIM attribute \"name\" must be a non-empty JSON object"}
			}
			keys := make([]string, 0, len(nameObj))
			for k := range nameObj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				kl := strings.ToLower(strings.TrimSpace(k))
				switch kl {
				case "formatted":
					sv, err := decodeStrictSCIMNonEmptyString(nameObj[k], "name.formatted")
					if err != nil {
						return err
					}
					newDisplay = sv
					explicitDisplaySetAfterParts = true
				case "givenname":
					sv, err := decodeStrictSCIMString(nameObj[k], "name.givenName")
					if err != nil {
						return err
					}
					givenName = sv
					namePartsModified = true
					explicitDisplaySetAfterParts = false
				case "familyname":
					sv, err := decodeStrictSCIMString(nameObj[k], "name.familyName")
					if err != nil {
						return err
					}
					familyName = sv
					namePartsModified = true
					explicitDisplaySetAfterParts = false
				default:
					return &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("unknown SCIM User PATCH attribute \"name.%s\"", k)}
				}
			}
		case pathLower == "externalid":
			sv, err := decodeStrictSCIMNonEmptyString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			newExtID = sv
		case pathLower == "username":
			sv, err := decodeStrictSCIMNonEmptyString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			if strings.Contains(sv, "@") {
				newEmail = strings.ToLower(sv)
			} else if newExtID == "" {
				newExtID = sv
			}
		case pathLower == "emails":
			var ems []struct {
				Value   string `json:"value"`
				Primary bool   `json:"primary"`
			}
			if err := json.Unmarshal(trimmedVal, &ems); err != nil {
				var single struct {
					Value   string `json:"value"`
					Primary bool   `json:"primary"`
				}
				if sErr := json.Unmarshal(trimmedVal, &single); sErr != nil || strings.TrimSpace(single.Value) == "" {
					return &scimPatchErr{scimType: "invalidValue", detail: "SCIM attribute \"emails\" must be an array of email objects with value"}
				}
				ems = append(ems, single)
			}
			if len(ems) == 0 {
				return &scimPatchErr{scimType: "invalidValue", detail: "SCIM attribute \"emails\" must contain at least one email entry"}
			}
			chosen := ""
			for _, em := range ems {
				val := strings.ToLower(strings.TrimSpace(em.Value))
				if val == "" {
					return &scimPatchErr{scimType: "invalidValue", detail: "SCIM email entry value cannot be empty"}
				}
				chosen = val
				if em.Primary {
					break
				}
			}
			newEmail = chosen
		case isAllowedSCIMUserEmailValueFilterPath(pathLower):
			sv, err := decodeStrictSCIMNonEmptyString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			newEmail = strings.ToLower(sv)
		default:
			return &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("unknown or unsupported SCIM User PATCH path %q", rawPath)}
		}
		return nil
	}

	for idx, op := range ops {
		opLower := strings.ToLower(strings.TrimSpace(op.Op))
		pathTrimmed := strings.TrimSpace(op.Path)
		pathLower := strings.ToLower(pathTrimmed)
		pathLower = strings.TrimPrefix(pathLower, "urn:ietf:params:scim:schemas:core:2.0:user:")

		switch opLower {
		case "add", "replace":
			trimmedVal := bytes.TrimSpace(op.Value)
			if len(trimmedVal) == 0 {
				return false, "", "", "", &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("SCIM PATCH Operations[%d] (%s) requires a value", idx, opLower)}
			}
			if pathTrimmed == "" {
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(trimmedVal, &obj); err != nil || len(obj) == 0 {
					return false, "", "", "", &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("SCIM PATCH Operations[%d] without path requires a non-empty JSON object value", idx)}
				}
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if err := applyUserAttr(k, obj[k]); err != nil {
						return false, "", "", "", err
					}
				}
			} else {
				if err := applyUserAttr(pathTrimmed, trimmedVal); err != nil {
					return false, "", "", "", err
				}
			}
		case "remove":
			if pathTrimmed == "" {
				return false, "", "", "", &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("SCIM PATCH Operations[%d] remove requires a target path", idx)}
			}
			switch pathLower {
			case "emails", "emails.value":
				newEmail = ""
			case "name.givenname":
				givenName = ""
				namePartsModified = true
			case "name.familyname":
				familyName = ""
				namePartsModified = true
			case "id", "username", "externalid", "active", "displayname", "name.formatted", "name":
				return false, "", "", "", &scimPatchErr{scimType: "mutability", detail: fmt.Sprintf("SCIM User attribute %q cannot be removed", pathTrimmed)}
			default:
				return false, "", "", "", &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("unknown or unsupported SCIM User PATCH path %q", pathTrimmed)}
			}
		default:
			return false, "", "", "", &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("unsupported SCIM PATCH op %q in Operations[%d]", op.Op, idx)}
		}
	}

	if namePartsModified && !explicitDisplaySetAfterParts {
		if combined := strings.TrimSpace(strings.TrimSpace(givenName) + " " + strings.TrimSpace(familyName)); combined != "" {
			newDisplay = combined
		}
	}
	return newActive, newExtID, newDisplay, newEmail, nil
}

func parseStrictSCIMGroupMemberIDs(raw json.RawMessage, allowEmpty bool) ([]string, *scimPatchErr) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, &scimPatchErr{scimType: "invalidSyntax", detail: "SCIM Group members operation requires a value"}
	}
	if trimmed[0] == '[' {
		var arr []struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, &scimPatchErr{scimType: "invalidValue", detail: "SCIM Group members value must be an array of objects with string value"}
		}
		if len(arr) == 0 && !allowEmpty {
			return nil, &scimPatchErr{scimType: "invalidValue", detail: "SCIM Group members array must not be empty"}
		}
		ids := make([]string, 0, len(arr))
		for idx, item := range arr {
			v := strings.TrimSpace(item.Value)
			if v == "" {
				return nil, &scimPatchErr{scimType: "invalidValue", detail: fmt.Sprintf("SCIM Group members[%d].value must be a non-empty string", idx)}
			}
			ids = append(ids, v)
		}
		return ids, nil
	}
	if trimmed[0] == '{' {
		var single struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(trimmed, &single); err != nil || strings.TrimSpace(single.Value) == "" {
			return nil, &scimPatchErr{scimType: "invalidValue", detail: "SCIM Group member object requires non-empty string value"}
		}
		return []string{strings.TrimSpace(single.Value)}, nil
	}
	return nil, &scimPatchErr{scimType: "invalidValue", detail: "SCIM Group members value must be a JSON array or member object"}
}

func parseStrictSCIMGroupMemberRemoveFilter(rawPath string) (string, bool) {
	trimmed := strings.TrimSpace(rawPath)
	lower := strings.ToLower(trimmed)
	lower = strings.TrimPrefix(lower, "urn:ietf:params:scim:schemas:core:2.0:group:")
	if !strings.HasPrefix(lower, "members[") || !strings.HasSuffix(lower, "]") {
		return "", false
	}
	// Slice from original trimmed string after "members[" to preserve target value characters cleanly.
	idxOpen := strings.IndexByte(trimmed, '[')
	idxClose := strings.LastIndexByte(trimmed, ']')
	if idxOpen < 0 || idxClose <= idxOpen+1 {
		return "", false
	}
	inner := strings.TrimSpace(trimmed[idxOpen+1 : idxClose])
	tokens, err := lexSCIMFilter(inner)
	if err != nil || len(tokens) != 4 {
		return "", false
	}
	if tokens[0].kind != scimTokIdent || !strings.EqualFold(tokens[0].val, "value") {
		return "", false
	}
	if tokens[1].kind != scimTokIdent || !strings.EqualFold(tokens[1].val, "eq") {
		return "", false
	}
	if tokens[2].kind != scimTokString || strings.TrimSpace(tokens[2].val) == "" {
		return "", false
	}
	if tokens[3].kind != scimTokEOF {
		return "", false
	}
	return strings.TrimSpace(tokens[2].val), true
}

func validateAndStageSCIMGroupPatch(
	ops []scimPatchOperation,
	matched postgres.ScimExternalIdentityRecord,
) (nextDisplay, nextExtID string, memberSet map[string]bool, pErr *scimPatchErr) {
	if len(ops) == 0 {
		return "", "", nil, &scimPatchErr{scimType: "invalidSyntax", detail: "SCIM PatchOp Operations array must not be empty"}
	}
	nextDisplay = matched.DisplayLabel
	nextExtID = matched.ScimExternalID
	memberSet = make(map[string]bool, len(matched.MemberIDs))
	for _, mid := range matched.MemberIDs {
		memberSet[strings.ToLower(strings.TrimSpace(mid))] = true
	}

	applyGroupAttr := func(opLower, rawPath string, rawVal json.RawMessage) *scimPatchErr {
		trimmedVal := bytes.TrimSpace(rawVal)
		if len(trimmedVal) == 0 {
			return &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("SCIM Group PATCH attribute %q requires a value", rawPath)}
		}
		pathLower := strings.ToLower(strings.TrimSpace(rawPath))
		pathLower = strings.TrimPrefix(pathLower, "urn:ietf:params:scim:schemas:core:2.0:group:")
		switch pathLower {
		case "displayname":
			sv, err := decodeStrictSCIMNonEmptyString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			nextDisplay = sv
		case "externalid":
			sv, err := decodeStrictSCIMNonEmptyString(trimmedVal, rawPath)
			if err != nil {
				return err
			}
			nextExtID = sv
		case "members":
			ids, err := parseStrictSCIMGroupMemberIDs(trimmedVal, opLower == "replace")
			if err != nil {
				return err
			}
			if opLower == "replace" {
				memberSet = make(map[string]bool, len(ids))
			}
			for _, mid := range ids {
				memberSet[strings.ToLower(strings.TrimSpace(mid))] = true
			}
		default:
			return &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("unknown or unsupported SCIM Group PATCH path %q", rawPath)}
		}
		return nil
	}

	for idx, op := range ops {
		opLower := strings.ToLower(strings.TrimSpace(op.Op))
		pathTrimmed := strings.TrimSpace(op.Path)
		pathLower := strings.ToLower(pathTrimmed)
		pathLower = strings.TrimPrefix(pathLower, "urn:ietf:params:scim:schemas:core:2.0:group:")

		switch opLower {
		case "add", "replace":
			trimmedVal := bytes.TrimSpace(op.Value)
			if len(trimmedVal) == 0 {
				return "", "", nil, &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("SCIM Group PATCH Operations[%d] (%s) requires a value", idx, opLower)}
			}
			if pathTrimmed == "" {
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(trimmedVal, &obj); err != nil || len(obj) == 0 {
					return "", "", nil, &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("SCIM Group PATCH Operations[%d] without path requires a non-empty JSON object value", idx)}
				}
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if err := applyGroupAttr(opLower, k, obj[k]); err != nil {
						return "", "", nil, err
					}
				}
			} else {
				if err := applyGroupAttr(opLower, pathTrimmed, trimmedVal); err != nil {
					return "", "", nil, err
				}
			}
		case "remove":
			if pathTrimmed == "" {
				return "", "", nil, &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("SCIM Group PATCH Operations[%d] remove requires a target path", idx)}
			}
			if strings.HasPrefix(pathLower, "members[") {
				target, ok := parseStrictSCIMGroupMemberRemoveFilter(pathTrimmed)
				if !ok {
					return "", "", nil, &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("malformed SCIM Group member filter path %q", pathTrimmed)}
				}
				for cur := range memberSet {
					if strings.EqualFold(cur, target) {
						delete(memberSet, cur)
					}
				}
			} else if pathLower == "members" {
				trimmedVal := bytes.TrimSpace(op.Value)
				if len(trimmedVal) == 0 || string(trimmedVal) == "null" || string(trimmedVal) == "[]" {
					memberSet = make(map[string]bool)
				} else {
					ids, err := parseStrictSCIMGroupMemberIDs(trimmedVal, false)
					if err != nil {
						return "", "", nil, err
					}
					for _, mid := range ids {
						delete(memberSet, strings.ToLower(strings.TrimSpace(mid)))
					}
				}
			} else if pathLower == "id" || pathLower == "displayname" || pathLower == "externalid" {
				return "", "", nil, &scimPatchErr{scimType: "mutability", detail: fmt.Sprintf("SCIM Group attribute %q cannot be removed", pathTrimmed)}
			} else {
				return "", "", nil, &scimPatchErr{scimType: "invalidPath", detail: fmt.Sprintf("unknown or unsupported SCIM Group PATCH path %q", pathTrimmed)}
			}
		default:
			return "", "", nil, &scimPatchErr{scimType: "invalidSyntax", detail: fmt.Sprintf("unsupported SCIM PATCH op %q in Operations[%d]", op.Op, idx)}
		}
	}

	return nextDisplay, nextExtID, memberSet, nil
}

func parseSCIMPagination(r *http.Request) (startIndex int, count int) {
	startIndex = 1
	count = 100
	if rawStart := strings.TrimSpace(r.URL.Query().Get("startIndex")); rawStart != "" {
		if parsed, err := strconv.Atoi(rawStart); err == nil && parsed >= 1 {
			startIndex = parsed
		}
	}
	if rawCount := strings.TrimSpace(r.URL.Query().Get("count")); rawCount != "" {
		if parsed, err := strconv.Atoi(rawCount); err == nil {
			if parsed <= 0 {
				count = 0
			} else if parsed > maxSCIMPageResults {
				count = maxSCIMPageResults
			} else {
				count = parsed
			}
		}
	}
	return startIndex, count
}

func sliceSCIMWindow[T any](items []T, startIndex, count int) []T {
	if count == 0 || len(items) == 0 {
		return nil
	}
	startIdx0 := startIndex - 1
	if startIdx0 >= len(items) {
		return nil
	}
	endIdx0 := min(len(items), startIdx0+count)
	return items[startIdx0:endIdx0]
}

func (s *ControlPlaneServer) appendSCIMAudit(ctx context.Context, sess postgres.SessionContext, tenantID string, caller CallerPrincipal, action, targetURI string, detail map[string]any) error {
	if s.State.PGStore != nil {
		_, err := s.State.AppendAuditContext(ctx, sess, tenantID, caller, action, targetURI, detail)
		return err
	}
	s.State.mu.Lock()
	s.State.appendAuditLocked(tenantID, caller, action, targetURI, detail)
	s.State.mu.Unlock()
	return nil
}

func (s *ControlPlaneServer) mountSCIMv2Endpoints(mux *http.ServeMux) {
	serveServiceProviderConfig := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		if _, _, err := s.authenticateSCIMRequest(r.Context(), r); err != nil {
			writeSCIMError(w, http.StatusUnauthorized, "", err.Error())
			return
		}
		writeSCIMJSON(w, http.StatusOK, map[string]any{
			"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
			"patch":          map[string]any{"supported": true},
			"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter":         map[string]any{"supported": true, "maxResults": maxSCIMPageResults},
			"changePassword": map[string]any{"supported": false},
			"sort":           map[string]any{"supported": false},
			"etag":           map[string]any{"supported": false},
			"authenticationSchemes": []map[string]any{
				{
					"type":        "oauthbearertoken",
					"name":        "OpenMSP Tenant-Scoped SCIM 2.0 Bearer Token",
					"description": "SHA-256-hashed tenant-fenced SCIM 2.0 bearer token issued via PartyService.CreateScimToken",
					"primary":     true,
				},
			},
		})
	}

	serveSchemas := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		if _, _, err := s.authenticateSCIMRequest(r.Context(), r); err != nil {
			writeSCIMError(w, http.StatusUnauthorized, "", err.Error())
			return
		}
		writeSCIMJSON(w, http.StatusOK, map[string]any{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": 2,
			"Resources": []map[string]any{
				{"id": "urn:ietf:params:scim:schemas:core:2.0:User", "name": "User"},
				{"id": "urn:ietf:params:scim:schemas:core:2.0:Group", "name": "Group"},
			},
		})
	}

	serveResourceTypes := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		if _, _, err := s.authenticateSCIMRequest(r.Context(), r); err != nil {
			writeSCIMError(w, http.StatusUnauthorized, "", err.Error())
			return
		}
		writeSCIMJSON(w, http.StatusOK, map[string]any{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": 2,
			"Resources": []map[string]any{
				{"id": "User", "name": "User", "endpoint": "/Users", "schema": "urn:ietf:params:scim:schemas:core:2.0:User"},
				{"id": "Group", "name": "Group", "endpoint": "/Groups", "schema": "urn:ietf:params:scim:schemas:core:2.0:Group"},
			},
		})
	}

	handleUsers := func(w http.ResponseWriter, r *http.Request, subPath string) {
		ctx := r.Context()
		tenantID, tokenID, authErr := s.authenticateSCIMRequest(ctx, r)
		if authErr != nil {
			writeSCIMError(w, http.StatusUnauthorized, "", authErr.Error())
			return
		}
		provID, _ := s.State.ProviderIDs()
		sess := scimSystemSession(provID, tenantID, tokenID)
		caller := scimSystemCaller(tenantID, tokenID)

		if subPath == "" {
			switch r.Method {
			case http.MethodGet:
				filterExpr, fErr := parseSCIMFilter(r.URL.Query().Get("filter"), scimUserFilterSchema, "urn:ietf:params:scim:schemas:core:2.0:user:")
				if fErr != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidFilter", fErr.Error())
					return
				}
				records, err := s.listSCIMIdentities(ctx, sess, tenantID, "User")
				if err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
				sort.Slice(records, func(i, j int) bool {
					return records[i].InternalEntityID < records[j].InternalEntityID
				})
				startIndex, count := parseSCIMPagination(r)

				resolvedCache := make(map[string]*v1.ResolvedSubject)
				var matchedRecords []postgres.ScimExternalIdentityRecord

				if filterExpr == nil {
					matchedRecords = records
				} else if !filterExpr.needsResolvedSubject() {
					// Pre-filter in O(N) metadata BEFORE KMS DEK unwrapping when filter only inspects id/externalId/active.
					for _, rec := range records {
						if evalSCIMUserFilter(filterExpr, rec, nil) {
							matchedRecords = append(matchedRecords, rec)
						}
					}
				} else {
					candidates := records
					// Fast-path exact email equality lookup via blind HMAC when root expression is `userName eq "<email>"` or `emails.value eq "<email>"`.
					if attrNode, ok := filterExpr.(*scimFilterAttr); ok && attrNode.op == "eq" &&
						(attrNode.attr == "username" || attrNode.attr == "emails.value") &&
						strings.Contains(attrNode.strVal, "@") {
						var hmacTargetSubj string
						emailHMAC := crypto.BlindEmailHMAC(s.State.emailPepper, tenantID, strings.ToLower(strings.TrimSpace(attrNode.strVal)))
						if s.State.PGStore != nil {
							if sid, hErr := s.State.PGStore.FindSubjectPseudonymByEmailHMAC(ctx, sess, tenantID, emailHMAC); hErr == nil {
								hmacTargetSubj = sid
							}
						} else {
							s.State.mu.RLock()
							for sid, entry := range s.State.subjects[tenantID] {
								if entry != nil && entry.EmailHMAC == emailHMAC {
									hmacTargetSubj = sid
									break
								}
							}
							s.State.mu.RUnlock()
						}
						var narrowed []postgres.ScimExternalIdentityRecord
						for _, rec := range records {
							if (hmacTargetSubj != "" && rec.InternalEntityID == hmacTargetSubj) ||
								(attrNode.attr == "username" && strings.EqualFold(rec.ScimExternalID, attrNode.strVal)) {
								narrowed = append(narrowed, rec)
							}
						}
						candidates = narrowed
					}

					for _, rec := range candidates {
						res := s.resolveSubjectForSCIM(ctx, sess, tenantID, rec.InternalEntityID)
						resolvedCache[rec.InternalEntityID] = res
						if evalSCIMUserFilter(filterExpr, rec, res) {
							matchedRecords = append(matchedRecords, rec)
						}
					}
				}

				totalResults := len(matchedRecords)
				pageSlice := sliceSCIMWindow(matchedRecords, startIndex, count)
				resources := make([]map[string]any, 0, len(pageSlice))
				for _, rec := range pageSlice {
					resolved, cached := resolvedCache[rec.InternalEntityID]
					if !cached {
						resolved = s.resolveSubjectForSCIM(ctx, sess, tenantID, rec.InternalEntityID)
					}
					resources = append(resources, formatSCIMUserResource(rec, resolved))
				}
				writeSCIMJSON(w, http.StatusOK, map[string]any{
					"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
					"totalResults": totalResults,
					"startIndex":   startIndex,
					"itemsPerPage": len(resources),
					"Resources":    resources,
				})
				return

			case http.MethodPost:
				r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyLen)
				var in scimUserPayload
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM User JSON")
					return
				}
				extID, email, displayName, active := extractSCIMUserFields(in, true)
				if extID == "" {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName, externalId, or primary email is required")
					return
				}
				// Canonicalize SCIM subject pseudonym identically to OIDC JWT `sub` (`M5-P0-02`)!
				subjID := id.CanonicalOrV5("actor", extID)
				resolved, uErr := s.upsertSubjectForSCIM(ctx, sess, tenantID, subjID, extID, email, displayName)
				if uErr != nil {
					if isPostgresUniqueViolation(uErr) {
						writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId or email already exists")
						return
					}
					writeSCIMError(w, http.StatusInternalServerError, "", uErr.Error())
					return
				}
				if conflict, cErr := s.checkSCIMExternalIDConflict(ctx, sess, tenantID, "User", extID, resolved.SubjectPseudonymId); cErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", cErr.Error())
					return
				} else if conflict {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId is already bound to another subject")
					return
				}
				rec, sErr := s.saveSCIMIdentity(ctx, sess, postgres.ScimExternalIdentityRecord{
					TenantID:         tenantID,
					ResourceKind:     "User",
					ScimExternalID:   extID,
					InternalEntityID: resolved.SubjectPseudonymId,
					DisplayLabel:     displayName,
					Active:           active,
				})
				if sErr != nil {
					if isPostgresUniqueViolation(sErr) {
						writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId already exists")
						return
					}
					writeSCIMError(w, http.StatusInternalServerError, "", sErr.Error())
					return
				}
				if !active {
					if dErr := s.deprovisionSCIMSubject(ctx, tenantID, tokenID, resolved.SubjectPseudonymId); dErr != nil {
						writeSCIMError(w, http.StatusInternalServerError, "", dErr.Error())
						return
					}
				} else {
					if aErr := s.appendSCIMAudit(ctx, sess, tenantID, caller, "scim.user_provisioned", "openmsp://subject/"+resolved.SubjectPseudonymId, map[string]any{"scim_external_id": extID}); aErr != nil {
						writeSCIMError(w, http.StatusInternalServerError, "", aErr.Error())
						return
					}
				}
				w.Header().Set("Location", "/scim/v2/Users/"+rec.InternalEntityID)
				writeSCIMJSON(w, http.StatusCreated, formatSCIMUserResource(rec, resolved))
				return

			default:
				writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
				return
			}
		}

		// Single User `/scim/v2/Users/{id}` via indexed point lookup (`M5-P1-04`)
		if strings.Contains(subPath, "/") {
			writeSCIMError(w, http.StatusNotFound, "", "SCIM User resource not found")
			return
		}
		matched, err := s.lookupSCIMIdentityByIDOrEntity(ctx, sess, tenantID, "User", subPath)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
			return
		}
		if matched == nil {
			writeSCIMError(w, http.StatusNotFound, "", "SCIM User not found")
			return
		}

		switch r.Method {
		case http.MethodGet:
			resolved := s.resolveSubjectForSCIM(ctx, sess, tenantID, matched.InternalEntityID)
			writeSCIMJSON(w, http.StatusOK, formatSCIMUserResource(*matched, resolved))
			return

		case http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyLen)
			var in scimUserPayload
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM User JSON")
				return
			}
			// Preserve `matched.Active` when `active` is omitted on PUT (`M5-P2-01`)
			extID, email, displayName, active := extractSCIMUserFields(in, matched.Active)
			if extID == "" {
				extID = matched.ScimExternalID
			}
			if displayName == "" {
				displayName = matched.DisplayLabel
			}
			if conflict, cErr := s.checkSCIMExternalIDConflict(ctx, sess, tenantID, "User", extID, matched.InternalEntityID); cErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", cErr.Error())
				return
			} else if conflict {
				writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId already exists")
				return
			}
			if email == "" {
				if curRes := s.resolveSubjectForSCIM(ctx, sess, tenantID, matched.InternalEntityID); curRes != nil {
					email = curRes.Email
				}
			}
			resolved, uErr := s.upsertSubjectForSCIM(ctx, sess, tenantID, matched.InternalEntityID, extID, email, displayName)
			if uErr != nil {
				if isPostgresUniqueViolation(uErr) {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User email or externalId already exists")
					return
				}
				writeSCIMError(w, http.StatusInternalServerError, "", uErr.Error())
				return
			}
			matched.ScimExternalID = extID
			matched.DisplayLabel = displayName
			matched.Active = active
			saved, sErr := s.saveSCIMIdentity(ctx, sess, *matched)
			if sErr != nil {
				if isPostgresUniqueViolation(sErr) {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId already exists")
					return
				}
				writeSCIMError(w, http.StatusInternalServerError, "", sErr.Error())
				return
			}
			if !active {
				if dErr := s.deprovisionSCIMSubject(ctx, tenantID, tokenID, saved.InternalEntityID); dErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", dErr.Error())
					return
				}
			}
			writeSCIMJSON(w, http.StatusOK, formatSCIMUserResource(saved, resolved))
			return

		case http.MethodPatch:
			r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyLen)
			var patchReq struct {
				Operations []scimPatchOperation `json:"Operations"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patchReq); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM PatchOp JSON")
				return
			}
			resolved := s.resolveSubjectForSCIM(ctx, sess, tenantID, matched.InternalEntityID)
			prevEmail := ""
			if resolved != nil {
				prevEmail = resolved.Email
			}
			newActive, newExtID, newDisplay, newEmail, pErr := validateAndStageSCIMUserPatch(patchReq.Operations, *matched, resolved)
			if pErr != nil {
				writeSCIMError(w, http.StatusBadRequest, pErr.scimType, pErr.detail)
				return
			}
			if conflict, cErr := s.checkSCIMExternalIDConflict(ctx, sess, tenantID, "User", newExtID, matched.InternalEntityID); cErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", cErr.Error())
				return
			} else if conflict {
				writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId already exists")
				return
			}
			if newDisplay != matched.DisplayLabel || newExtID != matched.ScimExternalID || newEmail != prevEmail {
				var uErr error
				resolved, uErr = s.upsertSubjectForSCIM(ctx, sess, tenantID, matched.InternalEntityID, newExtID, newEmail, newDisplay)
				if uErr != nil {
					if isPostgresUniqueViolation(uErr) {
						writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User email or externalId already exists")
						return
					}
					writeSCIMError(w, http.StatusInternalServerError, "", uErr.Error())
					return
				}
			}
			matched.ScimExternalID = newExtID
			matched.DisplayLabel = newDisplay
			matched.Active = newActive
			saved, sErr := s.saveSCIMIdentity(ctx, sess, *matched)
			if sErr != nil {
				if isPostgresUniqueViolation(sErr) {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId already exists")
					return
				}
				writeSCIMError(w, http.StatusInternalServerError, "", sErr.Error())
				return
			}
			if !newActive {
				if dErr := s.deprovisionSCIMSubject(ctx, tenantID, tokenID, saved.InternalEntityID); dErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", dErr.Error())
					return
				}
			}
			writeSCIMJSON(w, http.StatusOK, formatSCIMUserResource(saved, resolved))
			return

		case http.MethodDelete:
			if dErr := s.deprovisionSCIMSubject(ctx, tenantID, tokenID, matched.InternalEntityID); dErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", dErr.Error())
				return
			}
			if s.State.PGStore != nil {
				if err := s.State.PGStore.DeleteScimExternalIdentity(ctx, sess, tenantID, "User", matched.InternalEntityID); err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
			} else {
				s.State.mu.Lock()
				list := s.State.scimExternalIds[tenantID]
				for idx, rec := range list {
					if rec.ResourceKind == "User" && rec.InternalEntityID == matched.InternalEntityID {
						s.State.scimExternalIds[tenantID] = append(list[:idx], list[idx+1:]...)
						break
					}
				}
				s.State.mu.Unlock()
			}
			w.WriteHeader(http.StatusNoContent)
			return

		default:
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
	}

	handleGroups := func(w http.ResponseWriter, r *http.Request, subPath string) {
		ctx := r.Context()
		tenantID, tokenID, authErr := s.authenticateSCIMRequest(ctx, r)
		if authErr != nil {
			writeSCIMError(w, http.StatusUnauthorized, "", authErr.Error())
			return
		}
		provID, _ := s.State.ProviderIDs()
		sess := scimSystemSession(provID, tenantID, tokenID)
		caller := scimSystemCaller(tenantID, tokenID)

		type scimGroupPayload struct {
			ExternalID  string `json:"externalId"`
			DisplayName string `json:"displayName"`
			Members     []struct {
				Value string `json:"value"`
			} `json:"members"`
		}

		upsertTeamForGroup := func(teamID, displayName string) error {
			baseSlug := slugifySCIMGroupName(displayName, teamID)
			tm := &v1.Team{
				Id:          teamID,
				TenantId:    tenantID,
				Slug:        baseSlug,
				DisplayName: displayName,
			}
			if s.State.PGStore != nil {
				return s.State.PGStore.UpsertTeamForSCIMGroup(ctx, sess, tm)
			}
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			slugTakenByOther := false
			for _, existing := range s.State.teams[tenantID] {
				if existing != nil && existing.Slug == baseSlug && existing.Id != teamID {
					slugTakenByOther = true
					break
				}
			}
			effSlug := baseSlug
			if slugTakenByOther {
				shortID := strings.ReplaceAll(strings.ToLower(teamID), "-", "")
				if len(shortID) > 6 {
					shortID = shortID[:6]
				}
				effSlug = baseSlug + "-" + shortID
			}
			for idx, existing := range s.State.teams[tenantID] {
				if existing != nil && existing.Id == teamID {
					existing.Slug = effSlug
					existing.DisplayName = displayName
					s.State.teams[tenantID][idx] = existing
					return nil
				}
			}
			tm.Slug = effSlug
			tm.CreatedAt = timestamppb.Now()
			s.State.teams[tenantID] = append(s.State.teams[tenantID], tm)
			return nil
		}

		if subPath == "" {
			switch r.Method {
			case http.MethodGet:
				filterExpr, fErr := parseSCIMFilter(r.URL.Query().Get("filter"), scimGroupFilterSchema, "urn:ietf:params:scim:schemas:core:2.0:group:")
				if fErr != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidFilter", fErr.Error())
					return
				}
				records, err := s.listSCIMIdentities(ctx, sess, tenantID, "Group")
				if err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
				sort.Slice(records, func(i, j int) bool {
					return records[i].InternalEntityID < records[j].InternalEntityID
				})
				startIndex, count := parseSCIMPagination(r)
				var matched []postgres.ScimExternalIdentityRecord
				for _, rec := range records {
					if evalSCIMGroupFilter(filterExpr, rec) {
						matched = append(matched, rec)
					}
				}
				totalResults := len(matched)
				pageSlice := sliceSCIMWindow(matched, startIndex, count)
				resources := make([]map[string]any, 0, len(pageSlice))
				for _, rec := range pageSlice {
					resources = append(resources, formatSCIMGroupResource(rec))
				}
				writeSCIMJSON(w, http.StatusOK, map[string]any{
					"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
					"totalResults": totalResults,
					"startIndex":   startIndex,
					"itemsPerPage": len(resources),
					"Resources":    resources,
				})
				return

			case http.MethodPost:
				r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyLen)
				var in scimGroupPayload
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM Group JSON")
					return
				}
				disp := strings.TrimSpace(in.DisplayName)
				if disp == "" {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
					return
				}
				extID := strings.TrimSpace(in.ExternalID)
				if extID == "" {
					extID = disp
				}
				var rawMembers []string
				for _, m := range in.Members {
					rawMembers = append(rawMembers, m.Value)
				}
				members, userActivity, vErr := s.validateAndCanonicalizeSCIMGroupMembers(ctx, sess, tenantID, rawMembers)
				if vErr != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", vErr.Error())
					return
				}
				teamID := id.DeterministicV5(fmt.Sprintf("scim-group:%s:%s", tenantID, strings.ToLower(extID)))
				prevExisting, _ := s.lookupSCIMIdentityByIDOrEntity(ctx, sess, tenantID, "Group", teamID)
				if tErr := upsertTeamForGroup(teamID, disp); tErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", tErr.Error())
					return
				}
				rec, sErr := s.saveSCIMIdentity(ctx, sess, postgres.ScimExternalIdentityRecord{
					TenantID:         tenantID,
					ResourceKind:     "Group",
					ScimExternalID:   extID,
					InternalEntityID: teamID,
					DisplayLabel:     disp,
					Active:           true,
					MemberIDs:        members,
				})
				if sErr != nil {
					if isPostgresUniqueViolation(sErr) {
						writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM Group externalId already exists")
						return
					}
					writeSCIMError(w, http.StatusInternalServerError, "", sErr.Error())
					return
				}
				if rErr := s.reconcileSCIMGroupMembershipsAndRoles(ctx, tenantID, tokenID, prevExisting, &rec, userActivity); rErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", rErr.Error())
					return
				}
				if aErr := s.appendSCIMAudit(ctx, sess, tenantID, caller, "scim.group_provisioned", "openmsp://team/"+rec.InternalEntityID, map[string]any{
					"scim_external_id": extID,
					"display_name":     disp,
					"member_count":     len(members),
				}); aErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", aErr.Error())
					return
				}
				w.Header().Set("Location", "/scim/v2/Groups/"+rec.InternalEntityID)
				writeSCIMJSON(w, http.StatusCreated, formatSCIMGroupResource(rec))
				return

			default:
				writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
				return
			}
		}

		// Single Group `/scim/v2/Groups/{id}` via indexed point lookup (`M5-P1-04`)
		if strings.Contains(subPath, "/") {
			writeSCIMError(w, http.StatusNotFound, "", "SCIM Group resource not found")
			return
		}
		matched, err := s.lookupSCIMIdentityByIDOrEntity(ctx, sess, tenantID, "Group", subPath)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
			return
		}
		if matched == nil {
			writeSCIMError(w, http.StatusNotFound, "", "SCIM Group not found")
			return
		}
		prevCopy := *matched
		prevCopy.MemberIDs = append([]string(nil), matched.MemberIDs...)

		switch r.Method {
		case http.MethodGet:
			writeSCIMJSON(w, http.StatusOK, formatSCIMGroupResource(*matched))
			return

		case http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyLen)
			var in scimGroupPayload
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM Group JSON")
				return
			}
			disp := strings.TrimSpace(in.DisplayName)
			if disp == "" {
				disp = matched.DisplayLabel
			}
			nextExtID := matched.ScimExternalID
			if strings.TrimSpace(in.ExternalID) != "" {
				nextExtID = strings.TrimSpace(in.ExternalID)
			}
			if conflict, cErr := s.checkSCIMExternalIDConflict(ctx, sess, tenantID, "Group", nextExtID, matched.InternalEntityID); cErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", cErr.Error())
				return
			} else if conflict {
				writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM Group externalId already exists")
				return
			}
			var rawMembers []string
			for _, m := range in.Members {
				rawMembers = append(rawMembers, m.Value)
			}
			members, userActivity, vErr := s.validateAndCanonicalizeSCIMGroupMembers(ctx, sess, tenantID, rawMembers)
			if vErr != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", vErr.Error())
				return
			}
			if tErr := upsertTeamForGroup(matched.InternalEntityID, disp); tErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", tErr.Error())
				return
			}
			matched.DisplayLabel = disp
			matched.ScimExternalID = nextExtID
			matched.MemberIDs = members
			saved, sErr := s.saveSCIMIdentity(ctx, sess, *matched)
			if sErr != nil {
				if isPostgresUniqueViolation(sErr) {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM Group externalId already exists")
					return
				}
				writeSCIMError(w, http.StatusInternalServerError, "", sErr.Error())
				return
			}
			if rErr := s.reconcileSCIMGroupMembershipsAndRoles(ctx, tenantID, tokenID, &prevCopy, &saved, userActivity); rErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", rErr.Error())
				return
			}
			if aErr := s.appendSCIMAudit(ctx, sess, tenantID, caller, "scim.group_updated", "openmsp://team/"+saved.InternalEntityID, map[string]any{
				"display_name": saved.DisplayLabel,
				"member_count": len(saved.MemberIDs),
			}); aErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", aErr.Error())
				return
			}
			writeSCIMJSON(w, http.StatusOK, formatSCIMGroupResource(saved))
			return

		case http.MethodPatch:
			r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodyLen)
			var patchReq struct {
				Operations []scimPatchOperation `json:"Operations"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patchReq); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM PatchOp JSON")
				return
			}
			nextDisplay, nextExtID, memberSet, pErr := validateAndStageSCIMGroupPatch(patchReq.Operations, *matched)
			if pErr != nil {
				writeSCIMError(w, http.StatusBadRequest, pErr.scimType, pErr.detail)
				return
			}
			if nextExtID != matched.ScimExternalID {
				if conflict, cErr := s.checkSCIMExternalIDConflict(ctx, sess, tenantID, "Group", nextExtID, matched.InternalEntityID); cErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", cErr.Error())
					return
				} else if conflict {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM Group externalId already exists")
					return
				}
			}
			var nextList []string
			for mid := range memberSet {
				nextList = append(nextList, mid)
			}
			members, userActivity, vErr := s.validateAndCanonicalizeSCIMGroupMembers(ctx, sess, tenantID, nextList)
			if vErr != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidValue", vErr.Error())
				return
			}
			if nextDisplay != matched.DisplayLabel {
				if tErr := upsertTeamForGroup(matched.InternalEntityID, nextDisplay); tErr != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", tErr.Error())
					return
				}
			}
			matched.DisplayLabel = nextDisplay
			matched.ScimExternalID = nextExtID
			matched.MemberIDs = members
			saved, sErr := s.saveSCIMIdentity(ctx, sess, *matched)
			if sErr != nil {
				if isPostgresUniqueViolation(sErr) {
					writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM Group externalId already exists")
					return
				}
				writeSCIMError(w, http.StatusInternalServerError, "", sErr.Error())
				return
			}
			if rErr := s.reconcileSCIMGroupMembershipsAndRoles(ctx, tenantID, tokenID, &prevCopy, &saved, userActivity); rErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", rErr.Error())
				return
			}
			if aErr := s.appendSCIMAudit(ctx, sess, tenantID, caller, "scim.group_patched", "openmsp://team/"+saved.InternalEntityID, map[string]any{
				"display_name": saved.DisplayLabel,
				"member_count": len(saved.MemberIDs),
			}); aErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", aErr.Error())
				return
			}
			writeSCIMJSON(w, http.StatusOK, formatSCIMGroupResource(saved))
			return

		case http.MethodDelete:
			if rErr := s.reconcileSCIMGroupMembershipsAndRoles(ctx, tenantID, tokenID, &prevCopy, nil, map[string]bool{}); rErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", rErr.Error())
				return
			}
			if s.State.PGStore != nil {
				if err := s.State.PGStore.DeleteScimExternalIdentity(ctx, sess, tenantID, "Group", matched.InternalEntityID); err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
				if err := s.State.PGStore.DeleteTeam(ctx, sess, tenantID, matched.InternalEntityID); err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
			} else {
				s.State.mu.Lock()
				list := s.State.scimExternalIds[tenantID]
				for idx, rec := range list {
					if rec.ResourceKind == "Group" && rec.InternalEntityID == matched.InternalEntityID {
						s.State.scimExternalIds[tenantID] = append(list[:idx], list[idx+1:]...)
						break
					}
				}
				tList := s.State.teams[tenantID]
				for idx, tm := range tList {
					if tm.Id == matched.InternalEntityID {
						s.State.teams[tenantID] = append(tList[:idx], tList[idx+1:]...)
						break
					}
				}
				s.State.mu.Unlock()
			}
			if aErr := s.appendSCIMAudit(ctx, sess, tenantID, caller, "scim.group_deleted", "openmsp://team/"+matched.InternalEntityID, map[string]any{
				"display_name": matched.DisplayLabel,
			}); aErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", aErr.Error())
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return

		default:
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
	}

	// Unified case-insensitive RFC 7644 `/scim/v2` & `/scim/v2/*` dispatcher returning `application/scim+json` errors (`M5-P1-15`)
	dispatchSCIM := func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/scim/v2")
		rel = strings.Trim(rel, "/")
		if rel == "" {
			serveServiceProviderConfig(w, r)
			return
		}
		var seg, rest string
		if slashIdx := strings.IndexByte(rel, '/'); slashIdx >= 0 {
			seg = rel[:slashIdx]
			rest = strings.Trim(rel[slashIdx+1:], "/")
		} else {
			seg = rel
		}
		switch strings.ToLower(seg) {
		case "serviceproviderconfig":
			if rest != "" {
				writeSCIMError(w, http.StatusNotFound, "", "SCIM endpoint not found")
				return
			}
			serveServiceProviderConfig(w, r)
		case "schemas":
			if rest != "" {
				writeSCIMError(w, http.StatusNotFound, "", "SCIM schema not found")
				return
			}
			serveSchemas(w, r)
		case "resourcetypes":
			if rest != "" {
				writeSCIMError(w, http.StatusNotFound, "", "SCIM resourceType not found")
				return
			}
			serveResourceTypes(w, r)
		case "users":
			handleUsers(w, r, rest)
		case "groups":
			handleGroups(w, r, rest)
		default:
			if _, _, err := s.authenticateSCIMRequest(r.Context(), r); err != nil {
				writeSCIMError(w, http.StatusUnauthorized, "", err.Error())
				return
			}
			writeSCIMError(w, http.StatusNotFound, "", fmt.Sprintf("unknown SCIM 2.0 resource endpoint %q", seg))
		}
	}

	mux.HandleFunc("/scim/v2", dispatchSCIM)
	mux.HandleFunc("/scim/v2/", dispatchSCIM)
}
