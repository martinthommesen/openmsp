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
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	scimMediaType        = "application/scim+json; charset=utf-8"
	maxSCIMBodyLen       = 1 << 20 // 1 MiB
	maxSCIMPageResults   = 200
	oidcClientCacheTTL   = 30 * time.Second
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
		return connect.NewResponse(&v1.CreateScimTokenResponse{
			Token:                saved,
			PlaintextBearerToken: plaintext,
			AuditSeal:            seal,
		}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	s.State.scimTokens[tenantID] = append(s.State.scimTokens[tenantID], &memScimTokenRecord{
		Meta:        proto.Clone(tok).(*v1.ScimToken),
		TokenSHA256: shaHex,
	})
	seal := s.State.appendAuditLocked(tenantID, caller, "scim.token_created", "openmsp://scim_token/"+tok.Id, map[string]any{"description": desc, "prefix": prefix})
	return connect.NewResponse(&v1.CreateScimTokenResponse{
		Token:                proto.Clone(tok).(*v1.ScimToken),
		PlaintextBearerToken: plaintext,
		AuditSeal:            seal,
	}), nil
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
		return connect.NewResponse(&v1.UpsertScimGroupRoleMappingResponse{Mapping: saved, AuditSeal: seal}), nil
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
	return connect.NewResponse(&v1.UpsertScimGroupRoleMappingResponse{Mapping: savedMapping, AuditSeal: seal}), nil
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

	s.State.RotateBrowserCacheNonce(ctx, subjectID)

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
		parsed, pErr := strconv.ParseBool(strings.TrimSpace(s))
		if pErr == nil {
			return parsed, true
		}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil {
		for k, v := range obj {
			if strings.EqualFold(k, "active") {
				return parseSCIMPatchBool(v)
			}
		}
	}
	return false, false
}

func formatSCIMUserResource(rec postgres.ScimExternalIdentityRecord, resolved *v1.ResolvedSubject) map[string]any {
	userName := rec.DisplayLabel
	displayName := rec.DisplayLabel
	email := ""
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
	out := map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"id":          rec.InternalEntityID,
		"externalId":  rec.ScimExternalID,
		"userName":    userName,
		"displayName": displayName,
		"active":      rec.Active,
		"meta": map[string]any{
			"resourceType": "User",
			"created":      rec.CreatedAt.UTC().Format(time.RFC3339),
			"lastModified": rec.UpdatedAt.UTC().Format(time.RFC3339),
			"location":     "/scim/v2/Users/" + rec.InternalEntityID,
		},
	}
	if email != "" {
		out["emails"] = []map[string]any{
			{"value": email, "primary": true, "type": "work"},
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
	var existingDEK []byte
	if cur := s.State.subjects[tenantID][subjectID]; cur != nil && len(cur.DEK) > 0 {
		existingDEK = cur.DEK
	}
	if len(existingDEK) == 0 {
		existingDEK = make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, existingDEK)
	}
	resolved := &v1.ResolvedSubject{
		SubjectPseudonymId: subjectID,
		DisplayName:        displayName,
		Email:              email,
	}
	s.State.subjects[tenantID][subjectID] = &subjectVaultEntry{
		Resolved:  resolved,
		EmailHMAC: emailHMAC,
		DEK:       existingDEK,
	}
	return proto.Clone(resolved).(*v1.ResolvedSubject), nil
}

func parseSCIMFilterEq(filter string) (attr string, val string) {
	trimmed := strings.TrimSpace(filter)
	if trimmed == "" {
		return "", ""
	}
	parts := strings.Fields(trimmed)
	if len(parts) >= 3 && strings.EqualFold(parts[1], "eq") {
		rawVal := strings.Join(parts[2:], " ")
		rawVal = strings.Trim(rawVal, `"'`)
		return strings.ToLower(parts[0]), rawVal
	}
	return "", ""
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
				records, err := s.listSCIMIdentities(ctx, sess, tenantID, "User")
				if err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
				fAttr, fVal := parseSCIMFilterEq(r.URL.Query().Get("filter"))
				startIndex, count := parseSCIMPagination(r)

				// Pre-filter in O(1)/O(N) metadata BEFORE KMS DEK unwrapping (`M5-P1-04`)
				var matchedRecords []postgres.ScimExternalIdentityRecord
				switch fAttr {
				case "":
					matchedRecords = records
				case "externalid":
					for _, rec := range records {
						if strings.EqualFold(rec.ScimExternalID, fVal) {
							matchedRecords = append(matchedRecords, rec)
						}
					}
				case "username":
					var hmacTargetSubj string
					if strings.Contains(fVal, "@") {
						emailHMAC := crypto.BlindEmailHMAC(s.State.emailPepper, tenantID, strings.ToLower(strings.TrimSpace(fVal)))
						if s.State.PGStore != nil {
							if sid, fErr := s.State.PGStore.FindSubjectPseudonymByEmailHMAC(ctx, sess, tenantID, emailHMAC); fErr == nil {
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
					}
					for _, rec := range records {
						if (hmacTargetSubj != "" && rec.InternalEntityID == hmacTargetSubj) ||
							strings.EqualFold(rec.ScimExternalID, fVal) ||
							strings.EqualFold(rec.DisplayLabel, fVal) {
							matchedRecords = append(matchedRecords, rec)
						}
					}
				default:
					matchedRecords = records
				}

				totalResults := len(matchedRecords)
				pageSlice := sliceSCIMWindow(matchedRecords, startIndex, count)
				resources := make([]map[string]any, 0, len(pageSlice))
				for _, rec := range pageSlice {
					resolved := s.resolveSubjectForSCIM(ctx, sess, tenantID, rec.InternalEntityID)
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
				Operations []struct {
					Op    string          `json:"op"`
					Path  string          `json:"path"`
					Value json.RawMessage `json:"value"`
				} `json:"Operations"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patchReq); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM PatchOp JSON")
				return
			}
			resolved := s.resolveSubjectForSCIM(ctx, sess, tenantID, matched.InternalEntityID)
			newActive := matched.Active
			newDisplay := matched.DisplayLabel
			newExtID := matched.ScimExternalID
			newEmail := ""
			var givenName, familyName string
			if resolved != nil {
				newEmail = resolved.Email
				if resolved.DisplayName != "" {
					newDisplay = resolved.DisplayName
				}
			}
			for _, op := range patchReq.Operations {
				opLower := strings.ToLower(strings.TrimSpace(op.Op))
				pathLower := strings.ToLower(strings.TrimSpace(op.Path))
				if opLower != "replace" && opLower != "add" && opLower != "" {
					continue
				}
				switch pathLower {
				case "active":
					if b, ok := parseSCIMPatchBool(op.Value); ok {
						newActive = b
					}
				case "displayname", "name.formatted":
					var sVal string
					if json.Unmarshal(op.Value, &sVal) == nil && strings.TrimSpace(sVal) != "" {
						newDisplay = strings.TrimSpace(sVal)
					}
				case "name.givenname":
					_ = json.Unmarshal(op.Value, &givenName)
				case "name.familyname":
					_ = json.Unmarshal(op.Value, &familyName)
				case "externalid":
					var sVal string
					if json.Unmarshal(op.Value, &sVal) == nil && strings.TrimSpace(sVal) != "" {
						newExtID = strings.TrimSpace(sVal)
					}
				case "username":
					var sVal string
					if json.Unmarshal(op.Value, &sVal) == nil && strings.TrimSpace(sVal) != "" {
						if strings.Contains(sVal, "@") {
							newEmail = strings.ToLower(strings.TrimSpace(sVal))
						} else if newDisplay == "" {
							newDisplay = strings.TrimSpace(sVal)
						}
					}
				case "emails":
					var ems []struct {
						Value   string `json:"value"`
						Primary bool   `json:"primary"`
					}
					if json.Unmarshal(op.Value, &ems) == nil {
						for _, em := range ems {
							if strings.TrimSpace(em.Value) != "" {
								newEmail = strings.ToLower(strings.TrimSpace(em.Value))
								if em.Primary {
									break
								}
							}
						}
					}
				case "":
					if b, ok := parseSCIMPatchBool(op.Value); ok {
						newActive = b
					}
					var obj map[string]any
					if json.Unmarshal(op.Value, &obj) == nil {
						for k, rawV := range obj {
							kl := strings.ToLower(strings.TrimSpace(k))
							switch kl {
							case "displayname", "name.formatted":
								if dn, ok := rawV.(string); ok && strings.TrimSpace(dn) != "" {
									newDisplay = strings.TrimSpace(dn)
								}
							case "externalid":
								if ex, ok := rawV.(string); ok && strings.TrimSpace(ex) != "" {
									newExtID = strings.TrimSpace(ex)
								}
							case "username":
								if un, ok := rawV.(string); ok && strings.Contains(un, "@") {
									newEmail = strings.ToLower(strings.TrimSpace(un))
								}
							case "name.givenname":
								if gn, ok := rawV.(string); ok {
									givenName = strings.TrimSpace(gn)
								}
							case "name.familyname":
								if fn, ok := rawV.(string); ok {
									familyName = strings.TrimSpace(fn)
								}
							}
						}
					}
				}
			}
			if givenName != "" || familyName != "" {
				combined := strings.TrimSpace(strings.TrimSpace(givenName) + " " + strings.TrimSpace(familyName))
				if combined != "" {
					newDisplay = combined
				}
			}
			if conflict, cErr := s.checkSCIMExternalIDConflict(ctx, sess, tenantID, "User", newExtID, matched.InternalEntityID); cErr != nil {
				writeSCIMError(w, http.StatusInternalServerError, "", cErr.Error())
				return
			} else if conflict {
				writeSCIMError(w, http.StatusConflict, "uniqueness", "SCIM User externalId already exists")
				return
			}
			if newDisplay != matched.DisplayLabel || newExtID != matched.ScimExternalID || newEmail != "" {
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
				records, err := s.listSCIMIdentities(ctx, sess, tenantID, "Group")
				if err != nil {
					writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
					return
				}
				fAttr, fVal := parseSCIMFilterEq(r.URL.Query().Get("filter"))
				startIndex, count := parseSCIMPagination(r)
				var matched []postgres.ScimExternalIdentityRecord
				for _, rec := range records {
					if fAttr == "displayname" && !strings.EqualFold(rec.DisplayLabel, fVal) {
						continue
					}
					if fAttr == "externalid" && !strings.EqualFold(rec.ScimExternalID, fVal) {
						continue
					}
					matched = append(matched, rec)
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
				Operations []struct {
					Op    string          `json:"op"`
					Path  string          `json:"path"`
					Value json.RawMessage `json:"value"`
				} `json:"Operations"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patchReq); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM PatchOp JSON")
				return
			}
			memberSet := make(map[string]bool, len(matched.MemberIDs))
			for _, mid := range matched.MemberIDs {
				memberSet[strings.ToLower(strings.TrimSpace(mid))] = true
			}
			extractMemberIDs := func(raw json.RawMessage) []string {
				var arr []struct {
					Value string `json:"value"`
				}
				if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
					var ids []string
					for _, a := range arr {
						ids = append(ids, a.Value)
					}
					return ids
				}
				var single struct {
					Value string `json:"value"`
				}
				if json.Unmarshal(raw, &single) == nil && single.Value != "" {
					return []string{single.Value}
				}
				return nil
			}
			for _, op := range patchReq.Operations {
				opLower := strings.ToLower(strings.TrimSpace(op.Op))
				pathLower := strings.ToLower(strings.TrimSpace(op.Path))
				switch opLower {
				case "add":
					if strings.HasPrefix(pathLower, "members") || pathLower == "" {
						for _, mid := range extractMemberIDs(op.Value) {
							memberSet[strings.ToLower(strings.TrimSpace(mid))] = true
						}
					}
				case "replace":
					if pathLower == "displayname" {
						var dn string
						if json.Unmarshal(op.Value, &dn) == nil && strings.TrimSpace(dn) != "" {
							matched.DisplayLabel = strings.TrimSpace(dn)
							if tErr := upsertTeamForGroup(matched.InternalEntityID, matched.DisplayLabel); tErr != nil {
								writeSCIMError(w, http.StatusInternalServerError, "", tErr.Error())
								return
							}
						}
					} else if strings.HasPrefix(pathLower, "members") {
						memberSet = make(map[string]bool)
						for _, mid := range extractMemberIDs(op.Value) {
							memberSet[strings.ToLower(strings.TrimSpace(mid))] = true
						}
					}
				case "remove":
					// Supports `members[value eq "<uuid>"]`, `value: [{"value":"<uuid>"}]`, AND RFC 7644 §3.5.2.2 value-less `{"op":"remove","path":"members"}`!
					if strings.HasPrefix(pathLower, "members[") {
						if idx := strings.Index(pathLower, "eq"); idx > 0 {
							target := strings.Trim(pathLower[idx+2:], " []\"'")
							for cur := range memberSet {
								if strings.EqualFold(cur, target) {
									delete(memberSet, cur)
								}
							}
						}
					} else if (pathLower == "members" || pathLower == "") && (len(bytes.TrimSpace(op.Value)) == 0 || string(bytes.TrimSpace(op.Value)) == "null" || string(bytes.TrimSpace(op.Value)) == "[]") {
						memberSet = make(map[string]bool)
					} else {
						for _, mid := range extractMemberIDs(op.Value) {
							delete(memberSet, strings.ToLower(strings.TrimSpace(mid)))
						}
					}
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
			matched.MemberIDs = members
			saved, sErr := s.saveSCIMIdentity(ctx, sess, *matched)
			if sErr != nil {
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
