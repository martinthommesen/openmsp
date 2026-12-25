package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

const (
	scimMediaType      = "application/scim+json; charset=utf-8"
	maxSCIMBodyLen     = 1 << 20 // 1 MiB
	maxSCIMPageResults = 200
	oidcClientCacheTTL = 30 * time.Second
)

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

func decodeSCIM(w http.ResponseWriter, r *http.Request, out any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSCIMBodyLen))
	if err != nil {
		return err
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return errors.New("expected a SCIM object")
	}
	return json.Unmarshal(body, out)
}

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", scimMediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(payload)
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	if status >= 500 {
		detail = "The directory could not complete this request."
	}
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
	return false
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

func resolveSCIMUserAttributes(rec scim.Identity, resolved *v1.ResolvedSubject) scimUserAttrs {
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

func formatSCIMUserResource(rec scim.Identity, resolved *v1.ResolvedSubject) map[string]any {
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

func formatSCIMGroupResource(rec scim.Identity) map[string]any {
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

func (s *ControlPlaneServer) listSCIMIdentities(ctx context.Context, sess postgres.SessionContext, tenantID, kind string) ([]scim.Identity, error) {
	if s.State.PGStore != nil {
		return s.State.PGStore.ListScimExternalIdentities(ctx, sess, tenantID, kind)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []scim.Identity
	for _, rec := range s.State.scimExternalIds[tenantID] {
		if rec.ResourceKind == kind {
			cp := rec
			cp.MemberIDs = append([]string(nil), rec.MemberIDs...)
			out = append(out, cp)
		}
	}
	return out, nil
}

func (s *ControlPlaneServer) lookupSCIMIdentity(ctx context.Context, sess postgres.SessionContext, tenantID, kind, targetID string) (*scim.Identity, error) {
	targetID = strings.ToLower(targetID)
	if s.State.PGStore != nil {
		rec, err := s.State.PGStore.GetScimExternalIdentity(ctx, sess, tenantID, kind, targetID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return rec, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for _, rec := range s.State.scimExternalIds[tenantID] {
		if rec.ResourceKind == kind && rec.InternalEntityID == targetID {
			cp := rec
			cp.MemberIDs = append([]string(nil), rec.MemberIDs...)
			return &cp, nil
		}
	}
	return nil, nil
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

func evalSCIMUserFilter(expr scimFilterExpr, rec scim.Identity, resolved *v1.ResolvedSubject) bool {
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

func evalSCIMGroupFilter(expr scimFilterExpr, rec scim.Identity) bool {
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
	matched scim.Identity,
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
	matched scim.Identity,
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
				var matchedRecords []scim.Identity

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
						found, err := s.State.resolveSubjects(ctx, sess, tenantID, nil, emailHMAC)
						if err != nil {
							writeSCIMSaveError(w, err)
							return
						}
						if len(found) == 1 {
							hmacTargetSubj = found[0].SubjectPseudonymId
							resolvedCache[hmacTargetSubj] = found[0]
						}
						var narrowed []scim.Identity
						for _, rec := range records {
							if (hmacTargetSubj != "" && rec.InternalEntityID == hmacTargetSubj) ||
								(attrNode.attr == "username" && strings.EqualFold(rec.ScimExternalID, attrNode.strVal)) {
								narrowed = append(narrowed, rec)
							}
						}
						candidates = narrowed
					}

					if err := s.State.resolveSCIMProfiles(ctx, sess, tenantID, candidates, resolvedCache); err != nil {
						writeSCIMSaveError(w, err)
						return
					}
					for _, rec := range candidates {
						res := resolvedCache[rec.InternalEntityID]
						if evalSCIMUserFilter(filterExpr, rec, res) {
							matchedRecords = append(matchedRecords, rec)
						}
					}
				}

				totalResults := len(matchedRecords)
				pageSlice := sliceSCIMWindow(matchedRecords, startIndex, count)
				if err := s.State.resolveSCIMProfiles(ctx, sess, tenantID, pageSlice, resolvedCache); err != nil {
					writeSCIMSaveError(w, err)
					return
				}
				resources := make([]map[string]any, 0, len(pageSlice))
				for _, rec := range pageSlice {
					resources = append(resources, formatSCIMUserResource(rec, resolvedCache[rec.InternalEntityID]))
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
				var in scimUserPayload
				if err := decodeSCIM(w, r, &in); err != nil {
					writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM User JSON")
					return
				}
				extID, email, displayName, active := extractSCIMUserFields(in, true)
				if extID == "" {
					writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName, externalId, or primary email is required")
					return
				}
				rec, resolved, err := s.State.saveSCIMUser(ctx, sess, scim.Identity{
					TenantID: tenantID, ResourceKind: "User", ScimExternalID: extID,
					InternalEntityID: id.CanonicalOrV5("actor", extID), Active: active,
				}, displayName, email, nil)
				if err != nil {
					writeSCIMSaveError(w, err)
					return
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
		matched, err := s.lookupSCIMIdentity(ctx, sess, tenantID, "User", subPath)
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
			resolved, err := s.State.readSCIMUser(ctx, sess, *matched)
			if err != nil {
				writeSCIMSaveError(w, err)
				return
			}
			writeSCIMJSON(w, http.StatusOK, formatSCIMUserResource(*matched, resolved))
			return

		case http.MethodPut:
			var in scimUserPayload
			if err := decodeSCIM(w, r, &in); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM User JSON")
				return
			}
			current, err := s.State.readSCIMUser(ctx, sess, *matched)
			if err != nil {
				writeSCIMSaveError(w, err)
				return
			}
			ext, email, display, active := extractSCIMUserFields(in, matched.Active)
			matched.Active = active
			if ext != "" {
				matched.ScimExternalID = ext
			}
			if display == "" {
				display = current.DisplayName
			}
			if email == "" {
				email = current.Email
			}
			s.updateSCIMUser(ctx, w, sess, *matched, display, email, current)
			return

		case http.MethodPatch:
			var patchReq struct {
				Operations []scimPatchOperation `json:"Operations"`
			}
			if err := decodeSCIM(w, r, &patchReq); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM PatchOp JSON")
				return
			}
			resolved, err := s.State.readSCIMUser(ctx, sess, *matched)
			if err != nil {
				writeSCIMSaveError(w, err)
				return
			}
			newActive, newExtID, newDisplay, newEmail, pErr := validateAndStageSCIMUserPatch(patchReq.Operations, *matched, resolved)
			if pErr != nil {
				writeSCIMError(w, http.StatusBadRequest, pErr.scimType, pErr.detail)
				return
			}
			matched.ScimExternalID = newExtID
			matched.Active = newActive
			s.updateSCIMUser(ctx, w, sess, *matched, newDisplay, newEmail, resolved)
			return

		case http.MethodDelete:
			if err := s.State.deleteSCIMUser(ctx, sess, *matched); err != nil {
				writeSCIMSaveError(w, err)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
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

		type scimGroupPayload struct {
			ExternalID  string `json:"externalId"`
			DisplayName string `json:"displayName"`
			Members     []struct {
				Value string `json:"value"`
			} `json:"members"`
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
				var matched []scim.Identity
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
				var in scimGroupPayload
				if err := decodeSCIM(w, r, &in); err != nil {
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
				rec, sErr := s.State.saveSCIMGroup(ctx, sess, scim.Identity{
					TenantID:         tenantID,
					ResourceKind:     "Group",
					ScimExternalID:   extID,
					InternalEntityID: id.NewV7(),
					DisplayLabel:     disp,
					Active:           true,
					MemberIDs:        rawMembers,
				}, nil)
				if sErr != nil {
					writeSCIMSaveError(w, sErr)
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
		matched, err := s.lookupSCIMIdentity(ctx, sess, tenantID, "Group", subPath)
		if err != nil {
			writeSCIMError(w, http.StatusInternalServerError, "", err.Error())
			return
		}
		if matched == nil {
			writeSCIMError(w, http.StatusNotFound, "", "SCIM Group not found")
			return
		}
		previous := matched.MemberIDs

		switch r.Method {
		case http.MethodGet:
			writeSCIMJSON(w, http.StatusOK, formatSCIMGroupResource(*matched))
			return

		case http.MethodPut:
			var in scimGroupPayload
			if err := decodeSCIM(w, r, &in); err != nil {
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
			var rawMembers []string
			for _, m := range in.Members {
				rawMembers = append(rawMembers, m.Value)
			}
			matched.DisplayLabel = disp
			matched.ScimExternalID = nextExtID
			matched.MemberIDs = rawMembers

		case http.MethodPatch:
			var patchReq struct {
				Operations []scimPatchOperation `json:"Operations"`
			}
			if err := decodeSCIM(w, r, &patchReq); err != nil {
				writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "invalid SCIM PatchOp JSON")
				return
			}
			nextDisplay, nextExtID, memberSet, pErr := validateAndStageSCIMGroupPatch(patchReq.Operations, *matched)
			if pErr != nil {
				writeSCIMError(w, http.StatusBadRequest, pErr.scimType, pErr.detail)
				return
			}
			var nextList []string
			for mid := range memberSet {
				nextList = append(nextList, mid)
			}
			matched.DisplayLabel = nextDisplay
			matched.ScimExternalID = nextExtID
			matched.MemberIDs = nextList
		case http.MethodDelete:
			if err := s.State.deleteSCIMGroup(ctx, sess, *matched); err != nil {
				writeSCIMSaveError(w, err)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return

		default:
			writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
			return
		}
		saved, err := s.State.saveSCIMGroup(ctx, sess, *matched, previous)
		if err != nil {
			writeSCIMSaveError(w, err)
			return
		}
		writeSCIMJSON(w, http.StatusOK, formatSCIMGroupResource(saved))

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
