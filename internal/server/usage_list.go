package server

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/metering"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

// A tenant is required for Connect. Only an unscoped TMF request can
// select more than one tenant, and both transports use the same read scope.
func (s *ControlPlaneServer) usageSession(ctx context.Context, caller CallerPrincipal, tenant string, header http.Header) (postgres.SessionContext, error) {
	var empty postgres.SessionContext
	minZed, err := EnforceReadConsistency(ctx, s.State, header, nil)
	if err != nil {
		return empty, err
	}
	provider, _ := s.State.ProviderIDs()
	if tenant != "" {
		tid := strings.ToLower(s.State.ResolveTenantIDContext(ctx, tenant))
		if !id.IsUUID(tid) {
			return empty, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid usage tenant"))
		}
		if caller.Role == "compliance_auditor" {
			t, exists, _, meta, err := s.canInspectAuditTenantContext(ctx, caller, tid, minZed)
			if err != nil {
				return empty, err
			}
			if !exists || !meta || t.GetStatus() == v1.TenantStatus_TENANT_STATUS_SHREDDED {
				return empty, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor is not authorized for tenant"))
			}
		} else if err := s.State.CheckPermissionContext(ctx, caller, tid, PermReadOperational, false, minZed); err != nil {
			return empty, err
		}
		return sessionFromAuthMap(caller, map[string]bool{tid: true}, provider, ""), nil
	}
	var allowed map[string]bool
	if caller.Role == "compliance_auditor" {
		tenants, dirErr := s.State.tenantDirectory(ctx)
		if dirErr != nil {
			return empty, dirErr
		}
		allowed, err = s.State.auditTenantSet(ctx, caller, minZed, tenants)
	} else {
		if _, err := caller.permissionName(PermReadOperational); err != nil {
			return empty, err
		}
		allowed, err = s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
	}
	if err != nil {
		return empty, err
	}
	return sessionFromAuthMap(caller, allowed, provider, ""), nil
}

func (s *ControlPlaneServer) tenantUsageSession(ctx context.Context, h http.Header, tenant string) (postgres.SessionContext, error) {
	caller, err := s.State.AuthenticateRequest(ctx, h)
	if err != nil {
		return postgres.SessionContext{}, err
	}
	if strings.TrimSpace(tenant) == "" {
		return postgres.SessionContext{}, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	return s.usageSession(ctx, caller, tenant, h)
}

func statementCursor(tenant, period string, revision int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(tenant + "|" + period + "|" + strconv.FormatInt(revision, 10)))
}

func statementWindow(tenant string, page *v1.PageRequest) (postgres.StatementWindow, error) {
	offset, limit, err := cursorBounds(page)
	if err != nil {
		return postgres.StatementWindow{}, err
	}
	w := postgres.StatementWindow{Offset: offset, Limit: limit, IncludeTotal: page.GetIncludeTotalCount()}
	token := page.GetPageToken()
	if token == "" {
		return w, nil
	}
	invalid := errors.New("invalid statement page token for this tenant")
	// A UUID, separators, a calendar month and at most 19 revision digits.
	if len(token) > base64.RawURLEncoding.EncodedLen(len(tenant)+1+7+1+19) {
		return w, invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	tid, rest, _ := strings.Cut(string(raw), "|")
	period, revision, _ := strings.Cut(rest, "|")
	rev, rerr := strconv.ParseInt(revision, 10, 64)
	_, _, perr := metering.BillingWindow(period)
	if err != nil || tid != tenant || rerr != nil || rev <= 0 || perr != nil || statementCursor(tenant, period, rev) != token {
		return w, invalid
	}
	w.BeforePeriod, w.BeforeRevision = period, rev
	return w, nil
}

func (s *ControlPlaneServer) ListTenantUsageStatements(ctx context.Context, req *connect.Request[v1.ListTenantUsageStatementsRequest]) (*connect.Response[v1.ListTenantUsageStatementsResponse], error) {
	sess, err := s.tenantUsageSession(ctx, req.Header(), req.Msg.TenantId)
	if err != nil {
		return nil, err
	}
	w, err := statementWindow(sess.AuthorizedTenantIDs[0], req.Msg.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	rows, total, err := s.State.readStatements(ctx, sess, w)
	if err != nil {
		return nil, err
	}
	page := &v1.PageResponse{TotalCount: total}
	if len(rows) == w.Limit {
		rows = rows[:w.Limit-1]
		last := rows[len(rows)-1]
		page.NextPageToken = statementCursor(last.TenantId, last.BillingPeriod, last.StatementRevision)
	}
	return connect.NewResponse(&v1.ListTenantUsageStatementsResponse{Statements: rows, Page: page}), nil
}

func (s *State) readStatements(ctx context.Context, sess postgres.SessionContext, w postgres.StatementWindow) ([]*v1.TenantUsageStatement, int64, error) {
	if s.PGStore != nil {
		rows, total, err := s.PGStore.ListTenantUsageStatements(ctx, sess, w)
		return rows, total, mapStoreErrorToConnect(err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var rows []*v1.TenantUsageStatement
	var total int64
	for _, tid := range sess.AuthorizedTenantIDs {
		for _, st := range s.usageStatements[tid] {
			if w.IncludeTotal {
				total++
			}
			if w.BeforePeriod == "" || st.BillingPeriod < w.BeforePeriod || st.BillingPeriod == w.BeforePeriod && st.StatementRevision < w.BeforeRevision {
				rows = append(rows, st)
			}
		}
	}
	slices.SortFunc(rows, func(a, b *v1.TenantUsageStatement) int {
		return cmp.Or(strings.Compare(b.BillingPeriod, a.BillingPeriod), cmp.Compare(b.StatementRevision, a.StatementRevision), strings.Compare(b.TenantId, a.TenantId))
	})
	rows = rows[min(w.Offset, len(rows)):]
	if w.Limit > 0 {
		rows = rows[:min(w.Limit, len(rows))]
	}
	return CloneSlice(rows), total, nil
}

func (s *State) usageByID(ctx context.Context, sess postgres.SessionContext, stmtID string) (*v1.TenantUsageStatement, error) {
	if s.PGStore != nil {
		return s.PGStore.GetTenantUsageStatementByID(ctx, sess, stmtID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, tid := range sess.AuthorizedTenantIDs {
		for _, st := range s.usageStatements[tid] {
			if st.Id == stmtID {
				return proto.Clone(st).(*v1.TenantUsageStatement), nil
			}
		}
	}
	return nil, pgx.ErrNoRows
}

func (s *ControlPlaneServer) VerifyUsageStatementSignature(ctx context.Context, req *connect.Request[v1.VerifyUsageStatementSignatureRequest]) (*connect.Response[v1.VerifyUsageStatementSignatureResponse], error) {
	sess, err := s.tenantUsageSession(ctx, req.Header(), req.Msg.TenantId)
	if err != nil {
		return nil, err
	}
	verified, err := s.verifyUsageStatement(ctx, sess, req.Msg.StatementId)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(verified), nil
}

func (s *ControlPlaneServer) verifyUsageStatement(ctx context.Context, sess postgres.SessionContext, statementID string) (*v1.VerifyUsageStatementSignatureResponse, error) {
	stmtID := strings.ToLower(strings.TrimSpace(statementID))
	if !id.IsUUID(stmtID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid statement_id is required"))
	}
	target, err := s.State.usageByID(ctx, sess, stmtID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("usage statement not found"))
	}
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	computed, digest, signature, err := s.verifyUsageStatementRecord(ctx, target)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	return &v1.VerifyUsageStatementSignatureResponse{SignatureValid: signature, JcsDigestValid: digest, ComputedJcsSha256: computed, Statement: target}, nil
}
