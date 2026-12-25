package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

// Bind a sequence to the tenant, collection and requested ordering. The same
// sequence can denote a ledger entry and the end of a sealed batch.
type auditCursor string

func (c auditCursor) token(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(string(c) + "|" + strconv.FormatInt(seq, 10)))
}

func (c auditCursor) parse(token string) (int64, error) {
	if token == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	seq, ok := strings.CutPrefix(string(raw), string(c)+"|")
	n, parseErr := strconv.ParseInt(seq, 10, 64)
	if err != nil || !ok || parseErr != nil || n <= 0 || seq != strconv.FormatInt(n, 10) {
		return 0, errors.New("invalid audit page token")
	}
	return n, nil
}

func (s *ControlPlaneServer) ListAuditEntries(ctx context.Context, req *connect.Request[v1.ListAuditEntriesRequest]) (*connect.Response[v1.ListAuditEntriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	reader, err := s.auditReader(ctx, caller, req.Msg.TenantId, ExtractMinZedToken(req.Header()))
	if err != nil {
		return nil, err
	}
	offset, limit, err := cursorBounds(req.Msg.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	requested := audit.Page{FromSeq: req.Msg.FromSeq, ToSeq: req.Msg.ToSeq, Descending: req.Msg.Descending, Offset: int64(offset), Limit: limit - 1}
	if requested.FromSeq < 0 || requested.ToSeq < 0 || requested.ToSeq > 0 && requested.FromSeq > requested.ToSeq {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid audit sequence range"))
	}
	cursor := auditCursor(fmt.Sprintf("%s|entries|%d|%d|%t", reader.tenantID, requested.FromSeq, requested.ToSeq, requested.Descending))
	next, err := cursor.parse(req.Msg.Page.GetPageToken())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	window := requested
	if next != 0 {
		if next < requested.FromSeq || requested.ToSeq > 0 && next > requested.ToSeq {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("audit page token outside requested range"))
		}
		if window.Descending {
			window.ToSeq = next
		} else {
			window.FromSeq = next
		}
	}
	includePayload := reader.full && !req.Msg.MetadataOnly
	var head int64
	var out []*v1.AuditEntryView
	if s.State.PGStore != nil {
		var lErr error
		out, head, lErr = s.State.PGStore.ListAuditEntriesPaged(ctx, reader.session, reader.tenantID, window, includePayload)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		raw, seq := s.State.AuditLedger.ListPage(reader.tenantID, window)
		head = seq
		for _, e := range raw {
			view := &v1.AuditEntryView{
				Seal:            auditEntryToProto(e),
				SpicedbZedToken: e.SpiceDBZedToken,
				OpaDecisionId:   e.OPADecisionID,
			}
			if includePayload {
				view.DecryptedForensicPayloadJson = e.TenantKEKForensicEnvelope
			}
			out = append(out, view)
		}
	}
	page := &v1.PageResponse{}
	if req.Msg.Page.GetIncludeTotalCount() {
		_, _, page.TotalCount = requested.Bounds(head)
	}
	first, last, count := window.Bounds(head)
	if int64(len(out)) != last-first+1 {
		return nil, connect.NewError(connect.CodeDataLoss, errors.New("audit page is incomplete, verify the full ledger"))
	}
	if len(out) > 0 && window.Offset+int64(len(out)) < count {
		// The ledger is contiguous. Bound the next page by sequence, so a
		// concurrent append cannot shift a descending page by one row.
		if window.Descending {
			page.NextPageToken = cursor.token(first - 1)
		} else {
			page.NextPageToken = cursor.token(last + 1)
		}
	}
	return connect.NewResponse(&v1.ListAuditEntriesResponse{Entries: out, Page: page, HeadSeq: head}), nil
}

func (s *ControlPlaneServer) VerifyAuditChain(ctx context.Context, req *connect.Request[v1.VerifyAuditChainRequest]) (*connect.Response[v1.VerifyAuditChainResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	reader, err := s.auditReader(ctx, caller, req.Msg.TenantId, ExtractMinZedToken(req.Header()))
	if err != nil {
		return nil, err
	}
	result, err := s.State.verifyTenantAudit(ctx, reader.tenantID, func() (*postgres.AuditVerificationSnapshot, error) {
		return s.State.readAuditSnapshot(ctx, reader.session, reader.tenantID)
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(result), nil
}

func (s *ControlPlaneServer) ListMerkleAnchors(ctx context.Context, req *connect.Request[v1.ListMerkleAnchorsRequest]) (*connect.Response[v1.ListMerkleAnchorsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	reader, err := s.auditReader(ctx, caller, req.Msg.TenantId, ExtractMinZedToken(req.Header()))
	if err != nil {
		return nil, err
	}
	cursor := auditCursor(reader.tenantID + "|batches")
	w, err := anchorWindow(cursor, req.Msg.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var anchors []*v1.MerkleAnchorView
	var total int64
	if s.State.PGStore != nil {
		anchors, total, err = s.State.PGStore.ListMerkleAnchors(ctx, reader.session, reader.tenantID, w)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		anchors, total = s.State.memoryAnchors(reader.tenantID, w)
	}
	page := &v1.PageResponse{TotalCount: total}
	if len(anchors) == w.Limit {
		anchors = anchors[:w.Limit-1]
		last := anchors[len(anchors)-1]
		page.NextPageToken = cursor.token(last.ToSeq)
	}
	return connect.NewResponse(&v1.ListMerkleAnchorsResponse{Anchors: anchors, Page: page}), nil
}

// Sealed ranges never overlap within a tenant. An exclusive end sequence
// keeps the next page stable when a new batch is sealed between requests.
func anchorWindow(cursor auditCursor, page *v1.PageRequest) (postgres.AnchorWindow, error) {
	offset, limit, err := cursorBounds(page)
	if err != nil {
		return postgres.AnchorWindow{}, err
	}
	before, err := cursor.parse(page.GetPageToken())
	return postgres.AnchorWindow{Before: before, Offset: offset, Limit: limit, IncludeTotal: page.GetIncludeTotalCount()}, err
}

func (s *State) memoryAnchors(tenantID string, w postgres.AnchorWindow) ([]*v1.MerkleAnchorView, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows := s.merkleAnchors[tenantID]
	var total int64
	if w.IncludeTotal {
		total = int64(len(rows))
	}
	if w.Before != 0 {
		rows = rows[sort.Search(len(rows), func(i int) bool { return rows[i].ToSeq < w.Before }):]
	}
	rows = rows[min(w.Offset, len(rows)):]
	return CloneSlice(rows[:min(len(rows), w.Limit)]), total
}
