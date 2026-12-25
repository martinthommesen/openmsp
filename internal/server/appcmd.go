package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/subject"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"github.com/martinthommesen/openmsp/internal/tenancy"
	"google.golang.org/protobuf/proto"
)

const (
	defaultIdempotencyTTL          = 72 * time.Hour
	maxReadConsistencyWaitDuration = 1500 * time.Millisecond
)

type idempotencyKeyComposite struct {
	TenantID  string
	ActorID   string
	RPCMethod string
	Key       string
}

type memIdempotencyEntry struct {
	RequestSHA256 string
	Status        string // "PENDING" | "COMPLETED"
	ResponseBytes []byte
	ExpiresAt     time.Time
}

type memResourcePresenceInterval struct {
	CanonicalURI    string
	ResourceKind    string
	FirstObservedAt time.Time
	RetiredAt       *time.Time
}

func canonicalRequestSHA256(msg proto.Message) string {
	if msg == nil {
		return ""
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func reviewedResourceID(raw *string, expected int64) (string, error) {
	if raw == nil && expected == 0 {
		return "", nil
	}
	if raw != nil {
		key := strings.ToLower(strings.TrimSpace(*raw))
		if id.IsUUID(key) && expected > 0 {
			return key, nil
		}
	}
	return "", connect.NewError(connect.CodeInvalidArgument, errors.New("create without an ID or version, or provide the ID and current version to edit or remove"))
}

func mapStoreErrorToConnect(err error) error {
	if err == nil {
		return nil
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce
	}
	switch {
	case errors.Is(err, postgres.ErrTeamSlug), errors.Is(err, sla.ErrInvalid), errors.Is(err, sla.ErrCalendarNotFound), errors.Is(err, oncall.ErrTarget):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, postgres.ErrRelationshipExists), errors.Is(err, postgres.ErrTeamExists), errors.Is(err, postgres.ErrTimelineDuplicate), errors.Is(err, sla.ErrNameTaken), errors.Is(err, oncall.ErrNameTaken):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, sla.ErrReferenced), errors.Is(err, oncall.ErrScheduleInUse), errors.Is(err, oncall.ErrUnavailable):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, tenancy.ErrProtectedTenant), errors.Is(err, tenancy.ErrForensicHold), errors.Is(err, tenancy.ErrDirectoryClosed):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, subject.ErrIdentityConflict):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, postgres.ErrAlarmTarget), errors.Is(err, postgres.ErrAlarmBinding), errors.Is(err, postgres.ErrManagedTeam), errors.Is(err, postgres.ErrTeamReferenced), errors.Is(err, postgres.ErrInactiveSubject):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, subject.ErrErased), errors.Is(err, postgres.ErrKnowledgeReference), errors.Is(err, postgres.ErrReceiptRedacted):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, postgres.ErrVersionConflict), errors.Is(err, graph.ErrStaleAlias):
		return connect.NewError(connect.CodeAborted, err)
	case errors.Is(err, postgres.ErrTenantExists), errors.Is(err, execution.ErrOperationConflict), errors.Is(err, postgres.ErrBindingExists), errors.Is(err, postgres.ErrWindowExists), errors.Is(err, postgres.ErrPartyRoleExists), errors.Is(err, postgres.ErrIdempotencyConflict), errors.Is(err, blueprint.ErrRevisionConflict):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, postgres.ErrIdempotencyInFlight):
		// Retry the original command. ABORTED would prompt a fresh review and key.
		return connect.NewError(connect.CodeUnavailable, errors.New("request in progress, retry with the same key"))
	case errors.Is(err, postgres.ErrInvalidLifecycleState), errors.Is(err, graph.ErrInvalidAlias), errors.Is(err, graph.ErrInvalidAssertion):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, serviceorder.ErrReconcile), errors.Is(err, execution.ErrStaleOperation), errors.Is(err, blueprint.ErrMissingPin), errors.Is(err, execution.ErrAlreadyFinished):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, postgres.ErrPolicyReferencedByPages):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, postgres.ErrPolicyArchived):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, postgres.ErrStaleEscalationStep):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, pgx.ErrNoRows):
		return connect.NewError(connect.CodeNotFound, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

func resolveIdempotencyLedgerTenant(state *State, tenantID string) string {
	clean := strings.TrimSpace(tenantID)
	if id.IsUUID(clean) {
		return clean
	}
	if state != nil {
		_, rootTID := state.ProviderIDs()
		if id.IsUUID(rootTID) {
			return rootTID
		}
	}
	return clean
}

// Pass the callback context to all operations so PostgreSQL can commit the
// command, its audit and the replayable response together.
func runIdempotent[Req proto.Message, T any, P interface {
	*T
	proto.Message
}](
	ctx context.Context,
	state *State,
	caller CallerPrincipal,
	tenantID, rpcMethod, idempotencyKey string,
	req Req,
	fn func(context.Context) (P, error),
) (*connect.Response[T], error) {
	key := strings.TrimSpace(idempotencyKey)
	if state == nil || (key == "" && state.PGStore == nil) {
		res, err := fn(ctx)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return connect.NewResponse((*T)(res)), nil
	}

	ledgerTID := resolveIdempotencyLedgerTenant(state, tenantID)
	actorID := strings.TrimSpace(caller.SubjectID)
	if actorID == "" {
		actorID = "system"
	}
	method := strings.TrimSpace(rpcMethod)
	reqSHA := canonicalRequestSHA256(req)

	if state.PGStore != nil {
		if !id.IsUUID(ledgerTID) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid command tenant"))
		}
		provID, _ := state.ProviderIDs()
		sess := postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provID, ActorPseudonymID: actorID, AuthorizedTenantIDs: []string{ledgerTID}, WriteTenantID: ledgerTID}
		command := postgres.Command{TenantID: ledgerTID, ActorID: actorID, Method: method, Key: key, RequestSHA256: reqSHA}
		out := new(T)
		result, err := state.PGStore.ExecuteCommand(ctx, sess, command, func(ctx context.Context) (proto.Message, error) { return fn(ctx) }, P(out))
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		if err := state.completeCommand(ctx, result.DeliveryID); err != nil {
			return nil, err
		}
		if result.DeliveryID != "" {
			if m, ok := any(out).(interface {
				GetConsistency() *v1.ConsistencyMetadata
			}); ok && m.GetConsistency() != nil {
				tok := state.CurrentZedToken()
				if key != "" {
					tok, err = state.PGStore.CommandDeliveryToken(ctx, result.DeliveryID)
					if err != nil {
						return nil, connect.NewError(connect.CodeUnavailable, err)
					}
				}
				if tok != "" {
					m.GetConsistency().SpicedbZedToken = tok
				}
			}
		}
		return connect.NewResponse(out), nil
	}

	// In-memory path: identical composite key, SHA-256 conflict check, and in-flight fencing
	comp := idempotencyKeyComposite{
		TenantID:  ledgerTID,
		ActorID:   actorID,
		RPCMethod: method,
		Key:       key,
	}
	now := time.Now().UTC()
	state.idempotencyMu.Lock()
	if state.idempotencyLedger == nil {
		state.idempotencyLedger = make(map[idempotencyKeyComposite]*memIdempotencyEntry)
	}
	if existing, ok := state.idempotencyLedger[comp]; ok {
		if existing.ExpiresAt.IsZero() || now.Before(existing.ExpiresAt) {
			if reqSHA != "" && existing.RequestSHA256 != "" && existing.RequestSHA256 != reqSHA {
				state.idempotencyMu.Unlock()
				return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("%w: key %q for %s", postgres.ErrIdempotencyConflict, key, method))
			}
			if existing.Status == "PENDING" {
				state.idempotencyMu.Unlock()
				return nil, mapStoreErrorToConnect(postgres.ErrIdempotencyInFlight)
			}
			cached := append([]byte(nil), existing.ResponseBytes...)
			state.idempotencyMu.Unlock()
			var zero T
			out := P(&zero)
			if len(cached) > 0 {
				if uErr := proto.Unmarshal(cached, out); uErr != nil {
					return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("unmarshal cached idempotent response for %s: %w", method, uErr))
				}
			}
			return connect.NewResponse(&zero), nil
		}
		delete(state.idempotencyLedger, comp)
	}
	state.idempotencyLedger[comp] = &memIdempotencyEntry{
		RequestSHA256: reqSHA,
		Status:        "PENDING",
		ExpiresAt:     now.Add(defaultIdempotencyTTL),
	}
	state.idempotencyMu.Unlock()

	completed := false
	defer func() {
		if !completed {
			state.idempotencyMu.Lock()
			if cur, ok := state.idempotencyLedger[comp]; ok && cur.Status == "PENDING" {
				delete(state.idempotencyLedger, comp)
			}
			state.idempotencyMu.Unlock()
		}
	}()

	res, err := fn(ctx)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	rawResp, mErr := proto.Marshal(res)
	if mErr != nil {
		return nil, connect.NewError(connect.CodeInternal, mErr)
	}
	state.idempotencyMu.Lock()
	state.idempotencyLedger[comp] = &memIdempotencyEntry{
		RequestSHA256: reqSHA,
		Status:        "COMPLETED",
		ResponseBytes: rawResp,
		ExpiresAt:     time.Now().UTC().Add(defaultIdempotencyTTL),
	}
	state.idempotencyMu.Unlock()
	completed = true
	return connect.NewResponse((*T)(res)), nil
}

// validateWorkItemLifecycleState enforces ONE unified work-item kind state machine across
// both PostgreSQL and in-memory backends (`B06`), rejecting unknown target state strings and
// preserving distinct hold/waiting/compensation states identically.
func validateWorkItemLifecycleState(kind v1.WorkItemKind, targetState string) (canonicalState string, sqlState string, err error) {
	trimmed := strings.TrimSpace(targetState)
	if trimmed == "" {
		return "", "", connect.NewError(connect.CodeInvalidArgument, errors.New("target_state is required"))
	}
	sqlVal, vErr := postgres.ValidateSQLLifecycleState(kind, trimmed)
	if vErr != nil {
		return "", "", connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	return postgres.FromSQLLifecycleState(sqlVal), sqlVal, nil
}

// EnforceReadConsistency evaluates `ReadConsistency` across all read RPCs (`B22`) using explicit
// body-over-header precedence:
//  1. Rejects stale/mismatched `expected_store_epoch_id` with `connect.CodeFailedPrecondition`.
//  2. For `min_jetstream_seq > 0`, waits up to `min(ctx_deadline, 1.5s)` for the store watermark
//     to catch up; returns `connect.CodeUnavailable` if still behind (never silently returning stale data).
//  3. Returns the resolved `min_spicedb_zed_token` (body taking precedence over `X-OpenMSP-Min-Zed-Token`).
func EnforceReadConsistency(ctx context.Context, state *State, reqHeader http.Header, rc *v1.ReadConsistency) (string, error) {
	var expectedEpoch, minZed string
	var minSeq uint64

	if reqHeader != nil {
		expectedEpoch = strings.TrimSpace(reqHeader.Get("X-OpenMSP-Expected-Store-Epoch"))
		minZed = ExtractMinZedToken(reqHeader)
		if rawSeq := strings.TrimSpace(reqHeader.Get("X-OpenMSP-Min-Jetstream-Seq")); rawSeq != "" {
			if parsed, pErr := strconv.ParseUint(rawSeq, 10, 64); pErr == nil {
				minSeq = parsed
			}
		}
	}
	// Body fields strictly override header fallbacks.
	if rc != nil {
		if ep := strings.TrimSpace(rc.GetExpectedStoreEpochId()); ep != "" {
			expectedEpoch = ep
		}
		if zed := strings.TrimSpace(rc.GetMinSpicedbZedToken()); zed != "" {
			minZed = zed
		}
		if rc.GetMinJetstreamSeq() > 0 {
			minSeq = rc.GetMinJetstreamSeq()
		}
	}

	if state == nil {
		return minZed, nil
	}

	activeEpoch := state.StoreEpochID()
	if expectedEpoch != "" && expectedEpoch != activeEpoch {
		return "", connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("read consistency store_epoch_id mismatch: requested %q, active %q", expectedEpoch, activeEpoch),
		)
	}

	if minSeq > 0 {
		// Admit reads against the same local progress reported in response metadata.
		curSeq := state.jetstreamSeq.Load()
		if curSeq < minSeq {
			waitDur := maxReadConsistencyWaitDuration
			if deadline, ok := ctx.Deadline(); ok {
				rem := time.Until(deadline)
				if rem <= 50*time.Millisecond {
					return "", connect.NewError(
						connect.CodeUnavailable,
						fmt.Errorf("read consistency min_jetstream_seq %d not reached (current watermark %d)", minSeq, curSeq),
					)
				}
				if rem-100*time.Millisecond < waitDur {
					waitDur = rem - 100*time.Millisecond
				}
			}
			waitCtx, cancel := context.WithTimeout(ctx, waitDur)
			defer cancel()
			for curSeq < minSeq {
				waitCh := state.subscribeDeltaWait()
				curSeq = state.jetstreamSeq.Load()
				if curSeq >= minSeq {
					break
				}
				pollTicker := time.NewTimer(25 * time.Millisecond)
				select {
				case <-waitCtx.Done():
					pollTicker.Stop()
					if ctx.Err() == context.Canceled {
						return "", connect.NewError(connect.CodeCanceled, ctx.Err())
					}
					return "", connect.NewError(
						connect.CodeUnavailable,
						fmt.Errorf("read consistency min_jetstream_seq %d not reached within bound (current watermark %d)", minSeq, state.jetstreamSeq.Load()),
					)
				case <-waitCh:
					pollTicker.Stop()
					curSeq = state.jetstreamSeq.Load()
				case <-pollTicker.C:
					curSeq = state.jetstreamSeq.Load()
				}
			}
		}
	}

	return minZed, nil
}

// A subscription observes only events published after registration. A pod
// may lag the broker, so its local read cursor cannot establish this cutoff.
func (s *State) webhookStartSequence(ctx context.Context) (uint64, error) {
	if s.StreamBus == nil {
		return s.jetstreamSeq.Load(), nil
	}
	if s.StreamBus.JS == nil {
		return 0, errors.New("webhook registration requires JetStream")
	}
	stream, err := s.StreamBus.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return 0, fmt.Errorf("read webhook stream boundary: %w", err)
	}
	return stream.CachedInfo().State.LastSeq, nil
}

func encodePageToken(offset int) string {
	if offset <= 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("off:%d", offset)))
}

func decodePageToken(tok string) (int, error) {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" {
		return 0, nil
	}
	if n, err := strconv.Atoi(trimmed); err == nil && n >= 0 {
		return n, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid page_token %q", trimmed)
	}
	s := string(raw)
	if !strings.HasPrefix(s, "off:") {
		return 0, fmt.Errorf("invalid page_token %q", trimmed)
	}
	n, err := strconv.Atoi(strings.TrimPrefix(s, "off:"))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid page_token %q", trimmed)
	}
	return n, nil
}

func parsePageRequest(page *v1.PageRequest) (offset int, pageSize int, hasLimit bool, err error) {
	if page == nil {
		return 0, 0, false, nil
	}
	if page.PageSize < 0 {
		return 0, 0, false, connect.NewError(connect.CodeInvalidArgument, errors.New("page.page_size must be >= 0"))
	}
	if page.Offset < 0 {
		return 0, 0, false, connect.NewError(connect.CodeInvalidArgument, errors.New("page.offset must be >= 0"))
	}
	offset = int(page.Offset)
	if tok := strings.TrimSpace(page.PageToken); tok != "" {
		parsedOff, tErr := decodePageToken(tok)
		if tErr != nil {
			return 0, 0, false, connect.NewError(connect.CodeInvalidArgument, tErr)
		}
		offset = parsedOff
	}
	if page.PageSize > 0 {
		pageSize = int(page.PageSize)
		if pageSize > 500 {
			pageSize = 500
		}
		hasLimit = true
	}
	return offset, pageSize, hasLimit, nil
}

func paginateSlice[T any](items []T, page *v1.PageRequest) ([]T, *v1.PageResponse, error) {
	offset, pageSize, _, err := parsePageRequest(page)
	if err != nil {
		return nil, nil, err
	}
	rows, info := pageWindow(items, offset, pageSize)
	return rows, info, nil
}

func pageWindow[T any](items []T, offset, size int) ([]T, *v1.PageResponse) {
	page := &v1.PageResponse{TotalCount: int64(len(items))}
	if offset >= len(items) {
		return nil, page
	}
	rows := items[offset:]
	if size > 0 && len(rows) > size {
		rows = rows[:size]
		page.NextPageToken = encodePageToken(offset + size)
	}
	return rows, page
}

// recordMemoryResourcePresenceLocked mirrors PostgreSQL `public.resource_presence_intervals`
// in memory mode (`B24`) so post-period renames or retirements never alter historical billing months.
func (s *State) recordMemoryResourcePresenceLocked(tenantID, canonicalURI, resourceKind string, observedAt time.Time, retire bool) {
	if s == nil || strings.TrimSpace(tenantID) == "" || strings.TrimSpace(canonicalURI) == "" {
		return
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}
	if s.resourcePresence == nil {
		s.resourcePresence = make(map[string][]*memResourcePresenceInterval)
	}
	list := s.resourcePresence[tenantID]
	if retire {
		for _, iv := range list {
			if iv.CanonicalURI == canonicalURI && iv.RetiredAt == nil {
				t := observedAt
				iv.RetiredAt = &t
			}
		}
		return
	}
	for _, iv := range list {
		if iv.CanonicalURI == canonicalURI && iv.RetiredAt == nil {
			if resourceKind != "" {
				iv.ResourceKind = resourceKind
			}
			if observedAt.Before(iv.FirstObservedAt) {
				iv.FirstObservedAt = observedAt
			}
			return
		}
	}
	s.resourcePresence[tenantID] = append(list, &memResourcePresenceInterval{
		CanonicalURI:    canonicalURI,
		ResourceKind:    resourceKind,
		FirstObservedAt: observedAt,
	})
}

func buildOnCallResolveSignalJSON(tenantID, actorSubID, reason string) func(pageID, wfID string) []byte {
	return func(pageID, wfID string) []byte {
		b, _ := json.Marshal(dispatch.Envelope{
			DispatchKind: "signal_oncall_ack",
			TenantID:     tenantID,
			WorkflowID:   wfID,
			SignalName:   temporal.SignalOnCallAck,
			OnCallAckSignal: &dispatch.OnCallAckSignalPayload{
				TenantID:            tenantID,
				PageID:              pageID,
				AcknowledgedBySubID: actorSubID,
				Resolved:            true,
				Note:                reason,
			},
		})
		return b
	}
}
