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
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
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

func mapStoreErrorToConnect(err error) error {
	if err == nil {
		return nil
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce
	}
	switch {
	case errors.Is(err, postgres.ErrVersionConflict):
		return connect.NewError(connect.CodeAborted, err)
	case errors.Is(err, postgres.ErrIdempotencyConflict), errors.Is(err, blueprint.ErrRevisionConflict):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, postgres.ErrIdempotencyInFlight):
		return connect.NewError(connect.CodeAborted, err)
	case errors.Is(err, postgres.ErrInvalidLifecycleState):
		return connect.NewError(connect.CodeInvalidArgument, err)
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

// runIdempotent enforces durable command idempotency (`B01`) identically across both
// PostgreSQL (`public.command_idempotency_ledger`) and in-memory state (`State.idempotencyLedger`).
// Keyed by `(tenant_id, actor_id, rpc_method, idempotency_key)` with canonical `request_sha256`:
//   - identical retry -> replays exact stored protobuf response
//   - modified payload with same key -> `connect.CodeAlreadyExists`
//   - concurrent in-flight duplicate -> `connect.CodeAborted`
//   - failed execution -> deletes the PENDING reservation so retries succeed cleanly
func runIdempotent[Req proto.Message, T any, P interface {
	*T
	proto.Message
}](
	ctx context.Context,
	state *State,
	caller CallerPrincipal,
	tenantID, rpcMethod, idempotencyKey string,
	req Req,
	fn func() (P, error),
) (*connect.Response[T], error) {
	key := strings.TrimSpace(idempotencyKey)
	if key == "" || state == nil {
		res, err := fn()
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

	// PostgreSQL path: durable cross-replica reservation on `public.command_idempotency_ledger`
	if state.PGStore != nil && id.IsUUID(ledgerTID) {
		provID, _ := state.ProviderIDs()
		sysSess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			ActorPseudonymID:    actorID,
			AuthorizedTenantIDs: []string{ledgerTID},
			WriteTenantID:       ledgerTID,
		}
		var (
			cachedBytes []byte
			hit         bool
		)
		resErr := state.PGStore.WithTx(ctx, sysSess, func(tx pgx.Tx) error {
			var rErr error
			cachedBytes, hit, rErr = postgres.ReserveOrReplayIdempotentCommandTx(ctx, tx, ledgerTID, actorID, method, key, reqSHA)
			return rErr
		})
		if resErr != nil {
			return nil, mapStoreErrorToConnect(resErr)
		}
		if hit {
			var zero T
			out := P(&zero)
			if len(cachedBytes) > 0 {
				if uErr := proto.Unmarshal(cachedBytes, out); uErr != nil {
					return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("unmarshal idempotent response for %s: %w", method, uErr))
				}
			}
			return connect.NewResponse(&zero), nil
		}

		completed := false
		cleanupPending := func() {
			if completed {
				return
			}
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			_ = state.PGStore.WithTx(cleanCtx, sysSess, func(tx pgx.Tx) error {
				_, dErr := tx.Exec(cleanCtx, `
					DELETE FROM public.command_idempotency_ledger
					 WHERE tenant_id = $1::UUID
					   AND actor_id = $2
					   AND rpc_method = $3
					   AND idempotency_key = $4
					   AND status_code = 'PENDING'
				`, ledgerTID, actorID, method, key)
				return dErr
			})
		}
		defer cleanupPending()

		res, err := fn()
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		rawResp, mErr := proto.Marshal(res)
		if mErr != nil {
			return nil, connect.NewError(connect.CodeInternal, mErr)
		}
		if cErr := state.PGStore.WithTx(ctx, sysSess, func(tx pgx.Tx) error {
			return postgres.CompleteIdempotentCommandTx(ctx, tx, ledgerTID, actorID, method, key, "COMPLETED", rawResp)
		}); cErr != nil {
			return nil, mapStoreErrorToConnect(cErr)
		}
		completed = true
		return connect.NewResponse((*T)(res)), nil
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
				return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("%w: key %q for %s", postgres.ErrIdempotencyInFlight, key, method))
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

	res, err := fn()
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

func isTerminalWorkItemState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "RESOLVED", "CLOSED", "CANCELLED", "CANCELED", "COMPLETED", "REJECTED", "FAILED", "ABORTED", "COMPENSATION_FAILED":
		return true
	default:
		return false
	}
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
	total := int64(len(items))
	offset, pageSize, hasLimit, err := parsePageRequest(page)
	if err != nil {
		return nil, nil, err
	}
	if offset >= len(items) {
		return nil, &v1.PageResponse{TotalCount: total}, nil
	}
	sliced := items[offset:]
	var nextToken string
	if hasLimit && len(sliced) > pageSize {
		sliced = sliced[:pageSize]
		nextToken = encodePageToken(offset + pageSize)
	}
	return sliced, &v1.PageResponse{
		NextPageToken: nextToken,
		TotalCount:    total,
	}, nil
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

type pinnedEffectiveSchemaBlob struct {
	BlueprintKey        string `json:"blueprint_key,omitempty"`
	JsonSchema          string `json:"json_schema,omitempty"`
	OverridePatchJson   string `json:"override_patch_json,omitempty"`
	BaseTransitionGuard string `json:"base_transition_guard,omitempty"`
	ExtTransitionGuard  string `json:"ext_transition_guard,omitempty"`
}

func buildWorkItemPinnedSchema(bp *v1.Blueprint, ov *v1.TenantBlueprintOverride) *postgres.WorkItemPinnedSchema {
	if bp == nil {
		return nil
	}
	blob := pinnedEffectiveSchemaBlob{
		BlueprintKey:        bp.Key,
		JsonSchema:          bp.JsonSchema,
		OverridePatchJson:   ov.GetSchemaSubtypePatchJson(),
		BaseTransitionGuard: strings.TrimSpace(bp.GetCelRules().GetTransitionGuardExpr()),
		ExtTransitionGuard:  strings.TrimSpace(ov.GetCelGuardExtensions().GetTransitionGuardExpr()),
	}
	raw, _ := json.Marshal(blob)
	var ovVer int64
	if ov != nil {
		ovVer = int64(ov.OverrideVersion)
	}
	return &postgres.WorkItemPinnedSchema{
		BlueprintMajorVersion:     bp.MajorVersion,
		BlueprintMinorVersion:     bp.MinorVersion,
		TenantOverrideVersion:     ovVer,
		PinnedEffectiveSchemaJSON: raw,
	}
}

func decodeWorkItemPinnedSchema(raw []byte) (pinnedEffectiveSchemaBlob, bool) {
	if len(raw) == 0 {
		return pinnedEffectiveSchemaBlob{}, false
	}
	var blob pinnedEffectiveSchemaBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return pinnedEffectiveSchemaBlob{}, false
	}
	if blob.JsonSchema == "" && blob.OverridePatchJson == "" && blob.BaseTransitionGuard == "" && blob.ExtTransitionGuard == "" {
		return pinnedEffectiveSchemaBlob{}, false
	}
	return blob, true
}

func buildOnCallResolveSignalJSON(tenantID, actorSubID, reason string) func(pageID, wfID string) []byte {
	return func(pageID, wfID string) []byte {
		b, _ := json.Marshal(temporal.WALDispatchEnvelope{
			DispatchKind: "signal_oncall_ack",
			TenantID:     tenantID,
			WorkflowID:   wfID,
			SignalName:   temporal.SignalOnCallAck,
			OnCallAckSignal: &temporal.OnCallAckSignalPayload{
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
