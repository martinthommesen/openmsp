package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var allowedMutableTMFWorkItemFields = map[string]bool{
	"name":        true,
	"description": true,
	"severity":    true,
	"priority":    true,
	"status":      true,
	"state":       true,
	"changeType":  true,
	"riskLevel":   true,
}

func decodeRFC6901TopLevelField(ptr string) (string, error) {
	if !strings.HasPrefix(ptr, "/") || len(ptr) < 2 || strings.Count(ptr, "/") != 1 {
		return "", fmt.Errorf("RFC 6901 pointer %q is invalid or unsupported", ptr)
	}
	raw := ptr[1:]
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '~' {
			if i+1 >= len(raw) {
				return "", fmt.Errorf("RFC 6901 pointer %q has truncated escape sequence", ptr)
			}
			switch raw[i+1] {
			case '0':
				b.WriteByte('~')
			case '1':
				b.WriteByte('/')
			default:
				return "", fmt.Errorf("RFC 6901 pointer %q has invalid escape ~%c", ptr, raw[i+1])
			}
			i++
			continue
		}
		b.WriteByte(raw[i])
	}
	field := b.String()
	if field == "" {
		return "", fmt.Errorf("RFC 6901 pointer %q resolves to empty field name", ptr)
	}
	return field, nil
}

func mapTMFStatusToLifecycleState(kind v1.WorkItemKind, raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
		switch norm {
		case "scheduled", "acknowledged", "open", "submitted", "created":
			return "SCHEDULED", nil
		case "inprogress", "in_progress", "executing", "assessing":
			return "IN_PROGRESS", nil
		case "completed", "resolved", "implemented":
			return "COMPLETED", nil
		case "aborted", "failed", "rejected":
			return "ABORTED", nil
		case "cancelled", "canceled":
			return "CANCELLED", nil
		case "closed":
			return "CLOSED", nil
		default:
			return "", fmt.Errorf("unsupported TMF655 ChangeRequest status %q", raw)
		}
	}
	switch norm {
	case "acknowledged", "open", "submitted", "created":
		return "OPEN", nil
	case "inprogress", "in_progress", "executing", "assessing":
		return "IN_PROGRESS", nil
	case "pending", "awaiting_client_info":
		return "PENDING", nil
	case "held", "awaiting_client_sign_off":
		return "AWAITING_CLIENT_SIGN_OFF", nil
	case "resolved", "completed", "implemented":
		return "RESOLVED", nil
	case "closed":
		return "CLOSED", nil
	case "cancelled", "canceled", "failed", "aborted":
		return "CANCELLED", nil
	case "rejected":
		return "REJECTED", nil
	default:
		return "", fmt.Errorf("unsupported TMF status %q", raw)
	}
}

func extractStrictPatchString(field string, v any) (string, error) {
	switch tv := v.(type) {
	case string:
		return tv, nil
	case float64:
		if field == "priority" {
			return strconv.FormatFloat(tv, 'f', -1, 64), nil
		}
		return "", fmt.Errorf("TMF attribute %q must be a string", field)
	case json.Number:
		if field == "priority" {
			return tv.String(), nil
		}
		return "", fmt.Errorf("TMF attribute %q must be a string", field)
	case nil:
		return "", fmt.Errorf("TMF attribute %q cannot be null", field)
	default:
		return "", fmt.Errorf("TMF attribute %q must be a scalar string", field)
	}
}

func jsonEqualNormalized(a, b any) bool {
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

func cloneHeaderOntoConnect[T any](msg *T, h http.Header) *connect.Request[T] {
	req := connect.NewRequest(msg)
	for k, vals := range h {
		for _, v := range vals {
			req.Header().Add(k, v)
		}
	}
	return req
}

// handleTMFWorkItemPatch implements CTK-compliant RFC 7396 (`application/merge-patch+json`)
// and RFC 6902 (`application/json-patch+json`: `test`, `replace`, `add`, `remove`)
// partial updates over `TMF621`, `TMF655`, and `TMF656` work items (`B31`, `B02`, `B06`).
func (s *ControlPlaneServer) handleTMFWorkItemPatch(
	w http.ResponseWriter,
	r *http.Request,
	caller CallerPrincipal,
	basePath string,
	wi *v1.WorkItem,
	toTMF func(string, *v1.WorkItem) map[string]any,
) {
	ctx := r.Context()
	// Check operator mutation authority upfront before decoding or evaluating patch preconditions.
	if err := s.State.CheckPermissionContext(ctx, caller, wi.TenantId, PermManageWorkItemOps, true); err != nil {
		writeTMFConnectError(w, err)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	currentDoc := ensureTMFPolymorphicMetadata(toTMF(basePath, wi), basePath)
	// Ensure empty optional fields are absent from the working document for strict RFC 6902 existence checks (`B31`).
	for _, optField := range []string{"description", "riskLevel"} {
		if sv, ok := currentDoc[optField].(string); ok && sv == "" {
			delete(currentDoc, optField)
		}
	}

	mutated := make(map[string]any)

	switch ct {
	case "application/json-patch+json":
		var rawOps []map[string]any
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&rawOps); err != nil || len(rawOps) == 0 {
			writeTMFError(w, http.StatusBadRequest, "400", "valid RFC 6902 JSON-Patch operation array is required")
			return
		}
		workingDoc := make(map[string]any, len(currentDoc))
		for k, v := range currentDoc {
			workingDoc[k] = v
		}
		for idx, rawOp := range rawOps {
			opStr, okOp := rawOp["op"].(string)
			ptrStr, okPath := rawOp["path"].(string)
			if !okOp || strings.TrimSpace(opStr) == "" || !okPath {
				writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("RFC 6902 operation[%d] requires string op and path", idx))
				return
			}
			opLower := strings.ToLower(strings.TrimSpace(opStr))
			ptr := strings.TrimSpace(ptrStr)
			field, ptrErr := decodeRFC6901TopLevelField(ptr)
			if ptrErr != nil {
				writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("RFC 6902 operation[%d]: %s", idx, ptrErr.Error()))
				return
			}
			opVal, hasVal := rawOp["value"]
			switch opLower {
			case "test":
				if !hasVal {
					writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("RFC 6902 test operation[%d] requires a value", idx))
					return
				}
				curVal, exists := workingDoc[field]
				if !exists {
					writeTMFError(w, http.StatusUnprocessableEntity, "422", fmt.Sprintf("RFC 6902 test target path %q does not exist", ptr))
					return
				}
				if !jsonEqualNormalized(curVal, opVal) {
					writeTMFError(w, http.StatusConflict, "409", fmt.Sprintf("RFC 6902 test precondition failed on path %q", ptr))
					return
				}
			case "replace":
				if !hasVal {
					writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("RFC 6902 replace operation[%d] requires a value", idx))
					return
				}
				if _, exists := workingDoc[field]; !exists {
					writeTMFError(w, http.StatusUnprocessableEntity, "422", fmt.Sprintf("RFC 6902 replace target path %q does not exist", ptr))
					return
				}
				if !allowedMutableTMFWorkItemFields[field] {
					writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("TMF attribute %q is immutable or disallowed in JSON-Patch", field))
					return
				}
				if opVal == nil {
					if field != "description" && field != "riskLevel" {
						writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("required TMF attribute %q cannot be set to null", field))
						return
					}
					delete(workingDoc, field)
					continue
				}
				sVal, sErr := extractStrictPatchString(field, opVal)
				if sErr != nil {
					writeTMFError(w, http.StatusBadRequest, "400", sErr.Error())
					return
				}
				workingDoc[field] = sVal
			case "add":
				if !hasVal {
					writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("RFC 6902 add operation[%d] requires a value", idx))
					return
				}
				if !allowedMutableTMFWorkItemFields[field] {
					writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("TMF attribute %q is immutable or disallowed in JSON-Patch", field))
					return
				}
				if opVal == nil {
					if field != "description" && field != "riskLevel" {
						writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("required TMF attribute %q cannot be set to null", field))
						return
					}
					delete(workingDoc, field)
					continue
				}
				sVal, sErr := extractStrictPatchString(field, opVal)
				if sErr != nil {
					writeTMFError(w, http.StatusBadRequest, "400", sErr.Error())
					return
				}
				workingDoc[field] = sVal
			case "remove":
				if _, exists := workingDoc[field]; !exists {
					writeTMFError(w, http.StatusUnprocessableEntity, "422", fmt.Sprintf("RFC 6902 remove target path %q does not exist", ptr))
					return
				}
				if field != "description" && field != "riskLevel" {
					writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("TMF attribute %q cannot be removed", field))
					return
				}
				delete(workingDoc, field)
			default:
				writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("unsupported RFC 6902 op %q", opStr))
				return
			}
		}

		// Diff final workingDoc against currentDoc across all mutable fields.
		for field := range allowedMutableTMFWorkItemFields {
			afterVal, afterExists := workingDoc[field]
			beforeVal, beforeExists := currentDoc[field]
			if !afterExists && beforeExists {
				mutated[field] = ""
			} else if afterExists && (!beforeExists || !jsonEqualNormalized(beforeVal, afterVal)) {
				mutated[field] = afterVal
			}
		}

	case "", "application/merge-patch+json", "application/json":
		var patchMap map[string]any
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&patchMap); err != nil || len(patchMap) == 0 {
			writeTMFError(w, http.StatusBadRequest, "400", "valid RFC 7396 JSON Merge-Patch object is required")
			return
		}
		for k, v := range patchMap {
			if allowedMutableTMFWorkItemFields[k] {
				if v == nil {
					if k != "description" && k != "riskLevel" {
						writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("required TMF attribute %q cannot be set to null", k))
						return
					}
					mutated[k] = ""
				} else {
					sVal, sErr := extractStrictPatchString(k, v)
					if sErr != nil {
						writeTMFError(w, http.StatusBadRequest, "400", sErr.Error())
						return
					}
					mutated[k] = sVal
				}
				continue
			}
			if curVal, exists := currentDoc[k]; exists && jsonEqualNormalized(curVal, v) {
				continue
			}
			writeTMFError(w, http.StatusBadRequest, "400", fmt.Sprintf("TMF attribute %q is immutable", k))
			return
		}

	default:
		writeTMFError(w, http.StatusUnsupportedMediaType, "415", "PATCH requires application/merge-patch+json or application/json-patch+json")
		return
	}

	// Validate ALL field mutations and target lifecycle transition BEFORE taking write locks or opening a DB tx.
	var (
		newTitle      *string
		newDesc       *string
		newSeverity   *v1.SeverityLevel
		newPriority   *int32
		newChangeType *string
		newRiskLevel  *string
		hasFieldMut   bool
	)

	if v, ok := mutated["name"]; ok {
		sVal, _ := extractStrictPatchString("name", v)
		title := strings.TrimSpace(sVal)
		if title == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "name cannot be empty")
			return
		}
		newTitle = &title
		hasFieldMut = true
	}
	if v, ok := mutated["description"]; ok {
		desc, _ := extractStrictPatchString("description", v)
		newDesc = &desc
		hasFieldMut = true
	}
	if v, ok := mutated["severity"]; ok {
		sVal, _ := extractStrictPatchString("severity", v)
		sev := parseTMFSeverity(sVal)
		newSeverity = &sev
		hasFieldMut = true
	}
	if v, ok := mutated["priority"]; ok {
		sVal, _ := extractStrictPatchString("priority", v)
		pInt, pErr := strconv.Atoi(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(sVal)), "p"))
		if pErr != nil || pInt < 1 || pInt > 5 {
			writeTMFError(w, http.StatusBadRequest, "400", "priority must be between 1 and 5")
			return
		}
		p32 := int32(pInt)
		newPriority = &p32
		hasFieldMut = true
	}
	if v, ok := mutated["changeType"]; ok {
		sVal, _ := extractStrictPatchString("changeType", v)
		ctVal := strings.ToLower(strings.TrimSpace(sVal))
		switch ctVal {
		case "standard", "normal", "emergency":
		default:
			writeTMFError(w, http.StatusBadRequest, "400", "changeType must be standard, normal, or emergency")
			return
		}
		newChangeType = &ctVal
		hasFieldMut = true
	}
	if v, ok := mutated["riskLevel"]; ok {
		sVal, _ := extractStrictPatchString("riskLevel", v)
		rlVal := strings.ToLower(strings.TrimSpace(sVal))
		if rlVal != "" {
			switch rlVal {
			case "low", "medium", "high", "critical":
			default:
				writeTMFError(w, http.StatusBadRequest, "400", "riskLevel must be low, medium, high, or critical")
				return
			}
		}
		newRiskLevel = &rlVal
		hasFieldMut = true
	}

	var targetLifecycle string
	var hasTransition bool
	var rawTargetStatus string
	if v, ok := mutated["status"]; ok {
		rawTargetStatus, _ = extractStrictPatchString("status", v)
	} else if v, ok := mutated["state"]; ok {
		rawTargetStatus, _ = extractStrictPatchString("state", v)
	}
	if strings.TrimSpace(rawTargetStatus) != "" {
		mapped, mErr := mapTMFStatusToLifecycleState(wi.Kind, rawTargetStatus)
		if mErr != nil {
			writeTMFError(w, http.StatusBadRequest, "400", mErr.Error())
			return
		}
		canonTarget, _, vErr := validateWorkItemLifecycleState(wi.Kind, mapped)
		if vErr != nil {
			writeTMFConnectError(w, vErr)
			return
		}
		if !strings.EqualFold(canonTarget, wi.LifecycleState) {
			targetLifecycle = canonTarget
			hasTransition = true
		}
	}

	if !hasFieldMut && !hasTransition {
		writeTMFEntity(w, r, http.StatusOK, toTMF(basePath, wi))
		return
	}

	const patchTransitionReason = "TMF Open API v5 PATCH state transition"
	buildPageAckEnv := func(tenantID, pageID, wfID, reason string) temporal.WALDispatchEnvelope {
		return temporal.WALDispatchEnvelope{
			DispatchKind: "signal_oncall_ack",
			TenantID:     tenantID,
			WorkflowID:   wfID,
			SignalName:   temporal.SignalOnCallAck,
			OnCallAckSignal: &temporal.OnCallAckSignalPayload{
				TenantID:            tenantID,
				PageID:              pageID,
				AcknowledgedBySubID: caller.SubjectID,
				Resolved:            true,
				Note:                reason,
			},
		}
	}

	// Persist combined field updates + optional state transition in ONE atomic version-guarded transaction (`B31`, `B02`).
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, wi.TenantId, true)
		if sErr != nil {
			writeTMFConnectError(w, sErr)
			return
		}
		candidate := proto.Clone(wi).(*v1.WorkItem)
		if newTitle != nil {
			candidate.Title = *newTitle
		}
		if newDesc != nil {
			candidate.DescriptionTokenizedMd = s.State.TokenizeTextContext(ctx, sess, candidate.TenantId, *newDesc)
		}
		if newSeverity != nil {
			candidate.Severity = *newSeverity
		}
		if newPriority != nil {
			candidate.Priority = *newPriority
		}
		if newChangeType != nil {
			candidate.ChangeType = *newChangeType
		}
		if newRiskLevel != nil {
			candidate.RiskLevel = *newRiskLevel
		}

		now := timestamppb.Now()
		var (
			tlEntry          *v1.TimelineEntry
			autoResolveActor string
			buildPageSig     func(pageID, wfID string) []byte
			auditAction      = "work_item.updated"
			auditDetail      = map[string]any{"version": wi.Version + 1, "source": "tmf_patch"}
			autoResolveNote  string
		)
		if hasTransition {
			if gErr := s.evaluateWorkItemTransitionGuard(ctx, sess, candidate, targetLifecycle); gErr != nil {
				writeTMFConnectError(w, gErr)
				return
			}
			schedule, err := s.State.workItemSLA(ctx, sess, candidate)
			if err != nil {
				writeTMFConnectError(w, err)
				return
			}
			fromState := applyWorkItemStateTransitionTimers(candidate, targetLifecycle, patchTransitionReason, nil, now, schedule)
			tlEntry = &v1.TimelineEntry{
				TenantId:           candidate.TenantId,
				WorkItemId:         candidate.Id,
				EntryType:          "state_transition",
				Visibility:         v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
				AuthorPseudonymId:  caller.SubjectID,
				AuthorKind:         caller.Role,
				FromLifecycleState: fromState,
				ToLifecycleState:   candidate.LifecycleState,
				StatusChangeReason: patchTransitionReason,
			}
			auditAction = "work_item.transitioned"
			auditDetail = map[string]any{
				"from":           fromState,
				"to":             candidate.LifecycleState,
				"reason":         patchTransitionReason,
				"version":        wi.Version + 1,
				"fields_updated": hasFieldMut,
				"source":         "tmf_patch",
			}
			if isTerminalWorkItemState(candidate.LifecycleState) {
				autoResolveActor = caller.SubjectID
				autoResolveNote = "work_item_" + strings.ToLower(candidate.LifecycleState)
				buildPageSig = func(pageID, wfID string) []byte {
					b, _ := json.Marshal(buildPageAckEnv(candidate.TenantId, pageID, wfID, autoResolveNote))
					return b
				}
			}
		} else {
			candidate.UpdatedAt = now
		}

		auditIn := s.State.BuildAuditInput(candidate.TenantId, caller, auditAction, "openmsp://work_item/"+candidate.DisplayKey, auditDetail)
		savedWI, resolvedPages, _, uErr := s.State.PGStore.UpdateWorkItemCAS(ctx, sess, postgres.UpdateWorkItemCASInput{
			WorkItem:                candidate,
			ExpectedVersion:         wi.Version,
			TimelineEntry:           tlEntry,
			AutoResolvePagesActorID: autoResolveActor,
			BuildPageSignalJSON:     buildPageSig,
			EmitWAL:                 true,
			AuditIn:                 &auditIn,
		})
		if uErr != nil {
			writeTMFConnectError(w, mapStoreErrorToConnect(uErr))
			return
		}
		s.State.SyncWorkItemAuthzTuples(ctx, savedWI)
		if len(resolvedPages) > 0 && s.State.Temporal != nil {
			for _, pg := range resolvedPages {
				if pg != nil && strings.TrimSpace(pg.TemporalWorkflowId) != "" {
					_ = s.State.Temporal.DispatchNow(ctx, buildPageAckEnv(savedWI.TenantId, pg.Id, pg.TemporalWorkflowId, autoResolveNote))
				}
			}
		}
		writeTMFEntity(w, r, http.StatusOK, toTMF(basePath, savedWI))
		return
	}

	// In-memory path: ONE locked CAS check + field update + optional transition + timeline + audit + delta (`B31`, `B02`).
	s.State.mu.Lock()
	if err := s.State.CheckPermissionLocked(caller, wi.TenantId, PermManageWorkItemOps); err != nil {
		s.State.mu.Unlock()
		writeTMFConnectError(w, err)
		return
	}
	liveWI := s.findWorkItemLocked(wi.TenantId, wi.Id)
	if liveWI == nil || liveWI.Kind != wi.Kind || !CanViewVisibility(caller, liveWI.Visibility) {
		s.State.mu.Unlock()
		writeTMFError(w, http.StatusNotFound, "404", "work item not found")
		return
	}
	if liveWI.Version != wi.Version {
		s.State.mu.Unlock()
		writeTMFError(w, http.StatusConflict, "409", postgres.ErrVersionConflict.Error())
		return
	}

	candidate := proto.Clone(liveWI).(*v1.WorkItem)
	if newTitle != nil {
		candidate.Title = *newTitle
	}
	if newDesc != nil {
		candidate.DescriptionTokenizedMd = s.State.tokenizeTextLocked(candidate.TenantId, *newDesc)
	}
	if newSeverity != nil {
		candidate.Severity = *newSeverity
	}
	if newPriority != nil {
		candidate.Priority = *newPriority
	}
	if newChangeType != nil {
		candidate.ChangeType = *newChangeType
	}
	if newRiskLevel != nil {
		candidate.RiskLevel = *newRiskLevel
	}

	now := timestamppb.Now()
	auditAction := "work_item.updated"
	auditDetail := map[string]any{"version": liveWI.Version + 1, "source": "tmf_patch"}
	var resolvedPages []*v1.IncidentPage
	var autoResolveNote string

	if hasTransition {
		if gErr := s.evaluateWorkItemTransitionGuard(ctx, postgres.SessionContext{}, candidate, targetLifecycle); gErr != nil {
			s.State.mu.Unlock()
			writeTMFConnectError(w, gErr)
			return
		}
		schedule, err := s.State.workItemSLA(ctx, postgres.SessionContext{}, candidate)
		if err != nil {
			s.State.mu.Unlock()
			writeTMFConnectError(w, err)
			return
		}
		fromState := applyWorkItemStateTransitionTimers(candidate, targetLifecycle, patchTransitionReason, nil, now, schedule)
		s.State.timelines[candidate.Id] = append(s.State.timelines[candidate.Id], &v1.TimelineEntry{
			Id:                 s.State.nextID("tle"),
			TenantId:           candidate.TenantId,
			WorkItemId:         candidate.Id,
			EntryType:          "STATE_TRANSITION",
			Visibility:         v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			AuthorPseudonymId:  caller.SubjectID,
			AuthorKind:         caller.Role,
			FromLifecycleState: fromState,
			ToLifecycleState:   candidate.LifecycleState,
			StatusChangeReason: patchTransitionReason,
			CreatedAt:          now,
		})
		auditAction = "work_item.transitioned"
		auditDetail = map[string]any{
			"from":           fromState,
			"to":             candidate.LifecycleState,
			"reason":         patchTransitionReason,
			"version":        candidate.Version,
			"fields_updated": hasFieldMut,
			"source":         "tmf_patch",
		}
		if isTerminalWorkItemState(candidate.LifecycleState) {
			autoResolveNote = "work_item_" + strings.ToLower(candidate.LifecycleState)
			for _, pg := range s.State.incidentPages[candidate.TenantId] {
				if pg == nil || (pg.Status != "TRIGGERED" && pg.Status != "ACKNOWLEDGED") || pg.WorkItemId != candidate.Id {
					continue
				}
				if pg.AcknowledgedAt == nil {
					pg.AcknowledgedAt = now
					pg.AcknowledgedByPseudonymId = caller.SubjectID
				}
				pg.Status = "RESOLVED"
				pg.ResolvedAt = now
				pg.UpdatedAt = now
				resolvedPages = append(resolvedPages, proto.Clone(pg).(*v1.IncidentPage))
			}
		}
	} else {
		candidate.Version++
		candidate.UpdatedAt = now
	}

	s.State.workItems[candidate.Id] = candidate
	s.State.emitDeltaLocked(candidate.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, candidate.Id, candidate.Version, v1.DeltaKind_DELTA_KIND_UPSERT, candidate)
	s.State.SyncWorkItemAuthzTuples(ctx, candidate)
	s.State.appendAuditLocked(candidate.TenantId, caller, auditAction, "openmsp://work_item/"+candidate.DisplayKey, auditDetail)
	savedWI := proto.Clone(candidate).(*v1.WorkItem)
	s.State.mu.Unlock()

	if len(resolvedPages) > 0 && s.State.Temporal != nil {
		for _, pg := range resolvedPages {
			if pg != nil && strings.TrimSpace(pg.TemporalWorkflowId) != "" {
				_ = s.State.Temporal.DispatchNow(ctx, buildPageAckEnv(savedWI.TenantId, pg.Id, pg.TemporalWorkflowId, autoResolveNote))
			}
		}
	}

	writeTMFEntity(w, r, http.StatusOK, toTMF(basePath, savedWI))
}

func workItemToTMF655Change(basePath string, wi *v1.WorkItem) map[string]any {
	out := map[string]any{
		"id":               wi.Id,
		"href":             basePath + "/changeManagement/v5/changeRequest/" + url.PathEscape(wi.Id),
		"externalId":       wi.DisplayKey,
		"name":             wi.Title,
		"status":           tmfTicketStatus(wi.LifecycleState),
		"priority":         strconv.Itoa(int(wi.Priority)),
		"changeType":       firstNonEmptyString(wi.ChangeType, "standard"),
		"requestDate":      wi.CreatedAt.AsTime().Format(time.RFC3339),
		"statusChangeDate": wi.UpdatedAt.AsTime().Format(time.RFC3339),
		"relatedParty":     relatedTenantParty(wi.TenantId),
		"@type":            "ChangeRequest",
		"@baseType":        "Entity",
		"@schemaLocation":  basePath + "/schema/v5/ChangeRequest.schema.json",
	}
	if desc := scrubTMFTokenizedPIIString(wi.DescriptionTokenizedMd); desc != "" {
		out["description"] = desc
	}
	if rl := strings.TrimSpace(wi.RiskLevel); rl != "" {
		out["riskLevel"] = rl
	}
	if wi.PlannedStartAt != nil && wi.PlannedStartAt.IsValid() {
		out["scheduledDate"] = wi.PlannedStartAt.AsTime().Format(time.RFC3339)
	}
	if wi.PlannedEndAt != nil && wi.PlannedEndAt.IsValid() {
		out["completionDate"] = wi.PlannedEndAt.AsTime().Format(time.RFC3339)
	}
	return out
}

func workItemToTMF656Problem(basePath string, wi *v1.WorkItem) map[string]any {
	out := map[string]any{
		"id":               wi.Id,
		"href":             basePath + "/serviceProblemManagement/v5/serviceProblem/" + url.PathEscape(wi.Id),
		"externalId":       wi.DisplayKey,
		"name":             wi.Title,
		"status":           tmfTicketStatus(wi.LifecycleState),
		"priority":         strconv.Itoa(int(wi.Priority)),
		"severity":         tmfSeverity(wi.Severity),
		"creationDate":     wi.CreatedAt.AsTime().Format(time.RFC3339),
		"statusChangeDate": wi.UpdatedAt.AsTime().Format(time.RFC3339),
		"relatedParty":     relatedTenantParty(wi.TenantId),
		"@type":            "ServiceProblem",
		"@baseType":        "Entity",
		"@schemaLocation":  basePath + "/schema/v5/ServiceProblem.schema.json",
	}
	if desc := scrubTMFTokenizedPIIString(wi.DescriptionTokenizedMd); desc != "" {
		out["description"] = desc
	}
	return out
}

func formatStatementRFC3339(ts interface {
	IsValid() bool
	AsTime() time.Time
}) string {
	if ts == nil || !ts.IsValid() {
		return ""
	}
	return ts.AsTime().UTC().Format(time.RFC3339)
}

func usageStatementToTMF635(basePath string, st *v1.TenantUsageStatement) map[string]any {
	genDate := time.Now().UTC().Format(time.RFC3339)
	if st.GeneratedAt != nil && st.GeneratedAt.IsValid() {
		genDate = st.GeneratedAt.AsTime().UTC().Format(time.RFC3339)
	}
	pStart := formatStatementRFC3339(st.PeriodStart)
	pEnd := formatStatementRFC3339(st.PeriodEnd)
	chars := []map[string]any{
		{"name": "providerId", "valueType": "string", "value": st.ProviderId, "@type": "StringCharacteristic"},
		{"name": "billingPeriod", "valueType": "string", "value": st.BillingPeriod, "@type": "StringCharacteristic"},
		{"name": "periodStart", "valueType": "string", "value": pStart, "@type": "StringCharacteristic"},
		{"name": "periodEnd", "valueType": "string", "value": pEnd, "@type": "StringCharacteristic"},
		{"name": "generatedAt", "valueType": "string", "value": genDate, "@type": "StringCharacteristic"},
		{"name": "activeSubjectSeats", "valueType": "integer", "value": st.ActiveSubjectSeats, "@type": "IntegerCharacteristic"},
		{"name": "workItemsTotal", "valueType": "integer", "value": st.WorkItemsTotal, "@type": "IntegerCharacteristic"},
		{"name": "troubleTicketsCount", "valueType": "integer", "value": st.TroubleTicketsCount, "@type": "IntegerCharacteristic"},
		{"name": "serviceOrdersCount", "valueType": "integer", "value": st.ServiceOrdersCount, "@type": "IntegerCharacteristic"},
		{"name": "changesCount", "valueType": "integer", "value": st.ChangesCount, "@type": "IntegerCharacteristic"},
		{"name": "problemsCount", "valueType": "integer", "value": st.ProblemsCount, "@type": "IntegerCharacteristic"},
		{"name": "p1P2IncidentsCount", "valueType": "integer", "value": st.P1P2IncidentsCount, "@type": "IntegerCharacteristic"},
		{"name": "slaEvaluatedCount", "valueType": "integer", "value": st.SlaEvaluatedCount, "@type": "IntegerCharacteristic"},
		{"name": "slaMetCount", "valueType": "integer", "value": st.SlaMetCount, "@type": "IntegerCharacteristic"},
		{"name": "slaBreachedCount", "valueType": "integer", "value": st.SlaBreachedCount, "@type": "IntegerCharacteristic"},
		{"name": "slaComplianceBasisPoints", "valueType": "integer", "value": st.SlaComplianceBasisPoints, "@type": "IntegerCharacteristic"},
		{"name": "slaBreachedMinutesTotal", "valueType": "integer", "value": st.SlaBreachedMinutesTotal, "@type": "IntegerCharacteristic"},
		{"name": "agentExecutionsTotal", "valueType": "integer", "value": st.AgentExecutionsTotal, "@type": "IntegerCharacteristic"},
		{"name": "agentTier0Tier1Count", "valueType": "integer", "value": st.AgentTier0Tier1Count, "@type": "IntegerCharacteristic"},
		{"name": "agentTier2Tier3AutonomousCount", "valueType": "integer", "value": st.AgentTier2Tier3AutonomousCount, "@type": "IntegerCharacteristic"},
		{"name": "llmPromptTokensTotal", "valueType": "integer", "value": st.LlmPromptTokensTotal, "@type": "IntegerCharacteristic"},
		{"name": "llmCompletionTokensTotal", "valueType": "integer", "value": st.LlmCompletionTokensTotal, "@type": "IntegerCharacteristic"},
		{"name": "discoveredSidResourcesCount", "valueType": "integer", "value": st.DiscoveredSidResourcesCount, "@type": "IntegerCharacteristic"},
		{"name": "jcsStatementSha256", "valueType": "string", "value": st.JcsStatementSha256, "@type": "StringCharacteristic"},
		{"name": "openbaoTransitHmac", "valueType": "string", "value": st.OpenbaoTransitHmac, "@type": "StringCharacteristic"},
	}
	return map[string]any{
		"id":                  st.Id,
		"href":                basePath + "/usageManagement/v5/usage/" + url.PathEscape(st.Id),
		"usageDate":           genDate,
		"usageType":           "OpenMSPTenantMonthlyMetering",
		"description":         fmt.Sprintf("OpenBao-signed TMF635 Tenant Usage & SLA Statement (%s)", st.BillingPeriod),
		"status":              "rated",
		"relatedParty":        relatedTenantParty(st.TenantId),
		"usageCharacteristic": chars,
		"@type":               "Usage",
		"@baseType":           "Entity",
		"@schemaLocation":     basePath + "/schema/v5/Usage.schema.json",
	}
}

func wantsCSVExport(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "csv") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/csv")
}

// escapeCSVFormulaCell neutralizes CSV spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`)
// before writing cells to Finance/ERP CSV downloads.
func escapeCSVFormulaCell(val string) string {
	if val == "" {
		return ""
	}
	switch val[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + val
	default:
		return val
	}
}

func escapeCSVRecord(cells []string) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		out[i] = escapeCSVFormulaCell(c)
	}
	return out
}

func writeUsageStatementsCSV(w http.ResponseWriter, statements []*v1.TenantUsageStatement) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="openmsp-tmf635-usage.csv"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if len(statements) == 1 && statements[0] != nil {
		w.Header().Set("X-OpenMSP-Statement-JCS-SHA256", statements[0].JcsStatementSha256)
		w.Header().Set("X-OpenMSP-Transit-HMAC", statements[0].OpenbaoTransitHmac)
	}
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"statement_id",
		"provider_id",
		"tenant_id",
		"billing_period",
		"period_start",
		"period_end",
		"generated_at",
		"active_subject_seats",
		"work_items_total",
		"trouble_tickets_count",
		"service_orders_count",
		"changes_count",
		"problems_count",
		"p1_p2_incidents_count",
		"sla_evaluated_count",
		"sla_met_count",
		"sla_breached_count",
		"sla_compliance_basis_points",
		"sla_breached_minutes_total",
		"agent_executions_total",
		"agent_tier0_tier1_count",
		"agent_tier2_tier3_autonomous_count",
		"llm_prompt_tokens_total",
		"llm_completion_tokens_total",
		"discovered_sid_resources_count",
		"jcs_statement_sha256",
		"openbao_transit_hmac",
	})
	for _, st := range statements {
		if st == nil {
			continue
		}
		_ = cw.Write(escapeCSVRecord([]string{
			st.Id,
			st.ProviderId,
			st.TenantId,
			st.BillingPeriod,
			formatStatementRFC3339(st.PeriodStart),
			formatStatementRFC3339(st.PeriodEnd),
			formatStatementRFC3339(st.GeneratedAt),
			strconv.FormatInt(st.ActiveSubjectSeats, 10),
			strconv.FormatInt(st.WorkItemsTotal, 10),
			strconv.FormatInt(st.TroubleTicketsCount, 10),
			strconv.FormatInt(st.ServiceOrdersCount, 10),
			strconv.FormatInt(st.ChangesCount, 10),
			strconv.FormatInt(st.ProblemsCount, 10),
			strconv.FormatInt(st.P1P2IncidentsCount, 10),
			strconv.FormatInt(st.SlaEvaluatedCount, 10),
			strconv.FormatInt(st.SlaMetCount, 10),
			strconv.FormatInt(st.SlaBreachedCount, 10),
			strconv.Itoa(int(st.SlaComplianceBasisPoints)),
			strconv.FormatInt(st.SlaBreachedMinutesTotal, 10),
			strconv.FormatInt(st.AgentExecutionsTotal, 10),
			strconv.FormatInt(st.AgentTier0Tier1Count, 10),
			strconv.FormatInt(st.AgentTier2Tier3AutonomousCount, 10),
			strconv.FormatInt(st.LlmPromptTokensTotal, 10),
			strconv.FormatInt(st.LlmCompletionTokensTotal, 10),
			strconv.FormatInt(st.DiscoveredSidResourcesCount, 10),
			st.JcsStatementSha256,
			st.OpenbaoTransitHmac,
		}))
	}
	cw.Flush()
}

func (s *ControlPlaneServer) resolveAuthorizedUsageTenantIDs(ctx context.Context, caller CallerPrincipal, minZed string) ([]string, error) {
	if caller.Role == "client_requester" {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("client_requester cannot access TMF635 usage statements"))
	}
	perm := PermReadOperational
	if caller.Role == "compliance_auditor" {
		perm = PermReadPortal
	}
	authMap, err := s.State.AuthorizedTenantMapContext(ctx, caller, perm, false, minZed)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(authMap))
	for tid, ok := range authMap {
		if ok && strings.TrimSpace(tid) != "" {
			out = append(out, tid)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *ControlPlaneServer) mountTMFv5ExtendedAPIs(mux *http.ServeMux, base string) {
	// Note: All 11 TMF v5 `/hub` endpoints (including TMF655, TMF656, TMF635) are registered
	// from `canonicalTMFv5Specs` in `mountTMFFacadeAndProbes` (`D08`, `B21`).

	// JSON Schema metadata endpoint referenced by `@schemaLocation` in CTK validators
	mux.HandleFunc(base+"/schema/v5/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, base+"/schema/v5/"), ".schema.json")
		if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
			writeTMFError(w, http.StatusNotFound, "404", "schema not found")
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$id":     base + "/schema/v5/" + name + ".schema.json",
			"title":   name,
			"type":    "object",
			"required": []string{
				"id",
				"href",
				"@type",
			},
		})
	})

	// =========================================================================
	// 9. TMF655 Change Management v5 (`/changeManagement/v5/changeRequest`)
	// =========================================================================
	chgBase := base + "/changeManagement/v5/changeRequest"
	mux.HandleFunc(chgBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access TMF655 Change Management")
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			items, err := s.State.SortedWorkItemsContext(ctx, caller, nil, ExtractMinZedToken(r.Header))
			if err != nil {
				writeTMFConnectError(w, err)
				return
			}
			var tmf []map[string]any
			for _, wi := range items {
				if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
					tmf = append(tmf, workItemToTMF655Change(base, wi))
				}
			}
			writeTMFList(w, r, tmf)

		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
			var body struct {
				IdempotencyKey string `json:"idempotencyKey"`
				TenantID       string `json:"tenantId"`
				Name           string `json:"name"`
				Description    string `json:"description"`
				Priority       string `json:"priority"`
				ChangeType     string `json:"changeType"`
				RiskLevel      string `json:"riskLevel"`
				RelatedParty   []struct {
					ID string `json:"id"`
				} `json:"relatedParty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
				writeTMFError(w, http.StatusBadRequest, "400", "valid ChangeRequest JSON with name is required")
				return
			}
			tid := strings.TrimSpace(body.TenantID)
			if tid == "" && len(body.RelatedParty) > 0 {
				tid = strings.TrimSpace(body.RelatedParty[0].ID)
			}
			if tid == "" {
				tid = caller.BoundTenantID
			}
			prio := 3
			if strings.TrimSpace(body.Priority) != "" {
				parsedPrio, pErr := strconv.Atoi(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(body.Priority)), "p"))
				if pErr != nil || parsedPrio < 1 || parsedPrio > 5 {
					writeTMFError(w, http.StatusBadRequest, "400", "priority must be between 1 and 5")
					return
				}
				prio = parsedPrio
			}
			created, cErr := s.CreateWorkItem(ctx, cloneHeaderOntoConnect(&v1.CreateWorkItemRequest{
				IdempotencyKey: extractTMFIdempotencyKey(r, body.IdempotencyKey),
				TenantId:       tid,
				Kind:           v1.WorkItemKind_WORK_ITEM_KIND_CHANGE,
				Title:          body.Name,
				DescriptionMd:  body.Description,
				Priority:       int32(prio),
				ChangeType:     firstNonEmptyString(body.ChangeType, "standard"),
				RiskLevel:      firstNonEmptyString(body.RiskLevel, "low"),
			}, r.Header))
			if cErr != nil {
				writeTMFConnectError(w, cErr)
				return
			}
			writeTMFEntity(w, r, http.StatusCreated, workItemToTMF655Change(base, created.Msg.WorkItem))

		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	mux.HandleFunc(chgBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access TMF655 Change Management")
			return
		}
		itemID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, chgBase+"/"))
		wi, allowed := s.findAuthorizedTMFWorkItem(r.Context(), r, caller, itemID, v1.WorkItemKind_WORK_ITEM_KIND_CHANGE)
		if !allowed {
			writeTMFError(w, http.StatusNotFound, "404", "changeRequest not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeTMFEntity(w, r, http.StatusOK, workItemToTMF655Change(base, wi))
		case http.MethodPatch:
			s.handleTMFWorkItemPatch(w, r, caller, base, wi, workItemToTMF655Change)
		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	// =========================================================================
	// 10. TMF656 Service Problem Management v5 (`/serviceProblemManagement/v5/serviceProblem`)
	// =========================================================================
	prbBase := base + "/serviceProblemManagement/v5/serviceProblem"
	mux.HandleFunc(prbBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access TMF656 Service Problem Management")
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			items, err := s.State.SortedWorkItemsContext(ctx, caller, nil, ExtractMinZedToken(r.Header))
			if err != nil {
				writeTMFConnectError(w, err)
				return
			}
			var tmf []map[string]any
			for _, wi := range items {
				if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM {
					tmf = append(tmf, workItemToTMF656Problem(base, wi))
				}
			}
			writeTMFList(w, r, tmf)

		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
			var body struct {
				IdempotencyKey string `json:"idempotencyKey"`
				TenantID       string `json:"tenantId"`
				Name           string `json:"name"`
				Description    string `json:"description"`
				Severity       string `json:"severity"`
				Priority       string `json:"priority"`
				RelatedParty   []struct {
					ID string `json:"id"`
				} `json:"relatedParty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
				writeTMFError(w, http.StatusBadRequest, "400", "valid ServiceProblem JSON with name is required")
				return
			}
			tid := strings.TrimSpace(body.TenantID)
			if tid == "" && len(body.RelatedParty) > 0 {
				tid = strings.TrimSpace(body.RelatedParty[0].ID)
			}
			if tid == "" {
				tid = caller.BoundTenantID
			}
			prio := 2
			if strings.TrimSpace(body.Priority) != "" {
				parsedPrio, pErr := strconv.Atoi(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(body.Priority)), "p"))
				if pErr != nil || parsedPrio < 1 || parsedPrio > 5 {
					writeTMFError(w, http.StatusBadRequest, "400", "priority must be between 1 and 5")
					return
				}
				prio = parsedPrio
			}
			created, cErr := s.CreateWorkItem(ctx, cloneHeaderOntoConnect(&v1.CreateWorkItemRequest{
				IdempotencyKey: extractTMFIdempotencyKey(r, body.IdempotencyKey),
				TenantId:       tid,
				Kind:           v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM,
				Title:          body.Name,
				DescriptionMd:  body.Description,
				Severity:       parseTMFSeverity(body.Severity),
				Priority:       int32(prio),
			}, r.Header))
			if cErr != nil {
				writeTMFConnectError(w, cErr)
				return
			}
			writeTMFEntity(w, r, http.StatusCreated, workItemToTMF656Problem(base, created.Msg.WorkItem))

		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	mux.HandleFunc(prbBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
			writeTMFError(w, http.StatusForbidden, "403", "role cannot access TMF656 Service Problem Management")
			return
		}
		itemID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, prbBase+"/"))
		wi, allowed := s.findAuthorizedTMFWorkItem(r.Context(), r, caller, itemID, v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM)
		if !allowed {
			writeTMFError(w, http.StatusNotFound, "404", "serviceProblem not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeTMFEntity(w, r, http.StatusOK, workItemToTMF656Problem(base, wi))
		case http.MethodPatch:
			s.handleTMFWorkItemPatch(w, r, caller, base, wi, workItemToTMF656Problem)
		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	// =========================================================================
	// 11. TMF635 Usage Management v5 (`/usageManagement/v5/usage`, JSON + signed CSV)
	// =========================================================================
	usgBase := base + "/usageManagement/v5/usage"
	mux.HandleFunc(usgBase, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		ctx := r.Context()
		switch r.Method {
		case http.MethodPost:
			r.Body = http.MaxBytesReader(w, r.Body, maxTMFBodyBytes)
			var body struct {
				TenantID      string `json:"tenantId"`
				BillingPeriod string `json:"billingPeriod"`
				RelatedParty  []struct {
					ID string `json:"id"`
				} `json:"relatedParty"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			tid := strings.TrimSpace(body.TenantID)
			if tid == "" && len(body.RelatedParty) > 0 {
				tid = strings.TrimSpace(body.RelatedParty[0].ID)
			}
			if tid == "" {
				tid = caller.BoundTenantID
			}
			genRes, gErr := s.GenerateTenantUsageStatement(ctx, cloneHeaderOntoConnect(&v1.GenerateTenantUsageStatementRequest{
				TenantId:      tid,
				BillingPeriod: body.BillingPeriod,
			}, r.Header))
			if gErr != nil {
				writeTMFConnectError(w, gErr)
				return
			}
			st := genRes.Msg.Statement
			w.Header().Set("X-OpenMSP-Statement-JCS-SHA256", st.JcsStatementSha256)
			w.Header().Set("X-OpenMSP-Transit-HMAC", st.OpenbaoTransitHmac)
			writeTMFEntity(w, r, http.StatusCreated, usageStatementToTMF635(base, st))

		case http.MethodGet:
			tid := strings.TrimSpace(r.URL.Query().Get("tenantId"))
			if tid == "" {
				tid = strings.TrimSpace(r.Header.Get("X-OpenMSP-Tenant-Id"))
			}
			if tid == "" {
				tid = caller.BoundTenantID
			}

			var tenantIDs []string
			if tid != "" {
				tenantIDs = []string{tid}
			} else {
				var aErr error
				tenantIDs, aErr = s.resolveAuthorizedUsageTenantIDs(ctx, caller, ExtractMinZedToken(r.Header))
				if aErr != nil {
					writeTMFConnectError(w, aErr)
					return
				}
			}

			var allStatements []*v1.TenantUsageStatement
			for _, targetTID := range tenantIDs {
				listRes, lErr := s.ListTenantUsageStatements(ctx, cloneHeaderOntoConnect(&v1.ListTenantUsageStatementsRequest{
					TenantId: targetTID,
				}, r.Header))
				if lErr != nil {
					if tid != "" {
						writeTMFConnectError(w, lErr)
						return
					}
					continue
				}
				allStatements = append(allStatements, listRes.Msg.Statements...)
			}
			if wantsCSVExport(r) {
				writeUsageStatementsCSV(w, allStatements)
				return
			}
			tmf := make([]map[string]any, 0, len(allStatements))
			for _, st := range allStatements {
				tmf = append(tmf, usageStatementToTMF635(base, st))
			}
			writeTMFList(w, r, tmf)

		default:
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		}
	})

	mux.HandleFunc(usgBase+"/", func(w http.ResponseWriter, r *http.Request) {
		caller, ok := s.authenticateTMF(w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		ctx := r.Context()
		stmtID, _ := url.PathUnescape(strings.TrimPrefix(r.URL.Path, usgBase+"/"))
		tid := strings.TrimSpace(r.URL.Query().Get("tenantId"))
		if tid == "" {
			tid = strings.TrimSpace(r.Header.Get("X-OpenMSP-Tenant-Id"))
		}
		if tid == "" {
			tid = caller.BoundTenantID
		}

		var tenantIDs []string
		if tid != "" {
			tenantIDs = []string{tid}
		} else {
			var aErr error
			tenantIDs, aErr = s.resolveAuthorizedUsageTenantIDs(ctx, caller, ExtractMinZedToken(r.Header))
			if aErr != nil {
				writeTMFConnectError(w, aErr)
				return
			}
		}

		for _, targetTID := range tenantIDs {
			verRes, vErr := s.VerifyUsageStatementSignature(ctx, cloneHeaderOntoConnect(&v1.VerifyUsageStatementSignatureRequest{
				TenantId:    targetTID,
				StatementId: stmtID,
			}, r.Header))
			if vErr != nil {
				if tid != "" || connect.CodeOf(vErr) != connect.CodeNotFound {
					writeTMFConnectError(w, vErr)
					return
				}
				continue
			}
			// M5-P1-13: Fail closed if stored JCS SHA-256 or OpenBao Transit HMAC verification failed!
			if !verRes.Msg.JcsDigestValid || !verRes.Msg.SignatureValid {
				writeTMFError(w, http.StatusInternalServerError, "500", "usage statement cryptographic integrity verification failed")
				return
			}
			st := verRes.Msg.Statement
			w.Header().Set("X-OpenMSP-Statement-JCS-SHA256", st.JcsStatementSha256)
			w.Header().Set("X-OpenMSP-Transit-HMAC", st.OpenbaoTransitHmac)
			if wantsCSVExport(r) {
				writeUsageStatementsCSV(w, []*v1.TenantUsageStatement{st})
				return
			}
			writeTMFEntity(w, r, http.StatusOK, usageStatementToTMF635(base, st))
			return
		}
		writeTMFError(w, http.StatusNotFound, "404", "usage statement not found")
	})
}
