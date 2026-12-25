package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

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

func mutableWorkField(kind v1.WorkItemKind, field string) bool {
	switch field {
	case "name", "description", "priority", "status":
		return true
	case "severity":
		return kind != v1.WorkItemKind_WORK_ITEM_KIND_CHANGE
	case "changeType", "riskLevel":
		return kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE
	}
	return false
}

func removableWorkField(field string) bool { return field == "description" || field == "riskLevel" }

func equalPatchValues(a, b any) bool {
	// A numeric priority retains its JSON type during the operation sequence.
	// RFC 6902 compares numbers by value, even if their spelling differs.
	if n, ok := a.(json.Number); ok {
		m, ok := b.(json.Number)
		if !ok {
			return false
		}
		x, e := n.Float64()
		y, f := m.Float64()
		return e == nil && f == nil && x == y
	}
	ab, err := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err == nil && err2 == nil && bytes.Equal(ab, bb)
}

// Apply the operations to the wire representation, including the results of
// previous operations. Conversion to the storage types happens only at the end.
func applyTMFOps(kind v1.WorkItemKind, doc map[string]any, ops []map[string]any) (int, error) {
	for i, item := range ops {
		op, _ := item["op"].(string)
		path, _ := item["path"].(string)
		key, err := decodeRFC6901TopLevelField(path)
		if err != nil {
			return 400, fmt.Errorf("operation %d: %w", i, err)
		}
		before, exists := doc[key]
		value, supplied := item["value"]
		switch op {
		case "test", "add", "replace":
			if !supplied {
				return 400, fmt.Errorf("operation %d requires a value", i)
			}
		case "remove":
		default:
			return 400, fmt.Errorf("unsupported RFC 6902 operation %q", op)
		}
		if op != "add" && !exists {
			return 422, fmt.Errorf("operation %d target %q does not exist", i, path)
		}
		if op == "test" {
			if !equalPatchValues(before, value) {
				return 409, fmt.Errorf("test precondition failed on %q", path)
			}
			continue
		}
		if !mutableWorkField(kind, key) {
			return 400, fmt.Errorf("cannot edit %q on this resource", key)
		}
		if op == "remove" {
			if !removableWorkField(key) {
				return 400, fmt.Errorf("cannot remove %q", key)
			}
			delete(doc, key)
		} else {
			doc[key] = value
		}
	}
	return 0, nil
}

func readTMFPatch(w http.ResponseWriter, r *http.Request, kind v1.WorkItemKind, current map[string]any) (map[string]any, bool) {
	ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	next := maps.Clone(current)
	switch strings.ToLower(strings.TrimSpace(ct)) {
	case "application/json-patch+json":
		var ops []map[string]any
		if !decodeTMFBody(w, r, &ops) || len(ops) == 0 {
			writeTMFError(w, 400, "400", "expected one nonempty JSON Patch array")
			return nil, false
		}
		if code, err := applyTMFOps(kind, next, ops); err != nil {
			writeTMFError(w, code, fmt.Sprint(code), err.Error())
			return nil, false
		}
	case "", "application/json", "application/merge-patch+json":
		var patch map[string]any
		if !decodeTMFBody(w, r, &patch) || len(patch) == 0 {
			writeTMFError(w, 400, "400", "expected one nonempty JSON Merge Patch object")
			return nil, false
		}
		maps.Copy(next, patch)
	default:
		writeTMFError(w, 415, "415", "use application/merge-patch+json or application/json-patch+json")
		return nil, false
	}
	for key := range current {
		if _, exists := next[key]; !exists {
			next[key] = nil
		}
	}
	changes := map[string]any{}
	for key, value := range next {
		if old, ok := current[key]; ok && equalPatchValues(old, value) {
			continue
		}
		if !mutableWorkField(kind, key) {
			writeTMFError(w, 400, "400", fmt.Sprintf("cannot edit %q on this resource", key))
			return nil, false
		}
		if value == nil && removableWorkField(key) {
			value = ""
		}
		if _, ok := value.(string); !ok && key != "priority" {
			writeTMFError(w, 400, "400", fmt.Sprintf("supply a string for %q", key))
			return nil, false
		}
		changes[key] = value
	}
	return changes, true
}

type tmfWorkEdit struct {
	fields *v1.UpdateWorkItemRequest
	target string
}

func parseTMFEdit(wi *v1.WorkItem, changes map[string]any) (tmfWorkEdit, error) {
	var edit tmfWorkEdit
	if v, ok := changes["status"]; ok {
		mapped, err := mapTMFStatusToLifecycleState(wi.Kind, v.(string))
		if err != nil {
			return edit, invalidWorkItem(err.Error())
		}
		state, _, err := validateWorkItemLifecycleState(wi.Kind, mapped)
		if err != nil {
			return edit, err
		}
		if state != wi.LifecycleState {
			edit.target = state
		}
		delete(changes, "status")
	}
	if len(changes) == 0 {
		return edit, nil
	}
	m := &v1.UpdateWorkItemRequest{WorkItemId: wi.Id, TenantId: wi.TenantId, ExpectedVersion: wi.Version}
	if name, ok := changes["name"].(string); ok {
		name = strings.TrimSpace(name)
		if name == "" {
			return edit, invalidWorkItem("name cannot be empty")
		}
		m.Title = &name
	}
	if desc, ok := changes["description"].(string); ok {
		m.DescriptionMd = &desc
	}
	if kind, ok := changes["changeType"].(string); ok {
		m.ChangeType = &kind
	}
	if risk, ok := changes["riskLevel"].(string); ok {
		m.RiskLevel = &risk
	}
	if raw, ok := changes["severity"].(string); ok {
		level, err := parseTMFSeverity(raw)
		if err != nil {
			return edit, invalidWorkItem(err.Error())
		}
		m.Severity = &level
	}
	if raw, ok := changes["priority"]; ok {
		priority, err := parseTMFPriority(raw)
		if err != nil {
			return edit, invalidWorkItem(err.Error())
		}
		m.Priority = &priority
	}
	edit.fields = m
	return edit, nil
}

func (s *ControlPlaneServer) handleTMFWorkItemPatch(w http.ResponseWriter, r *http.Request, caller CallerPrincipal, base string, wi *v1.WorkItem, spec tmfOpenAPISpecMeta) {
	ctx := r.Context()
	if err := s.State.CheckPermissionContext(ctx, caller, wi.TenantId, PermManageWorkItemOps, true); err != nil {
		writeTMFConnectError(w, err)
		return
	}
	changes, ok := readTMFPatch(w, r, wi.Kind, spec.workItem(base, wi))
	if !ok {
		return
	}
	edit, err := parseTMFEdit(wi, changes)
	if err != nil {
		writeTMFConnectError(w, err)
		return
	}
	if edit.fields != nil || edit.target != "" {
		wi, err = s.commitTMFEdit(ctx, caller, wi, edit)
		if err != nil {
			writeTMFConnectError(w, err)
			return
		}
	}
	writeTMFEntity(w, r, http.StatusOK, spec.workItem(base, wi))
}

type tmfWorkChange struct {
	item     *v1.WorkItem
	timeline *v1.TimelineEntry
	action   string
	detail   map[string]any
}

// A combined field edit and transition has one version, one audit event
// and one set of timer changes. Call under the state lock or command transaction.
func (s *ControlPlaneServer) prepareTMFEdit(ctx context.Context, sess postgres.SessionContext, caller CallerPrincipal, before *v1.WorkItem, edit tmfWorkEdit) (tmfWorkChange, error) {
	wi := proto.Clone(before).(*v1.WorkItem)
	change := tmfWorkChange{item: wi, action: "work_item.updated", detail: map[string]any{"version": before.Version + 1, "source": "tmf_patch"}}
	if edit.fields != nil {
		if err := s.applyWorkItemEdit(ctx, sess, wi, edit.fields); err != nil {
			return tmfWorkChange{}, err
		}
	}
	if edit.target == "" {
		wi.Version++
		return change, nil
	}
	if err := s.evaluateWorkItemTransitionGuard(ctx, sess, wi, edit.target); err != nil {
		return tmfWorkChange{}, err
	}
	const reason = "TMF Open API v5 PATCH state transition"
	now := timestamppb.Now()
	if s.State.PGStore == nil {
		schedule, err := s.State.workItemSLA(ctx, sess, wi)
		if err != nil {
			return tmfWorkChange{}, err
		}
		applyWorkItemStateTransitionTimers(wi, edit.target, reason, nil, now, schedule)
	} else {
		setWorkItemState(wi, edit.target, reason, nil, now)
	}
	change.timeline = transitionEntry(caller, wi, before.LifecycleState, v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER, "")
	change.action = "work_item.transitioned"
	change.detail["from"] = before.LifecycleState
	change.detail["to"] = wi.LifecycleState
	change.detail["reason"] = reason
	change.detail["fields_updated"] = edit.fields != nil
	return change, nil
}

func (s *ControlPlaneServer) commitTMFEdit(ctx context.Context, caller CallerPrincipal, wi *v1.WorkItem, edit tmfWorkEdit) (*v1.WorkItem, error) {
	st := s.State
	subject := "openmsp://work_item/" + wi.DisplayKey
	if st.PGStore != nil {
		sess, err := st.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, wi.TenantId, true)
		if err != nil {
			return nil, err
		}
		var saved *v1.WorkItem
		op, err := st.PGStore.WithDeliveries(ctx, sess, func(ctx context.Context) error {
			change, err := s.prepareTMFEdit(ctx, sess, caller, wi, edit)
			if err != nil {
				return err
			}
			audit := st.BuildAuditInput(wi.TenantId, caller, change.action, subject, change.detail)
			saved, _, err = s.saveWorkItemCAS(ctx, sess, caller, postgres.UpdateWorkItemCASInput{
				WorkItem: change.item, ExpectedVersion: wi.Version, TimelineEntry: change.timeline, AuditIn: &audit,
			})
			return err
		})
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return saved, st.completeCommand(ctx, op)
	}
	st.mu.Lock()
	updated, pages, err := s.commitTMFEditLocked(ctx, caller, wi, edit, subject)
	st.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(pages) > 0 {
		if err := s.deliverResolutions(ctx, caller, pages, "work_item_"+strings.ToLower(updated.LifecycleState)); err != nil {
			return nil, err
		}
	}
	return updated, nil
}

func (s *ControlPlaneServer) commitTMFEditLocked(ctx context.Context, caller CallerPrincipal, wi *v1.WorkItem, edit tmfWorkEdit, subject string) (*v1.WorkItem, []*v1.IncidentPage, error) {
	st := s.State
	if err := st.CheckPermissionLocked(caller, wi.TenantId, PermManageWorkItemOps); err != nil {
		return nil, nil, err
	}
	live := s.findWorkItemLocked(wi.TenantId, wi.Id)
	if live == nil || live.Kind != wi.Kind || !CanViewVisibility(caller, live.Visibility) {
		return nil, nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	if live.Version != wi.Version {
		return nil, nil, connect.NewError(connect.CodeAborted, postgres.ErrVersionConflict)
	}
	change, err := s.prepareTMFEdit(ctx, postgres.SessionContext{}, caller, live, edit)
	if err != nil {
		return nil, nil, err
	}
	updated := change.item
	var pages []*v1.IncidentPage
	if change.timeline != nil {
		st.timelines[wi.Id] = append(st.timelines[wi.Id], change.timeline)
		if sla.IsTerminal(updated.LifecycleState) {
			pages = st.resolvePagesLocked(caller, wi.TenantId, wi.Id, "")
		}
	}
	st.workItems[wi.Id] = updated
	st.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, updated.Version, v1.DeltaKind_DELTA_KIND_UPSERT, updated)
	st.appendAuditLocked(wi.TenantId, caller, change.action, subject, change.detail)
	return proto.Clone(updated).(*v1.WorkItem), pages, nil
}
