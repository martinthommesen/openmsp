package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
)

var (
	// ErrVersionConflict indicates an optimistic-concurrency CAS mismatch (`WHERE version = $expected` matched 0 rows).
	ErrVersionConflict = errors.New("postgres: optimistic concurrency version conflict")
	// ErrIdempotencyConflict indicates an idempotency key was reused with a different request SHA-256 digest.
	ErrIdempotencyConflict = errors.New("postgres: idempotency key reused with different request payload")
	// ErrIdempotencyInFlight indicates an identical idempotent command is still executing concurrently.
	ErrIdempotencyInFlight = errors.New("postgres: idempotent command currently in flight")
	// ErrPolicyReferencedByPages indicates an escalation policy cannot be hard-deleted because incident pages reference it.
	ErrPolicyReferencedByPages = errors.New("postgres: escalation policy is referenced by incident pages; archive instead")
	// ErrPolicyArchived indicates an escalation policy has been soft-archived and cannot accept new active triggers.
	ErrPolicyArchived = errors.New("postgres: escalation policy is archived")
	// ErrStaleEscalationStep indicates an out-of-order or stale escalation `(cycle, step)` callback.
	ErrStaleEscalationStep = errors.New("postgres: stale or out-of-order escalation step transition")
	// ErrInvalidLifecycleState indicates a work item target lifecycle state is not valid for its kind.
	ErrInvalidLifecycleState = errors.New("postgres: invalid work item lifecycle state")
)

// SessionContext carries transaction-scoped PostgreSQL GUC parameters (`SET LOCAL` / `set_config(..., true)`)
// evaluated by the `FORCE ROW LEVEL SECURITY` policies in `001`..`006`.
type SessionContext struct {
	ProviderID                  string
	ScopeMode                   string
	ActorRole                   string
	ActorPseudonymID            string
	AuthorizedTenantIDs         []string
	WriteTenantID               string
	RequesterVisibleWorkItemIDs []string
}

// MapRoleToScopeMode maps an authenticated OpenMSP JWT role onto one of the 7
// least-privilege SQL RLS scope modes (failing closed to `"deny"` on unknown roles).
func MapRoleToScopeMode(role string) string {
	switch strings.TrimSpace(role) {
	case "msp_lead", "platform_admin":
		return "platform_admin"
	case "msp_operator", "triage_operator", "agent_worker", "system_temporal_worker":
		return "triage_operator"
	case "client_admin", "client_it_staff", "client_it":
		return "client_it"
	case "client_approver":
		return "client_approver"
	case "client_requester":
		return "client_requester"
	case "compliance_auditor":
		return "compliance_auditor"
	case "system_projector":
		return "system_projector"
	default:
		return "deny"
	}
}

func formatUUIDArrayLiteral(ids []string) string {
	var clean []string
	for _, raw := range ids {
		if t := strings.TrimSpace(raw); id.IsUUID(t) {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return "{}"
	}
	return "{" + strings.Join(clean, ",") + "}"
}

// Store wraps a `pgxpool.Pool` connected strictly as a non-superuser `NOBYPASSRLS`
// runtime role (`openmsp_app`) paired with a `kms.Provider` (OpenBao Transit or Local).
type Store struct {
	Pool *pgxpool.Pool
	KMS  kms.Provider
}

// NewStore connects to PostgreSQL 17 and fails closed if either `current_user`,
// `session_user`, or any inherited role membership holds `SUPERUSER` or `BYPASSRLS`.
func NewStore(ctx context.Context, appDSN string, kmsProvider kms.Provider) (*Store, error) {
	if strings.TrimSpace(appDSN) == "" {
		return nil, errors.New("postgres: appDSN is required")
	}
	if kmsProvider == nil {
		return nil, errors.New("postgres: kms.Provider is required")
	}
	poolCfg, err := pgxpool.ParseConfig(appDSN)
	if err != nil {
		return nil, fmt.Errorf("postgres: parse DSN: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("postgres: create pool: %w", err)
	}

	var currentUser, sessionUser string
	var hasPrivilegedEscape bool
	err = pool.QueryRow(ctx, `
		SELECT
			current_user::TEXT,
			session_user::TEXT,
			EXISTS (
				SELECT 1
				  FROM pg_roles r
				 WHERE (r.rolsuper OR r.rolbypassrls)
				   AND (
				       pg_has_role(current_user, r.oid, 'USAGE')
				       OR pg_has_role(session_user, r.oid, 'USAGE')
				   )
			)
	`).Scan(&currentUser, &sessionUser, &hasPrivilegedEscape)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: verify runtime role privileges: %w", err)
	}
	if hasPrivilegedEscape {
		pool.Close()
		return nil, fmt.Errorf("postgres: fail-closed security check — runtime role current_user=%q session_user=%q holds or inherits SUPERUSER or BYPASSRLS (must be NOSUPERUSER NOBYPASSRLS)", currentUser, sessionUser)
	}

	return &Store{
		Pool: pool,
		KMS:  kmsProvider,
	}, nil
}

func (s *Store) Close() {
	if s != nil && s.Pool != nil {
		s.Pool.Close()
	}
}

// WithTx executes `fn` inside an ACID transaction with all 7 RLS session GUCs
// bound strictly to the transaction (`set_config(..., is_local => true)`), making it
// 100% safe under PgBouncer `pool_mode = transaction`.
func (s *Store) WithTx(ctx context.Context, sess SessionContext, fn func(tx pgx.Tx) error) error {
	return s.WithTxOptions(ctx, sess, pgx.TxOptions{}, fn)
}

// WithTxOptions executes `fn` inside an ACID transaction opened with `opts` (for example,
// `pgx.TxOptions{IsoLevel: pgx.RepeatableRead}`) so PostgreSQL 17 sets transaction isolation
// on `BEGIN` BEFORE any `SELECT set_config(...)` RLS GUC query executes.
func (s *Store) WithTxOptions(ctx context.Context, sess SessionContext, opts pgx.TxOptions, fn func(tx pgx.Tx) error) error {
	if cmd, ok := ctx.Value(commandKey{}).(*commandTx); ok {
		if cmd.store != s {
			return errors.New("database operation uses a different store from its command")
		}
		if opts.IsoLevel == "" || opts.IsoLevel == pgx.ReadCommitted {
			return cmd.scoped(ctx, sess, fn)
		}
		// An independent repeatable-read snapshot is read-only. It cannot
		// observe uncommitted writes belonging to this command.
		if opts.AccessMode != pgx.ReadOnly {
			return errors.New("nested command cannot change transaction isolation")
		}
	}
	tx, err := s.Pool.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	if err := applySession(ctx, tx, sess); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func applySession(ctx context.Context, tx pgx.Tx, sess SessionContext) error {
	scope := strings.TrimSpace(sess.ScopeMode)
	if scope == "" {
		scope = "deny"
	}
	actorRole := strings.TrimSpace(sess.ActorRole)
	providerID := strings.TrimSpace(sess.ProviderID)
	if providerID != "" && !id.IsUUID(providerID) {
		providerID = ""
	}
	actorID := strings.TrimSpace(sess.ActorPseudonymID)
	if actorID != "" && !id.IsUUID(actorID) {
		actorID = id.CanonicalOrV5("actor", actorID)
	}
	writeTenantID := strings.TrimSpace(sess.WriteTenantID)
	if writeTenantID != "" && !id.IsUUID(writeTenantID) {
		writeTenantID = ""
	}

	_, err := tx.Exec(ctx, `
		SELECT
			set_config('app.current_provider_id', $1, true),
			set_config('app.current_scope_mode', $2, true),
			set_config('app.current_actor_pseudonym', $3, true),
			set_config('app.authorized_tenant_ids', $4, true),
			set_config('app.write_tenant_id', $5, true),
			set_config('app.requester_visible_work_item_ids', $6, true),
			set_config('app.current_actor_role', $7, true)
	`,
		providerID,
		scope,
		actorID,
		formatUUIDArrayLiteral(sess.AuthorizedTenantIDs),
		writeTenantID,
		formatUUIDArrayLiteral(sess.RequesterVisibleWorkItemIDs),
		actorRole,
	)
	if err != nil {
		return fmt.Errorf("postgres: set transaction-local RLS GUCs: %w", err)
	}

	return nil
}

// =============================================================================
// Bidirectional Protobuf <-> PostgreSQL Enum & TMF v5 State Mappers
// =============================================================================

func ToSQLTenantStatus(st v1.TenantStatus) string {
	switch st {
	case v1.TenantStatus_TENANT_STATUS_SUSPENDED:
		return "suspended"
	case v1.TenantStatus_TENANT_STATUS_OFFBOARDING:
		return "offboarding"
	case v1.TenantStatus_TENANT_STATUS_SHREDDED:
		return "shredded"
	default:
		return "active"
	}
}

func FromSQLTenantStatus(s string) v1.TenantStatus {
	switch s {
	case "suspended":
		return v1.TenantStatus_TENANT_STATUS_SUSPENDED
	case "offboarding":
		return v1.TenantStatus_TENANT_STATUS_OFFBOARDING
	case "shredded":
		return v1.TenantStatus_TENANT_STATUS_SHREDDED
	default:
		return v1.TenantStatus_TENANT_STATUS_ACTIVE
	}
}

func ToSQLBlueprintKind(k v1.BlueprintKind) string {
	switch k {
	case v1.BlueprintKind_BLUEPRINT_KIND_RESOURCE_SPEC:
		return "resource_spec"
	case v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION:
		return "work_item_extension"
	case v1.BlueprintKind_BLUEPRINT_KIND_GRAPH_NODE_CLASS:
		return "graph_node_class"
	case v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW:
		return "runbook_workflow"
	default:
		return "catalog_spec"
	}
}

func FromSQLBlueprintKind(s string) v1.BlueprintKind {
	switch s {
	case "resource_spec":
		return v1.BlueprintKind_BLUEPRINT_KIND_RESOURCE_SPEC
	case "work_item_extension":
		return v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION
	case "graph_node_class":
		return v1.BlueprintKind_BLUEPRINT_KIND_GRAPH_NODE_CLASS
	case "runbook_workflow":
		return v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW
	default:
		return v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC
	}
}

func ToSQLAutonomyTier(t v1.AutonomyTier) string {
	switch t {
	case v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE:
		return "tier_0_observe"
	case v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED:
		return "tier_1_supervised"
	case v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT:
		return "tier_2_catalog_autopilot"
	case v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS:
		return "tier_3_autonomous"
	default:
		return "disabled"
	}
}

func FromSQLAutonomyTier(s string) v1.AutonomyTier {
	switch s {
	case "tier_0_observe":
		return v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE
	case "tier_1_supervised":
		return v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
	case "tier_2_catalog_autopilot":
		return v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
	case "tier_3_autonomous":
		return v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS
	case "disabled":
		return v1.AutonomyTier_AUTONOMY_TIER_DISABLED
	default:
		return v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED
	}
}

func ToSQLVisibility(v v1.VisibilityTier) string {
	switch v {
	case v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL:
		return "msp_internal"
	case v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL:
		return "tenant_internal"
	default:
		return "public_requester"
	}
}

func FromSQLVisibility(s string) v1.VisibilityTier {
	switch s {
	case "msp_internal":
		return v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL
	case "tenant_internal":
		return v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	default:
		return v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
}

func ToSQLWorkItemKind(k v1.WorkItemKind) string {
	switch k {
	case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
		return "service_order"
	case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
		return "change"
	case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
		return "problem"
	default:
		return "trouble_ticket"
	}
}

func FromSQLWorkItemKind(s string) v1.WorkItemKind {
	switch s {
	case "service_order":
		return v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER
	case "change":
		return v1.WorkItemKind_WORK_ITEM_KIND_CHANGE
	case "problem":
		return v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM
	default:
		return v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET
	}
}

func ToSQLSeverity(sev v1.SeverityLevel) string {
	switch sev {
	case v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL:
		return "critical"
	case v1.SeverityLevel_SEVERITY_LEVEL_MAJOR:
		return "major"
	case v1.SeverityLevel_SEVERITY_LEVEL_WARNING:
		return "warning"
	case v1.SeverityLevel_SEVERITY_LEVEL_INDETERMINATE:
		return "indeterminate"
	case v1.SeverityLevel_SEVERITY_LEVEL_CLEARED:
		return "cleared"
	default:
		return "minor"
	}
}

func FromSQLSeverity(s string) v1.SeverityLevel {
	switch s {
	case "critical":
		return v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
	case "major":
		return v1.SeverityLevel_SEVERITY_LEVEL_MAJOR
	case "warning":
		return v1.SeverityLevel_SEVERITY_LEVEL_WARNING
	case "indeterminate":
		return v1.SeverityLevel_SEVERITY_LEVEL_INDETERMINATE
	case "cleared":
		return v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
	default:
		return v1.SeverityLevel_SEVERITY_LEVEL_MINOR
	}
}

func ToSQLAlarmState(st v1.AlarmLifecycleState) string {
	switch st {
	case v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED:
		return "updated"
	case v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED:
		return "cleared"
	default:
		return "raised"
	}
}

func FromSQLAlarmState(s string) v1.AlarmLifecycleState {
	switch s {
	case "updated":
		return v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED
	case "cleared":
		return v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	default:
		return v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
	}
}

func ToSQLAlarmAckState(st v1.AlarmAckState) string {
	if st == v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED {
		return "acknowledged"
	}
	return "unacknowledged"
}

func FromSQLAlarmAckState(s string) v1.AlarmAckState {
	if s == "acknowledged" {
		return v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED
	}
	return v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED
}

func ToSQLTracePhase(p v1.TracePhase) string {
	switch p {
	case v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE:
		return "graph_correlate"
	case v1.TracePhase_TRACE_PHASE_OPA_GATE:
		return "opa_gate"
	case v1.TracePhase_TRACE_PHASE_AWAITING_APPROVAL:
		return "awaiting_approval"
	case v1.TracePhase_TRACE_PHASE_ACT_MCP:
		return "act_mcp"
	case v1.TracePhase_TRACE_PHASE_COMPLETE:
		return "complete"
	case v1.TracePhase_TRACE_PHASE_ERROR:
		return "error"
	default:
		return "observe"
	}
}

func FromSQLTracePhase(s string) v1.TracePhase {
	switch s {
	case "graph_correlate":
		return v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE
	case "opa_gate":
		return v1.TracePhase_TRACE_PHASE_OPA_GATE
	case "awaiting_approval":
		return v1.TracePhase_TRACE_PHASE_AWAITING_APPROVAL
	case "act_mcp":
		return v1.TracePhase_TRACE_PHASE_ACT_MCP
	case "complete":
		return v1.TracePhase_TRACE_PHASE_COMPLETE
	case "error":
		return v1.TracePhase_TRACE_PHASE_ERROR
	default:
		return v1.TracePhase_TRACE_PHASE_OBSERVE
	}
}

// ValidateSQLLifecycleState validates and normalizes `state` into its canonical SQL storage
// token matching `work_items_lifecycle_state_check` in `007_v1_0_1_hardening.sql` (`B06`).
// Unlike `ToSQLLifecycleState`, it rejects unknown or kind-incompatible states with `ErrInvalidLifecycleState`.
func ValidateSQLLifecycleState(kind v1.WorkItemKind, state string) (string, error) {
	sqlState := ToSQLLifecycleState(kind, state)
	switch kind {
	case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
		switch sqlState {
		case "acknowledged", "rejected", "pending", "held", "inProgress",
			"cancelled", "completed", "failed", "partial",
			"assessingCancellation", "pendingCancellation",
			"awaiting_client_info", "awaiting_client_sign_off",
			"waiting_customer", "waiting_vendor", "waiting_change",
			"compensation_failed":
			return sqlState, nil
		}
	case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
		switch sqlState {
		case "scheduled", "inProgress", "completed", "aborted", "cancelled", "closed",
			"waiting_customer", "waiting_vendor", "waiting_change":
			return sqlState, nil
		}
	default: // trouble_ticket, problem
		switch sqlState {
		case "acknowledged", "rejected", "inProgress", "held", "pending",
			"resolved", "closed", "cancelled",
			"awaiting_client_info", "awaiting_client_sign_off",
			"waiting_customer", "waiting_vendor", "waiting_change":
			return sqlState, nil
		}
	}
	return "", fmt.Errorf("%w: %q is not valid for kind %s", ErrInvalidLifecycleState, state, ToSQLWorkItemKind(kind))
}

func ToSQLLifecycleState(kind v1.WorkItemKind, state string) string {
	norm := strings.ToUpper(strings.TrimSpace(state))
	switch norm {
	case "", "OPEN", "ACKNOWLEDGED":
		if kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
			return "scheduled"
		}
		return "acknowledged"
	case "IN_PROGRESS", "INPROGRESS":
		return "inProgress"
	case "AWAITING_CLIENT_INFO":
		return "awaiting_client_info"
	case "AWAITING_CLIENT_SIGN_OFF":
		return "awaiting_client_sign_off"
	case "WAITING_CUSTOMER":
		return "waiting_customer"
	case "WAITING_VENDOR":
		return "waiting_vendor"
	case "WAITING_CHANGE":
		return "waiting_change"
	case "COMPENSATION_FAILED":
		return "compensation_failed"
	case "HELD":
		return "held"
	case "PENDING":
		return "pending"
	case "PARTIAL":
		return "partial"
	case "ASSESSING_CANCELLATION", "ASSESSINGCANCELLATION":
		return "assessingCancellation"
	case "PENDING_CANCELLATION", "PENDINGCANCELLATION":
		return "pendingCancellation"
	case "RESOLVED":
		if kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER || kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
			return "completed"
		}
		return "resolved"
	case "COMPLETED":
		return "completed"
	case "CLOSED":
		return "closed"
	case "CANCELLED", "CANCELED":
		return "cancelled"
	case "REJECTED":
		return "rejected"
	case "FAILED":
		return "failed"
	case "ABORTED":
		return "aborted"
	case "SCHEDULED":
		return "scheduled"
	default:
		return strings.TrimSpace(state)
	}
}

func FromSQLLifecycleState(sqlState string) string {
	switch sqlState {
	case "acknowledged":
		return "OPEN"
	case "inProgress":
		return "IN_PROGRESS"
	case "awaiting_client_info", "AWAITING_CLIENT_INFO":
		return "AWAITING_CLIENT_INFO"
	case "awaiting_client_sign_off", "AWAITING_CLIENT_SIGN_OFF":
		return "AWAITING_CLIENT_SIGN_OFF"
	case "waiting_customer", "WAITING_CUSTOMER":
		return "WAITING_CUSTOMER"
	case "waiting_vendor", "WAITING_VENDOR":
		return "WAITING_VENDOR"
	case "waiting_change", "WAITING_CHANGE":
		return "WAITING_CHANGE"
	case "compensation_failed", "COMPENSATION_FAILED":
		return "COMPENSATION_FAILED"
	case "held":
		return "HELD"
	case "pending":
		return "PENDING"
	case "partial":
		return "PARTIAL"
	case "assessingCancellation":
		return "ASSESSING_CANCELLATION"
	case "pendingCancellation":
		return "PENDING_CANCELLATION"
	case "resolved":
		return "RESOLVED"
	case "completed":
		return "COMPLETED"
	case "closed":
		return "CLOSED"
	case "cancelled":
		return "CANCELLED"
	case "rejected":
		return "REJECTED"
	case "scheduled":
		return "SCHEDULED"
	case "failed":
		return "FAILED"
	case "aborted":
		return "ABORTED"
	default:
		return strings.ToUpper(sqlState)
	}
}

func ToSQLAgentExecStatus(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "WAITING_CHANGE", "DISPATCHED_TO_EDGE", "APPROVED_READY_FOR_WORKER", "REMEDIATION_FAILED":
		return strings.ToLower(strings.TrimSpace(status))
	case "AWAITING_HUMAN_APPROVAL", "AWAITING_APPROVAL", "AWAITING_HUMAN_QUORUM":
		return "awaiting_approval"
	case "OBSERVED_NO_ACTION", "COMPLETED_OBSERVED":
		return "observed_no_action"
	case "APPROVAL_REJECTED", "REJECTED_BY_QUORUM":
		return "approval_rejected"
	case "APPROVAL_EXPIRED":
		return "approval_expired"
	case "COMPLETED", "COMPLETED_REMEDIATED":
		return "completed"
	case "DENIED", "DENIED_BY_POLICY":
		return "denied"
	case "FAILED":
		return "failed"
	case "CANCELLED", "CANCELED", "CANCELLED_BY_OPERATOR":
		return "cancelled"
	default:
		return "running"
	}
}

func FromSQLAgentExecStatus(sqlStatus string) string {
	switch strings.ToLower(strings.TrimSpace(sqlStatus)) {
	case "waiting_change", "dispatched_to_edge", "approved_ready_for_worker", "remediation_failed":
		return strings.ToUpper(strings.TrimSpace(sqlStatus))
	case "awaiting_approval":
		return "AWAITING_HUMAN_APPROVAL"
	case "observed_no_action":
		return "OBSERVED_NO_ACTION"
	case "approval_rejected":
		return "APPROVAL_REJECTED"
	case "approval_expired":
		return "APPROVAL_EXPIRED"
	case "completed":
		return "COMPLETED_REMEDIATED"
	case "denied":
		return "DENIED_BY_POLICY"
	case "failed":
		return "FAILED"
	case "cancelled":
		return "CANCELLED"
	default:
		return "RUNNING"
	}
}

func ToSQLExecutionPlane(plane string) string {
	if strings.EqualFold(strings.TrimSpace(plane), "EDGE_MTLS") || strings.EqualFold(strings.TrimSpace(plane), "private_edge") {
		return "private_edge"
	}
	return "cloud_shared"
}

func FromSQLExecutionPlane(sqlPlane string) string {
	if sqlPlane == "private_edge" {
		return "EDGE_MTLS"
	}
	return "CONTROL_PLANE"
}

func ToSQLAuditActorKind(roleOrKind string) string {
	switch strings.ToLower(strings.TrimSpace(roleOrKind)) {
	case "agent", "agent_worker", "system_temporal_worker", "ai_agent":
		return "ai_agent"
	case "connector":
		return "connector"
	case "system", "system_projector":
		return "system"
	case "jit_break_glass":
		return "jit_break_glass"
	default:
		return "human"
	}
}
