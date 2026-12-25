package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/metering"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// One statement gives every counter the same PostgreSQL snapshot. Issuing a
// signed revision already holds a transaction and must not borrow a second
// connection while other issuers wait for its period lock.
func (s *Store) AggregateTenantUsageMetrics(ctx context.Context, sess SessionContext, tenantID, providerID, billingPeriod string, periodStart, periodEnd time.Time) (*v1.TenantUsageStatement, error) {
	stmt := metering.NewStatement(tenantID, providerID, billingPeriod, periodStart, periodEnd)
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
		  WITH latest AS (
		   SELECT DISTINCT ON (subject_id, source) subject_id, source, active
		     FROM public.usage_seat_events
		    WHERE tenant_id = $1 AND effective_at < $3
		    ORDER BY subject_id, source, effective_at DESC, id DESC
		  ), seats AS (
		   SELECT count(*) FROM latest k
		     LEFT JOIN latest d ON d.subject_id = k.subject_id AND d.source = 'directory'
		    WHERE k.source = 'key' AND k.active AND COALESCE(d.active, true)
		  ), tickets AS (
		   SELECT count(*),
		          count(*) FILTER (WHERE kind = 'trouble_ticket'),
		          count(*) FILTER (WHERE kind = 'service_order'),
		          count(*) FILTER (WHERE kind = 'change'),
		          count(*) FILTER (WHERE kind = 'problem'),
		          count(*) FILTER (WHERE kind = 'trouble_ticket' AND opening_priority IN (1, 2))
		     FROM public.work_items
		    WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3
		  ), timers AS (
		   SELECT count(*),
		          count(*) FILTER (WHERE NOT breached),
		          count(*) FILTER (WHERE breached),
		          floor(COALESCE(sum(GREATEST(0, accumulated_active_secs::bigint - target_duration_secs)) FILTER (WHERE breached), 0) / 60)::bigint
		     FROM public.work_item_sla_timers
		    WHERE tenant_id = $1 AND completed_at >= $2 AND completed_at < $3
		  ), executions AS (
		   SELECT count(*),
		          count(*) FILTER (WHERE effective_tier IN ('tier_0_observe', 'tier_1_supervised')),
		          count(*) FILTER (WHERE effective_tier IN ('tier_2_catalog_autopilot', 'tier_3_autonomous'))
		     FROM public.agent_executions
		    WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3
		  ), tokens AS (
		   SELECT LEAST(9223372036854775807, COALESCE(sum(CASE WHEN prompt ~ '^[0-9]{1,18}$' THEN prompt::bigint END), 0))::bigint,
		          LEAST(9223372036854775807, COALESCE(sum(CASE WHEN completion ~ '^[0-9]{1,18}$' THEN completion::bigint END), 0))::bigint
		     FROM (
		       SELECT tokenized_detail_json->>'prompt_tokens' AS prompt,
		              tokenized_detail_json->>'completion_tokens' AS completion
		         FROM public.agent_trace_frames
		        WHERE tenant_id = $1 AND created_at >= $2 AND created_at < $3
		     ) AS frames
		  ), resources AS (
		   SELECT count(DISTINCT canonical_uri)
		     FROM public.resource_presence_intervals
		    WHERE tenant_id = $1 AND first_observed_at < $3
		      AND (retired_at IS NULL OR (retired_at > $2 AND retired_at > first_observed_at))
		  )
		  SELECT * FROM seats CROSS JOIN tickets CROSS JOIN timers
		           CROSS JOIN executions CROSS JOIN tokens CROSS JOIN resources
  `, tenantID, periodStart.UTC(), periodEnd.UTC()).Scan(
			&stmt.ActiveSubjectSeats,
			&stmt.WorkItemsTotal, &stmt.TroubleTicketsCount, &stmt.ServiceOrdersCount, &stmt.ChangesCount, &stmt.ProblemsCount, &stmt.P1P2IncidentsCount,
			&stmt.SlaEvaluatedCount, &stmt.SlaMetCount, &stmt.SlaBreachedCount, &stmt.SlaBreachedMinutesTotal,
			&stmt.AgentExecutionsTotal, &stmt.AgentTier0Tier1Count, &stmt.AgentTier2Tier3AutonomousCount,
			&stmt.LlmPromptTokensTotal, &stmt.LlmCompletionTokensTotal, &stmt.DiscoveredSidResourcesCount)
	})
	if err != nil {
		return nil, err
	}
	stmt.SlaComplianceBasisPoints = metering.ComplianceBasisPoints(stmt.SlaMetCount, stmt.SlaEvaluatedCount)
	return stmt, nil
}

const tenantUsageStatementSelectCols = `
	id::TEXT, tenant_id::TEXT, provider_id::TEXT, billing_period, statement_revision,
	period_start, period_end,
	active_subject_seats, work_items_total, trouble_tickets_count, service_orders_count,
	changes_count, problems_count, p1_p2_incidents_count,
	sla_evaluated_count, sla_met_count, sla_breached_count, sla_compliance_basis_points,
	sla_breached_minutes_total, agent_executions_total, agent_tier0_tier1_count,
	agent_tier2_tier3_autonomous_count, llm_prompt_tokens_total, llm_completion_tokens_total,
	discovered_sid_resources_count, jcs_statement_sha256, openbao_transit_hmac, generated_at, statement_schema
`

func scanTenantUsageStatement(sc rowScanner) (*v1.TenantUsageStatement, error) {
	var st v1.TenantUsageStatement
	var pStart, pEnd, genAt time.Time
	if err := sc.Scan(
		&st.Id, &st.TenantId, &st.ProviderId, &st.BillingPeriod, &st.StatementRevision,
		&pStart, &pEnd,
		&st.ActiveSubjectSeats, &st.WorkItemsTotal, &st.TroubleTicketsCount, &st.ServiceOrdersCount,
		&st.ChangesCount, &st.ProblemsCount, &st.P1P2IncidentsCount,
		&st.SlaEvaluatedCount, &st.SlaMetCount, &st.SlaBreachedCount, &st.SlaComplianceBasisPoints,
		&st.SlaBreachedMinutesTotal, &st.AgentExecutionsTotal, &st.AgentTier0Tier1Count,
		&st.AgentTier2Tier3AutonomousCount, &st.LlmPromptTokensTotal, &st.LlmCompletionTokensTotal,
		&st.DiscoveredSidResourcesCount, &st.JcsStatementSha256, &st.OpenbaoTransitHmac, &genAt, &st.StatementSchema,
	); err != nil {
		return nil, err
	}
	st.PeriodStart = timestamppb.New(pStart)
	st.PeriodEnd = timestamppb.New(pEnd)
	st.GeneratedAt = timestamppb.New(genAt)
	return &st, nil
}

// LockUsagePeriod holds the tenant/month lock through signing, insertion,
// the audit write and the command receipt. Independent tenants never queue here.
func (s *Store) LockUsagePeriod(ctx context.Context, sess SessionContext, tenant, period string) (int64, error) {
	var current int64
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('usage_stmt:' || $1::TEXT || ':' || $2, 0))`, tenant, period); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT COALESCE(MAX(statement_revision),0)
			FROM public.tenant_usage_statements WHERE tenant_id=$1 AND billing_period=$2`, tenant, period).Scan(&current)
	})
	return current, err
}

// InsertTenantUsageStatementRevision rejects stale or reused identities. The
// signed input is immutable even when another transaction wins the insert.
func (s *Store) InsertTenantUsageStatementRevision(ctx context.Context, sess SessionContext, stmt *v1.TenantUsageStatement) error {
	digest, err := metering.Digest(stmt)
	if err != nil {
		return err
	}
	if digest != stmt.JcsStatementSha256 || strings.TrimSpace(stmt.OpenbaoTransitHmac) == "" {
		return errors.New("signed usage statement proof is missing or inconsistent")
	}
	// PostgreSQL normalizes UUIDs on write. Accept only the canonical signed spelling.
	for _, value := range []string{stmt.Id, stmt.TenantId, stmt.ProviderId} {
		if !id.IsUUID(value) || strings.ToLower(value) != value {
			return errors.New("invalid usage statement UUID")
		}
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO public.tenant_usage_statements (
				id, tenant_id, provider_id, billing_period, statement_revision,
				period_start, period_end,
				active_subject_seats, work_items_total, trouble_tickets_count, service_orders_count,
				changes_count, problems_count, p1_p2_incidents_count,
				sla_evaluated_count, sla_met_count, sla_breached_count, sla_compliance_basis_points,
				sla_breached_minutes_total, agent_executions_total, agent_tier0_tier1_count,
				agent_tier2_tier3_autonomous_count, llm_prompt_tokens_total, llm_completion_tokens_total,
				discovered_sid_resources_count, jcs_statement_sha256, openbao_transit_hmac, generated_at, statement_schema
			) SELECT
				$1::UUID, $2::UUID, $3::UUID, $4, $5,
				$6, $7,
				$8, $9, $10, $11,
				$12, $13, $14,
				$15, $16, $17, $18,
				$19, $20, $21,
				$22, $23, $24,
				$25, $26, $27, $28, $29
			WHERE $5::BIGINT = (SELECT COALESCE(MAX(statement_revision),0)+1
				FROM public.tenant_usage_statements WHERE tenant_id=$2::UUID AND billing_period=$4)
			ON CONFLICT DO NOTHING
		`,
			stmt.Id, stmt.TenantId, stmt.ProviderId, stmt.BillingPeriod, stmt.StatementRevision,
			stmt.PeriodStart.AsTime().UTC(), stmt.PeriodEnd.AsTime().UTC(),
			stmt.ActiveSubjectSeats, stmt.WorkItemsTotal, stmt.TroubleTicketsCount, stmt.ServiceOrdersCount,
			stmt.ChangesCount, stmt.ProblemsCount, stmt.P1P2IncidentsCount,
			stmt.SlaEvaluatedCount, stmt.SlaMetCount, stmt.SlaBreachedCount, stmt.SlaComplianceBasisPoints,
			stmt.SlaBreachedMinutesTotal, stmt.AgentExecutionsTotal, stmt.AgentTier0Tier1Count,
			stmt.AgentTier2Tier3AutonomousCount, stmt.LlmPromptTokensTotal, stmt.LlmCompletionTokensTotal,
			stmt.DiscoveredSidResourcesCount, stmt.JcsStatementSha256, stmt.OpenbaoTransitHmac,
			stmt.GeneratedAt.AsTime().UTC(), stmt.StatementSchema)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: usage statement ID or revision already issued, regenerate the document", ErrVersionConflict)
		}
		_, err = EmitWALRelayEventTx(ctx, tx, WALEventInput{
			TenantID: stmt.TenantId, NATSSubject: "openmsp." + stmt.TenantId + ".usage",
			Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, EntityType: "usage_statement",
			EntityID: stmt.Id, EntityVersion: stmt.StatementRevision, Operation: "upsert",
			PayloadJSON: MarshalProtoWALPayload(stmt), CEType: hub.UsageGenerated,
		})
		return err
	})
}

// Usage reads always supply the current tenant set, even for the provider's
// unscoped TMF endpoint. The session also applies the database's RLS policies.
func (s *Store) GetTenantUsageStatementByID(ctx context.Context, sess SessionContext, statementID string) (*v1.TenantUsageStatement, error) {
	var out *v1.TenantUsageStatement
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		out, err = scanTenantUsageStatement(tx.QueryRow(ctx, `SELECT `+tenantUsageStatementSelectCols+`
       FROM public.tenant_usage_statements
       WHERE tenant_id=ANY($1::uuid[]) AND id=$2::uuid`, sess.AuthorizedTenantIDs, statementID))
		return err
	})
	return out, err
}

// StatementWindow seeks through a single tenant's immutable revisions.
// TMF JSON uses offsets across the authorized tenants. CSV requests every row.
type StatementWindow struct {
	BeforePeriod   string
	BeforeRevision int64
	Offset, Limit  int
	IncludeTotal   bool
}

func (s *Store) ListTenantUsageStatements(ctx context.Context, sess SessionContext, w StatementWindow) ([]*v1.TenantUsageStatement, int64, error) {
	var out []*v1.TenantUsageStatement
	var total int64
	err := s.WithTxOptions(ctx, sess, snapshotReadOptions(w.IncludeTotal), func(tx pgx.Tx) error {
		const from = ` FROM public.tenant_usage_statements WHERE `
		where := from + `tenant_id=ANY($1::uuid[])`
		var scope any = sess.AuthorizedTenantIDs
		if len(sess.AuthorizedTenantIDs) == 1 {
			where = from + `tenant_id=$1::uuid`
			scope = sess.AuthorizedTenantIDs[0]
		}
		if w.IncludeTotal {
			if err := tx.QueryRow(ctx, "SELECT count(*)"+where, scope).Scan(&total); err != nil {
				return err
			}
		}
		args := []any{scope, w.Offset, w.Limit}
		if w.BeforePeriod != "" {
			where += ` AND (billing_period, statement_revision) < ($4, $5)`
			args = append(args, w.BeforePeriod, w.BeforeRevision)
		}
		rows, err := tx.Query(ctx, "SELECT "+tenantUsageStatementSelectCols+where+`
       ORDER BY billing_period DESC, statement_revision DESC, tenant_id DESC
       OFFSET $2 LIMIT NULLIF($3::int,0)`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			st, err := scanTenantUsageStatement(rows)
			if err != nil {
				return err
			}
			out = append(out, st)
		}
		return rows.Err()
	})
	return out, total, err
}
