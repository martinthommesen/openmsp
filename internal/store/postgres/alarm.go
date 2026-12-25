package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var ErrAlarmBinding = errors.New("the alarm connector is missing or the source is disabled")

var ErrAlarmTarget = errors.New("this active alarm already refers to a different resource or remediation target")

func CheckAlarmTarget(current, incoming *v1.Alarm) error {
	if current.AffectedResourceUri != incoming.AffectedResourceUri ||
		current.ConnectorBindingId != incoming.ConnectorBindingId {
		return ErrAlarmTarget
	}
	return nil
}

// Different fingerprints for the same resource can arrive together. Hold the
// resource lock through ticket creation and the ticket row lock through linking.
// Resolution takes that same row lock before inspecting active alarms.
func incidentForAlarmTx(ctx context.Context, tx pgx.Tx, tenant, uri string) (string, error) {
	if uri == "" {
		return "", pgx.ErrNoRows
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('incident:' || $1::text || ':' || $2,0))`, tenant, uri); err != nil {
		return "", err
	}
	var ticket string
	err := tx.QueryRow(ctx, `
      SELECT id::text FROM public.work_items
       WHERE tenant_id=$1 AND kind='trouble_ticket' AND primary_resource_uri=$2
         AND lifecycle_state NOT IN ('resolved','closed','cancelled','completed','rejected','failed','aborted','compensation_failed')
       ORDER BY priority, created_at, id
       LIMIT 1 FOR UPDATE`, tenant, uri).Scan(&ticket)
	return ticket, err
}

// IngestAlarm publishes the alarm only after the ticket is known. An active,
// unlinked alarm is eligible for correlation even on a repeated fingerprint.
func (s *Store) IngestAlarm(ctx context.Context, sess SessionContext, al *v1.Alarm, openTicket func(context.Context, *v1.Alarm) (string, error)) (*v1.Alarm, *v1.Alarm, error) {
	if openTicket != nil {
		if c, ok := ctx.Value(commandKey{}).(*commandTx); !ok || c.store != s || c.delivering {
			return nil, nil, errors.New("alarm correlation requires a command transaction")
		}
	}
	var stored *v1.Alarm
	var previous *v1.Alarm
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		stored, previous, err = reserveAlarmTx(ctx, tx, al)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23503" && (pg.ConstraintName == "alarm_source_required" || pg.ConstraintName == "signals_alarms_tenant_connector_binding_fkey") {
			return ErrAlarmBinding
		}
		if err != nil {
			return err
		}
		active := stored.SuppressedByMaintId == "" && stored.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
		dispatch := active && previous == nil
		if active && stored.WorkItemId == "" {
			ticket, err := incidentForAlarmTx(ctx, tx, stored.TenantId, stored.AffectedResourceUri)
			if errors.Is(err, pgx.ErrNoRows) && openTicket != nil {
				ticket, err = openTicket(ctx, stored)
			}
			if err != nil {
				return fmt.Errorf("correlate incident: %w", err)
			}
			stored, err = scanAlarmRow(tx.QueryRow(ctx, `
                UPDATE public.signals_alarms SET work_item_id=$3, updated_at=clock_timestamp()
                 WHERE tenant_id=$1 AND id=$2 AND work_item_id IS NULL
                 RETURNING `+alarmSelectCols, stored.TenantId, stored.Id, ticket).Scan)
			if err != nil {
				return fmt.Errorf("link incident: %w", err)
			}
			dispatch = true
		}
		if err := emitAlarmTx(ctx, tx, stored, "upsert", hub.AlarmUpserted); err != nil {
			return err
		}
		if dispatch {
			return emitTriageTx(ctx, tx, stored)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return stored, previous, nil
}

func reserveAlarmTx(ctx context.Context, tx pgx.Tx, al *v1.Alarm) (*v1.Alarm, *v1.Alarm, error) {
	fp := al.DedupFingerprint
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('alarm_dedup:' || $1::text || ':' || $2::text || ':' || $3,0))`, al.TenantId, al.SourceConnectorBindingId, fp); err != nil {
		return nil, nil, err
	}
	previous, err := scanAlarmRow(tx.QueryRow(ctx, `
        SELECT `+alarmSelectCols+` FROM public.signals_alarms
         WHERE tenant_id=$1 AND dedup_fingerprint=$2 AND source_connector_binding_id IS NOT DISTINCT FROM $3::uuid AND alarm_state IN ('raised','updated')
         ORDER BY raised_at,id LIMIT 1 FOR UPDATE`, al.TenantId, fp, nullableUUID(al.SourceConnectorBindingId)).Scan)
	if err == nil {
		if err := CheckAlarmTarget(previous, al); err != nil {
			return nil, nil, err
		}
		stored, err := scanAlarmRow(tx.QueryRow(ctx, `
           UPDATE public.signals_alarms SET
               version=version+1, perceived_severity=$3::severity_level,
               alarm_state=CASE WHEN $4 THEN 'cleared' ELSE 'updated' END,
               specific_problem=$5, suppressed_by_maint=$6::uuid,
               cleared_at=CASE WHEN $4 THEN clock_timestamp() END,
               source_connector_binding_id=$7::uuid, updated_at=clock_timestamp()
            WHERE tenant_id=$1 AND id=$2 RETURNING `+alarmSelectCols,
			al.TenantId, previous.Id, ToSQLSeverity(al.PerceivedSeverity), al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED, al.SpecificProblem, nullableUUID(al.SuppressedByMaintId), nullableUUID(al.SourceConnectorBindingId)).Scan)
		return stored, previous, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	alarmID := al.Id
	if !id.IsUUID(alarmID) {
		alarmID = id.NewV7()
	}
	stored, err := scanAlarmRow(tx.QueryRow(ctx, `
        INSERT INTO public.signals_alarms (
            id,tenant_id,connector_binding_id,external_alarm_id,dedup_fingerprint,
            alarm_type,perceived_severity,alarm_state,ack_state,probable_cause,
            specific_problem,is_root_cause,correlated_alarm_ids,affected_resource_uri,
            proposed_repair,suppressed_by_maint,work_item_id,source_connector_binding_id,cleared_at
        ) VALUES (
            $1,$2,$3,$4,$5,COALESCE(NULLIF($6,''),'operationalViolation'),$7::severity_level,$8,$9,COALESCE(NULLIF($10,''),'unspecified'),
            $11,$12,COALESCE($13::uuid[], '{}'),$14,$15,$16,$17,$18,CASE WHEN $8='cleared' THEN now() END
        ) RETURNING `+alarmSelectCols,
		alarmID, al.TenantId, nullableUUID(al.ConnectorBindingId), al.ExternalAlarmId, fp, strings.TrimSpace(al.AlarmType),
		ToSQLSeverity(al.PerceivedSeverity), ToSQLAlarmState(al.AlarmState), ToSQLAlarmAckState(al.AckState),
		strings.TrimSpace(al.ProbableCause), al.SpecificProblem, al.IsRootCause, al.CorrelatedAlarmIds, al.AffectedResourceUri, nullableString(al.ProposedRepair),
		nullableUUID(al.SuppressedByMaintId), nullableUUID(al.WorkItemId), nullableUUID(al.SourceConnectorBindingId)).Scan)
	return stored, nil, err
}

func emitTriageTx(ctx context.Context, tx pgx.Tx, al *v1.Alarm) error {
	wfID := "wf-triage-" + strings.TrimSpace(al.TenantId) + "-" + strings.TrimSpace(al.WorkItemId)
	wfPayload, err := json.Marshal(map[string]any{
		"dispatchKind": "incident_triage",
		"tenantId":     al.TenantId,
		"workflowId":   wfID,
		"taskQueue":    v1.TemporalTaskQueue_TEMPORAL_TASK_QUEUE_TRIAGE_V4.String(),
		"workflowName": "incidentTriageWorkflow",
		"incidentInput": map[string]any{
			"tenantId":                 al.TenantId,
			"workItemId":               al.WorkItemId,
			"alarmId":                  al.Id,
			"connectorBindingId":       al.ConnectorBindingId,
			"sourceConnectorBindingId": al.SourceConnectorBindingId,
			"affectedResourceUri":      al.AffectedResourceUri,
			"probableCause":            al.ProbableCause,
			"specificProblem":          al.SpecificProblem,
			"severity":                 ToSQLSeverity(al.PerceivedSeverity),
			"taintedUntrustedInput":    true,
		},
	})
	if err != nil {
		return err
	}
	_, err = EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID:      al.TenantId,
		NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", al.TenantId),
		Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		EntityType:    "temporal_dispatch",
		EntityID:      wfID,
		EntityVersion: 1,
		Operation:     "start_workflow",
		PayloadJSON:   wfPayload,
		CEType:        "io.openmsp.v1.temporal.start_workflow",
	})
	return err
}

type AlarmQuery struct {
	ID, Severity, AckState  string
	Tenants                 []string
	States                  []string
	WorkItemID, ResourceURI string
	EventWindow
}

func (s *Store) QueryAlarms(ctx context.Context, sess SessionContext, q AlarmQuery) ([]*v1.Alarm, int64, error) {
	var out []*v1.Alarm
	var total int64
	const where = ` FROM public.signals_alarms
      WHERE ($1::uuid[] IS NULL OR tenant_id=ANY($1))
        AND ($2::text[] IS NULL OR alarm_state=ANY($2))
        AND ($3::uuid IS NULL OR work_item_id=$3)
        AND ($4::text='' OR affected_resource_uri=$4)
        AND ($5::uuid IS NULL OR id=$5)
        AND ($6::text='' OR perceived_severity::text=$6)
        AND ($7::text='' OR ack_state=$7)`
	err := s.WithTxOptions(ctx, sess, q.readOptions(), func(tx pgx.Tx) error {
		args := []any{q.Tenants, q.States, nullableString(q.WorkItemID), q.ResourceURI, nullableString(q.ID), q.Severity, q.AckState}
		if q.IncludeTotal {
			if err := tx.QueryRow(ctx, "SELECT count(*)"+where, args...).Scan(&total); err != nil {
				return err
			}
		}
		args = append(args, q.Before, nullableString(q.BeforeID), q.Offset, q.Limit)
		rows, err := tx.Query(ctx, "SELECT "+alarmSelectCols+where+`
         AND ($8::timestamptz IS NULL OR (raised_at,signals_alarms.id)<($8,$9::uuid))
         ORDER BY raised_at DESC,signals_alarms.id DESC OFFSET $10 LIMIT NULLIF($11::int,0)`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			al, err := scanAlarmRow(rows.Scan)
			if err != nil {
				return err
			}
			out = append(out, al)
		}
		return rows.Err()
	})
	return out, total, err
}

func scanAlarmRow(scan func(dest ...any) error) (*v1.Alarm, error) {
	var (
		al                       v1.Alarm
		sevStr, stateStr, ackStr string
		ackAt, clearedAt         *time.Time
		raisedAt, updatedAt      time.Time
	)
	if err := scan(
		&al.Id, &al.TenantId, &al.ConnectorBindingId, &al.SourceConnectorBindingId, &al.ExternalAlarmId, &al.DedupFingerprint,
		&al.AlarmType, &sevStr, &stateStr, &ackStr, &al.AckActorPseudonymId, &ackAt,
		&al.ProbableCause, &al.SpecificProblem, &al.IsRootCause, &al.CorrelatedAlarmIds,
		&al.AffectedResourceUri, &al.ProposedRepair, &al.SuppressedByMaintId, &al.WorkItemId,
		&raisedAt, &clearedAt, &updatedAt, &al.Version,
	); err != nil {
		return nil, err
	}
	al.PerceivedSeverity = FromSQLSeverity(sevStr)
	al.AlarmState = FromSQLAlarmState(stateStr)
	al.AckState = FromSQLAlarmAckState(ackStr)
	al.RaisedAt = timestamppb.New(raisedAt)
	al.UpdatedAt = timestamppb.New(updatedAt)
	if ackAt != nil {
		al.AckAt = timestamppb.New(*ackAt)
	}
	if clearedAt != nil {
		al.ClearedAt = timestamppb.New(*clearedAt)
	}
	return &al, nil
}

const alarmSelectCols = `
	id::TEXT, tenant_id::TEXT, COALESCE(connector_binding_id::TEXT, ''), COALESCE(source_connector_binding_id::text,''), external_alarm_id, dedup_fingerprint,
	alarm_type, perceived_severity::TEXT, alarm_state, ack_state, COALESCE(ack_actor_pseudonym::TEXT, ''), ack_at,
	probable_cause, specific_problem, is_root_cause,
	ARRAY(SELECT u::TEXT FROM unnest(correlated_alarm_ids) AS u),
	affected_resource_uri, COALESCE(proposed_repair, ''), COALESCE(suppressed_by_maint::TEXT, ''), COALESCE(work_item_id::TEXT, ''),
	raised_at, cleared_at, updated_at,version
`

func (s *Store) GetAlarm(ctx context.Context, sess SessionContext, tenantID, alarmID string) (*v1.Alarm, error) {
	var out *v1.Alarm
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+alarmSelectCols+` FROM public.signals_alarms WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, alarmID)
		var sErr error
		out, sErr = scanAlarmRow(row.Scan)
		return sErr
	})
	return out, err
}

// UpdateAlarmState publishes only the revision committed by this command.
// The caller records the audit and any page resolutions in the same transaction.
func (s *Store) UpdateAlarmState(ctx context.Context, sess SessionContext, al *v1.Alarm) (*v1.Alarm, error) {
	var out *v1.Alarm
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = scanAlarmRow(tx.QueryRow(ctx, `
            UPDATE public.signals_alarms
               SET alarm_state=$4, perceived_severity=$5, cleared_at=$6, ack_state=$7,
                   ack_actor_pseudonym=$8, ack_at=$9, version=version+1, updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND id=$2 AND version=$3 AND alarm_state IN ('raised','updated')
             RETURNING `+alarmSelectCols, al.TenantId, al.Id, al.Version, ToSQLAlarmState(al.AlarmState), ToSQLSeverity(al.PerceivedSeverity),
			nullableTimestamp(al.ClearedAt), ToSQLAlarmAckState(al.AckState), nullableUUID(al.AckActorPseudonymId), nullableTimestamp(al.AckAt)).Scan)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		if err != nil {
			return err
		}
		return emitAlarmTx(ctx, tx, out, "state_change", hub.AlarmUpdated)
	})
	return out, err
}

func emitAlarmTx(ctx context.Context, tx pgx.Tx, al *v1.Alarm, operation, event string) error {
	_, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID: al.TenantId, NATSSubject: fmt.Sprintf("openmsp.%s.alarms", al.TenantId),
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, EntityType: "alarm", EntityID: al.Id,
		EntityVersion: al.Version, Operation: operation, PayloadJSON: MarshalProtoWALPayload(al), CEType: event,
	})
	return err
}
