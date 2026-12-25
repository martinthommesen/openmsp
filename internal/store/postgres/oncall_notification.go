package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

const OnCallLease = 30 * time.Second

// OperationID stays fixed across deliveries. ClaimID belongs to one attempt.
type OnCallNotificationRecord struct {
	ID, TenantID, PageID, PageStatus string
	CycleIndex, StepNumber           int32
	OperationID, WebhookURL          string
	PayloadJSON                      []byte
	Status, ClaimID                  string
	ClaimedUntil                     time.Time
	Attempts, LastHTTPStatus         int32
	LastError                        string
	NextAttemptAt                    time.Time
	DeliveredAt                      *time.Time
	CreatedAt, UpdatedAt             time.Time
}

func (n *OnCallNotificationRecord) Cancel() {
	n.Status = "CANCELLED"
	n.ClaimID = ""
	n.ClaimedUntil = time.Time{}
}

// A prolonged outage is visible to operators. Keep trying the current
// operation at a capped rate until it succeeds or the page advances.
func (n *OnCallNotificationRecord) RecordAttempt(code int32, reason string, at time.Time) string {
	n.Attempts++
	n.LastHTTPStatus, n.LastError = code, strings.TrimSpace(reason)
	n.ClaimID, n.ClaimedUntil, n.UpdatedAt = "", time.Time{}, at
	if code >= 200 && code < 300 && n.LastError == "" {
		n.Status, n.DeliveredAt = "DELIVERED", &at
		return "DELIVERED"
	}
	backoff := [...]time.Duration{2 * time.Second, 8 * time.Second, 20 * time.Second, time.Minute}
	n.NextAttemptAt = at.Add(backoff[min(int(n.Attempts)-1, len(backoff)-1)])
	if n.Attempts >= 5 {
		return "DELIVERY_FAILED"
	}
	return "DELIVERY_PENDING"
}

func insertOnCallNotificationTx(ctx context.Context, tx pgx.Tx, n OnCallNotificationRecord) error {
	if n.ID == "" {
		n.ID = id.NewV7()
	}
	if n.NextAttemptAt.IsZero() {
		n.NextAttemptAt = time.Now().UTC()
	}
	if len(n.PayloadJSON) == 0 {
		n.PayloadJSON = []byte("{}")
	}
	_, err := tx.Exec(ctx, `
        INSERT INTO public.oncall_notification_outbox (
            id,tenant_id,page_id,page_status,cycle_index,step_number,operation_id,
            webhook_url,payload_json,next_attempt_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
    `, n.ID, n.TenantID, n.PageID, n.PageStatus, n.CycleIndex, n.StepNumber, n.OperationID, n.WebhookURL, n.PayloadJSON, n.NextAttemptAt)
	return err
}

// EnqueuePageStatus records informational acknowledgements and resolutions
// in the transaction that changed the page.
func (s *Store) EnqueuePageStatus(ctx context.Context, sess SessionContext, n OnCallNotificationRecord) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
            UPDATE public.incident_pages SET delivery_status='SAVED_QUEUED', last_operation_id=$4
            WHERE tenant_id=$1 AND id=$2 AND status=$3 AND status IN ('ACKNOWLEDGED','RESOLVED')
              AND last_operation_id IS DISTINCT FROM $4
        `, n.TenantID, n.PageID, n.PageStatus, n.OperationID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return insertOnCallNotificationTx(ctx, tx, n)
	})
}

const currentNotification = `
    p.tenant_id=n.tenant_id AND p.id=n.page_id AND p.status=n.page_status
    AND p.current_cycle=n.cycle_index AND p.current_step=n.step_number
    AND p.last_operation_id=n.operation_id AND n.status='PENDING'`

const availableNotification = `(n.claimed_until IS NULL OR n.claimed_until <= clock_timestamp())`

func (s *Store) ListTenantsWithDuePages(ctx context.Context, provider string, at time.Time) ([]string, error) {
	return s.tenantsWithWork(ctx, provider, `
    SELECT n.tenant_id::text
      FROM public.oncall_notification_outbox n
      JOIN public.incident_pages p ON `+currentNotification+`
     WHERE n.tenant_id=ANY($1::uuid[]) AND n.next_attempt_at <= $2 AND `+availableNotification+`
     GROUP BY n.tenant_id`, at)
}

// ClaimOnCallNotification reserves one operation immediately before delivery.
// A targeted retry may bypass backoff, never an active claim. Use the database
// clock for leases so a worker's clock cannot expire another worker's claim.
func (s *Store) ClaimOnCallNotification(ctx context.Context, sess SessionContext, tenantID, operationID string, due time.Time) (*OnCallNotificationRecord, error) {
	var n OnCallNotificationRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
            WITH due AS (
                SELECT n.id FROM public.oncall_notification_outbox n
                JOIN public.incident_pages p ON `+currentNotification+`
                WHERE n.tenant_id=$1
                  AND (($2::text='' AND n.next_attempt_at <= $3) OR n.operation_id=$2)
                  AND `+availableNotification+`
                ORDER BY n.next_attempt_at,n.created_at,n.id
                LIMIT 1 FOR UPDATE OF n SKIP LOCKED
            )
            UPDATE public.oncall_notification_outbox n SET claim_id=gen_random_uuid(),
                claimed_until=clock_timestamp() + $4::interval, updated_at=now()
            FROM due WHERE n.id=due.id
            RETURNING n.id::text,n.tenant_id::text,n.page_id::text,n.page_status,n.cycle_index,
                n.step_number,n.operation_id,n.webhook_url,n.payload_json,n.status,n.attempts,
                n.claim_id::text,n.claimed_until,n.next_attempt_at,n.created_at,n.updated_at
        `, tenantID, operationID, due, OnCallLease).Scan(&n.ID, &n.TenantID, &n.PageID, &n.PageStatus,
			&n.CycleIndex, &n.StepNumber, &n.OperationID, &n.WebhookURL, &n.PayloadJSON, &n.Status,
			&n.Attempts, &n.ClaimID, &n.ClaimedUntil, &n.NextAttemptAt, &n.CreatedAt, &n.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// OnCallDeliveryState checks the claim and the responder's current directory state
// in the same snapshot, immediately before delivering to the team's webhook.
func (s *Store) OnCallDeliveryState(ctx context.Context, sess SessionContext, claim OnCallNotificationRecord) (current, redact bool, err error) {
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
    SELECT count(*)>0, coalesce(bool_or(k.directory_disabled OR k.key_state<>'active'),false)
    FROM public.oncall_notification_outbox n
    JOIN public.incident_pages p ON `+currentNotification+`
    LEFT JOIN public.subject_encryption_keys k ON k.tenant_id=p.tenant_id AND k.subject_pseudonym_id=p.current_responder_pseudonym_id
    WHERE n.tenant_id=$1 AND n.id=$2 AND n.claim_id=$3 AND n.claimed_until > clock_timestamp()`,
			claim.TenantID, claim.ID, claim.ClaimID).Scan(&current, &redact)
	})
	return
}

// Lock the page before its outbox row, matching the order on a page transition.
// A superseded attempt cannot write either receipt.
func (s *Store) FinishOnCallNotification(ctx context.Context, sess SessionContext, claim OnCallNotificationRecord, code int32, reason string, at time.Time) (bool, error) {
	recorded := false
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
            SELECT n.attempts FROM public.incident_pages p
            JOIN public.oncall_notification_outbox n ON `+currentNotification+`
            WHERE n.tenant_id=$1 AND n.id=$2 AND n.claim_id=$3 AND p.id=$4
            FOR UPDATE OF p
        `, claim.TenantID, claim.ID, claim.ClaimID, claim.PageID).Scan(&claim.Attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		claim.Status = "PENDING"
		token := claim.ClaimID
		status := claim.RecordAttempt(code, reason, at)
		tag, err := tx.Exec(ctx, `
            UPDATE public.oncall_notification_outbox SET status=$4, attempts=$5,
                last_http_status=$6, last_error=NULLIF($7,''), next_attempt_at=$8,
                delivered_at=$9, claim_id=NULL, claimed_until=NULL, updated_at=now()
            WHERE tenant_id=$1 AND id=$2 AND claim_id=$3 AND status='PENDING'
        `, claim.TenantID, claim.ID, token, claim.Status, claim.Attempts, code, claim.LastError, claim.NextAttemptAt, claim.DeliveredAt)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `
            UPDATE public.incident_pages SET delivery_status=$3,updated_at=now()
            WHERE tenant_id=$1 AND id=$2
        `, claim.TenantID, claim.PageID, status)
		recorded = err == nil
		return err
	})
	return recorded && err == nil, err
}

// LockPagingTargets holds the ticket and alarm through the manual command
// or automatic delivery. Acquire locks in the same order as resolution.
func (s *Store) LockPagingTargets(ctx context.Context, sess SessionContext, tenant, ticketID, alarmID string) (*v1.WorkItem, *v1.Alarm, error) {
	var ticket *v1.WorkItem
	var alarm *v1.Alarm
	c, ok := ctx.Value(commandKey{}).(*commandTx)
	if !ok || c.store != s {
		return nil, nil, errors.New("paging target lock requires a command or delivery transaction")
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if ticketID != "" {
			row := tx.QueryRow(ctx, `SELECT `+workItemSelectCols+` FROM public.work_items WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenant, ticketID)
			var err error
			ticket, err = scanWorkItemBaseRow(row.Scan)
			if err != nil {
				return err
			}
		}
		if alarmID != "" {
			row := tx.QueryRow(ctx, `SELECT `+alarmSelectCols+` FROM public.signals_alarms WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenant, alarmID)
			var err error
			alarm, err = scanAlarmRow(row.Scan)
			if err != nil {
				return err
			}
			if alarm.WorkItemId != ticketID {
				return pgx.ErrNoRows
			}
		}
		return nil
	})
	return ticket, alarm, err
}
