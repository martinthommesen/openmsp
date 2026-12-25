package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
)

func lockActiveExecution(ctx context.Context, tx pgx.Tx, tenantID, workItemID, execID string) error {
	var status, workItem string
	var finished bool
	err := tx.QueryRow(ctx, `
     SELECT status,completed_at IS NOT NULL,COALESCE(work_item_id::text,'')
       FROM public.agent_executions WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
		tenantID, execID).Scan(&status, &finished, &workItem)
	if err != nil {
		return err
	}
	if finished || execution.IsTerminal(FromSQLAgentExecStatus(status)) {
		return execution.ErrAlreadyFinished
	}
	if !strings.EqualFold(workItem, workItemID) {
		return execution.ErrStaleOperation
	}
	return nil
}

// LockIncidentForRemediation serializes the terminal decision with alarm
// correlation and execution cancellation. Read membership in a separate
// statement so a link committed while we waited on the ticket is visible.
// All writes, including the receipt and final trace, share this transaction.
func (s *Store) LockIncidentForRemediation(ctx context.Context, sess SessionContext, ticket *v1.WorkItem, execID string, resolving bool) ([]*v1.Alarm, error) {
	if c, ok := ctx.Value(commandKey{}).(*commandTx); !ok || c.store != s || c.delivering {
		return nil, errors.New("incident resolution requires a command transaction")
	}
	var active []*v1.Alarm
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var version int64
		err := tx.QueryRow(ctx, `SELECT version FROM public.work_items
      WHERE tenant_id=$1 AND id=$2 AND kind='trouble_ticket' FOR UPDATE`, ticket.TenantId, ticket.Id).Scan(&version)
		if err != nil {
			return err
		}
		if version != ticket.Version {
			return ErrVersionConflict
		}
		if err := lockActiveExecution(ctx, tx, ticket.TenantId, ticket.Id, execID); err != nil || !resolving {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+alarmSelectCols+` FROM public.signals_alarms
      WHERE tenant_id=$1 AND work_item_id=$2 AND alarm_state IN ('raised','updated')
      ORDER BY id FOR UPDATE`, ticket.TenantId, ticket.Id)
		if err != nil {
			return err
		}
		active, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.Alarm, error) { return scanAlarmRow(row.Scan) })
		return err
	})
	return active, err
}
