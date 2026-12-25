package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The execution lock protects both the position and the outcome. Only an
// inserted row consumes a step or participates in the status transition.
func appendAgentTraceFramesTx(ctx context.Context, tx pgx.Tx, tenantID, execID string, frames []*v1.AgentTraceFrame, commandStatus string) (int64, error) {
	var last int64
	var status string
	var completed bool
	if err := tx.QueryRow(ctx, `
		    SELECT last_trace_step_index, status, completed_at IS NOT NULL
		      FROM public.agent_executions
		     WHERE tenant_id=$1::uuid AND id=$2::uuid
		       FOR UPDATE`, tenantID, execID).Scan(&last, &status, &completed); err != nil {
		return 0, fmt.Errorf("lock execution for trace append: %w", err)
	}
	start := last
	next := FromSQLAgentExecStatus(status)
	finished := completed || execution.IsTerminal(next)
	for _, f := range frames {
		if f == nil {
			continue
		}
		tag, err := tx.Exec(ctx, `
		    INSERT INTO public.agent_trace_frames (
		        tenant_id, agent_execution_id, step_index, frame_id, phase, summary, tokenized_detail_json
		    ) VALUES ($1::uuid,$2::uuid,$3,$4,$5,$6,$7::jsonb)
		    ON CONFLICT (tenant_id,agent_execution_id,frame_id) WHERE frame_id IS NOT NULL DO NOTHING`,
			tenantID, execID, last+1, nullableString(strings.TrimSpace(f.FrameId)), ToSQLTracePhase(f.Phase), f.Summary, jsonOrEmptyObject(f.TokenizedDetailJson))
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		last++
		if !finished && commandStatus == "" {
			next = execution.AfterFrame(next, f)
		}
	}
	if last == start && (len(frames) > 0 || commandStatus == "") {
		return last, nil
	}
	if finished && commandStatus != "" {
		return 0, execution.ErrAlreadyFinished
	}
	if commandStatus != "" {
		next = commandStatus
	}
	if _, err := tx.Exec(ctx, `
		    UPDATE public.agent_executions SET last_trace_step_index=$3, status=$4,
		           completed_at=CASE WHEN $5 THEN COALESCE(completed_at,now()) ELSE completed_at END
		     WHERE tenant_id=$1::uuid AND id=$2::uuid`, tenantID, execID, last, ToSQLAgentExecStatus(next), execution.IsTerminal(next)); err != nil {
		return 0, err
	}
	if !finished && execution.IsTerminal(next) {
		if err := expireExecutionApprovalsTx(ctx, tx, tenantID, execID); err != nil {
			return 0, err
		}
	}
	return last, nil
}

func (s *Store) AppendAgentTraceFramesAtomic(ctx context.Context, sess SessionContext, tenantID, execID string, frames []*v1.AgentTraceFrame) (int64, error) {
	var last int64
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		last, err = appendAgentTraceFramesTx(ctx, tx, tenantID, execID, frames, "")
		return err
	})
	return last, err
}

// A server decision owns its status. Its trace may contain arbitrary tool
// input, which must never be interpreted as the worker's execution result.
func UpdateAgentExecutionStatusTx(ctx context.Context, tx pgx.Tx, tenantID, execID, status string, frames []*v1.AgentTraceFrame) error {
	_, err := appendAgentTraceFramesTx(ctx, tx, tenantID, execID, frames, status)
	return err
}

// ReadAgentTrace reads the status, committed step and frames from the same
// snapshot. The transaction ends before the caller writes to a slow stream.
func (s *Store) ReadAgentTrace(ctx context.Context, sess SessionContext, tenantID, execID string, after int64) (execution.TraceBatch, error) {
	var batch execution.TraceBatch
	err := s.WithTxOptions(ctx, sess, snapshotReadOptions(true), func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, `SELECT status,completed_at IS NOT NULL,last_trace_step_index
            FROM public.agent_executions WHERE tenant_id=$1 AND id=$2`, tenantID, execID).Scan(&status, &batch.Terminal, &batch.LastStep); err != nil {
			return err
		}
		batch.Terminal = batch.Terminal || execution.IsTerminal(FromSQLAgentExecStatus(status))
		if after >= batch.LastStep {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT step_index, COALESCE(frame_id, ''), phase, summary, tokenized_detail_json::TEXT, created_at
            FROM public.agent_trace_frames
            WHERE tenant_id=$1 AND agent_execution_id=$2 AND step_index>$3 AND step_index<=$4
            ORDER BY step_index LIMIT $5`, tenantID, execID, after, batch.LastStep, execution.TraceBatchSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f v1.AgentTraceFrame
			var phaseStr string
			var createdAt time.Time
			if err := rows.Scan(&f.StepIndex, &f.FrameId, &phaseStr, &f.Summary, &f.TokenizedDetailJson, &createdAt); err != nil {
				return err
			}
			f.Phase = FromSQLTracePhase(phaseStr)
			f.Timestamp = timestamppb.New(createdAt)
			batch.Frames = append(batch.Frames, &f)
		}
		return rows.Err()
	})
	return batch, err
}
