package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

type SwarmTickets struct {
	MasterTenantID, MasterID string
	ChildTenantID, ChildID   string
}

// A new membership and each edit get a distinct ID. Creates never overwrite
// existing consent and edits cannot resurrect a detached child.
func (s *Store) AttachToIncidentSwarm(ctx context.Context, sess SessionContext, pair SwarmTickets, expected, next string, propagate bool) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if expected == "" {
			tag, err := tx.Exec(ctx, `
                INSERT INTO public.cross_tenant_incident_swarms
                    (provider_id,master_tenant_id,master_work_item_id,child_tenant_id,child_work_item_id,membership_id,propagate_sanitized_updates)
                VALUES ($1,$2,$3,$4,$5,$6,$7)
                ON CONFLICT (master_work_item_id,child_work_item_id) DO NOTHING`,
				sess.ProviderID, pair.MasterTenantID, pair.MasterID, pair.ChildTenantID, pair.ChildID, next, propagate)
			if err == nil && tag.RowsAffected() == 0 {
				return ErrRelationshipExists
			}
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE public.cross_tenant_incident_swarms
            SET membership_id=$7, propagate_sanitized_updates=$8
            WHERE provider_id=$1 AND master_tenant_id=$2 AND master_work_item_id=$3
             AND child_tenant_id=$4 AND child_work_item_id=$5 AND membership_id=$6`,
			sess.ProviderID, pair.MasterTenantID, pair.MasterID, pair.ChildTenantID, pair.ChildID, expected, next, propagate)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrVersionConflict
		}
		return err
	})
}

func (s *Store) DetachFromIncidentSwarm(ctx context.Context, sess SessionContext, pair SwarmTickets, expected string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM public.cross_tenant_incident_swarms
            WHERE provider_id=$1 AND master_tenant_id=$2 AND master_work_item_id=$3
             AND child_tenant_id=$4 AND child_work_item_id=$5 AND membership_id=$6`,
			sess.ProviderID, pair.MasterTenantID, pair.MasterID, pair.ChildTenantID, pair.ChildID, expected)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrVersionConflict
		}
		return err
	})
}

// SwarmChildEnabled holds the membership through the child command so a
// concurrent detach or opt-out cannot commit between the check and write.
func (s *Store) SwarmChildEnabled(ctx context.Context, sess SessionContext, pair SwarmTickets, membershipID string) (bool, error) {
	var enabled bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
            SELECT propagate_sanitized_updates FROM public.cross_tenant_incident_swarms
             WHERE provider_id=$1 AND master_tenant_id=$2 AND master_work_item_id=$3
               AND child_tenant_id=$4 AND child_work_item_id=$5 AND membership_id=$6 FOR SHARE
        `, sess.ProviderID, pair.MasterTenantID, pair.MasterID, pair.ChildTenantID, pair.ChildID, membershipID).Scan(&enabled)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return enabled, err
}

func (s *Store) ListIncidentSwarmChildren(ctx context.Context, sess SessionContext, masterTenantID, masterWorkItemID string) ([]*v1.SwarmChildSummary, error) {
	var out []*v1.SwarmChildSummary
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT s.membership_id::text, s.child_tenant_id::TEXT, s.child_work_item_id::TEXT, w.display_key, w.lifecycle_state, s.propagate_sanitized_updates
			  FROM public.cross_tenant_incident_swarms s
			  JOIN public.work_items w ON w.tenant_id = s.child_tenant_id AND w.id = s.child_work_item_id
			 WHERE s.provider_id = $1::UUID
			   AND s.master_tenant_id = $2::UUID
			   AND s.master_work_item_id = $3::UUID
			 ORDER BY s.created_at ASC, s.child_work_item_id
		`, sess.ProviderID, masterTenantID, masterWorkItemID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c v1.SwarmChildSummary
			var sqlState string
			if err := rows.Scan(&c.MembershipId, &c.ChildTenantId, &c.ChildWorkItemId, &c.ChildDisplayKey, &sqlState, &c.PropagateSanitizedUpdates); err != nil {
				return err
			}
			c.LifecycleState = FromSQLLifecycleState(sqlState)
			out = append(out, &c)
		}
		return rows.Err()
	})
	return out, err
}
