package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const bindingSelect = `SELECT id::text, tenant_id::text, connector_type, name, max_source_prio,
    execution_plane, COALESCE(edge_zone, ''), secret_ref_uri,
    COALESCE(inbound_hmac_ref, ''), config_payload::text, enabled, version, created_at, updated_at
    FROM public.connector_bindings WHERE tenant_id = $1::uuid`

func scanConnectorBinding(row pgx.Row) (*v1.ConnectorBinding, error) {
	var cb v1.ConnectorBinding
	var plane string
	var createdAt, updatedAt time.Time
	if err := row.Scan(&cb.Id, &cb.TenantId, &cb.ConnectorType, &cb.Name, &cb.MaxSourcePrio,
		&plane, &cb.EdgeZone, &cb.SecretRefUri, &cb.InboundHmacRef, &cb.ConfigPayloadJson,
		&cb.Enabled, &cb.Version, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	cb.ExecutionPlane = FromSQLExecutionPlane(plane)
	cb.CreatedAt = timestamppb.New(createdAt)
	cb.UpdatedAt = timestamppb.New(updatedAt)
	return &cb, nil
}

func (s *Store) GetConnectorBinding(ctx context.Context, sess SessionContext, tenantID, bindingID string) (*v1.ConnectorBinding, error) {
	var cb *v1.ConnectorBinding
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		cb, err = scanConnectorBinding(tx.QueryRow(ctx, bindingSelect+` AND id=$2::uuid`, tenantID, bindingID))
		return err
	})
	return cb, err
}

func queryBindings(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]*v1.ConnectorBinding, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.ConnectorBinding, error) { return scanConnectorBinding(row) })
}

// EnabledConnectorBindings reads every candidate in one statement. Routing must
// detect an ambiguous match even if it falls beyond the first inventory page.
func (s *Store) EnabledConnectorBindings(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.ConnectorBinding, error) {
	var out []*v1.ConnectorBinding
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = queryBindings(ctx, tx, bindingSelect+` AND enabled`, tenantID)
		return err
	})
	return out, err
}

func (s *Store) ListConnectorBindings(ctx context.Context, sess SessionContext, tenantID string, w EventWindow) ([]*v1.ConnectorBinding, int64, error) {
	var out []*v1.ConnectorBinding
	var total int64
	err := s.WithTxOptions(ctx, sess, w.readOptions(), func(tx pgx.Tx) error {
		if w.IncludeTotal {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.connector_bindings WHERE tenant_id=$1::uuid`, tenantID).Scan(&total); err != nil {
				return err
			}
		}
		var err error
		out, err = queryBindings(ctx, tx, bindingSelect+`
            AND ($2::timestamptz IS NULL OR (created_at,id) < ($2,$3::uuid))
            ORDER BY created_at DESC, id DESC OFFSET $4 LIMIT $5`, tenantID, w.Before, nullableString(w.BeforeID), w.Offset, w.Limit)
		return err
	})
	return out, total, err
}

const subscriptionSelect = `SELECT id::text, tenant_id::text, tmf_api_code, callback_url, query_filter, active, created_at
    FROM public.tmf_hub_subscriptions `

func scanSubscription(row pgx.Row) (*v1.HubSubscription, error) {
	var sub v1.HubSubscription
	var createdAt time.Time
	if err := row.Scan(&sub.Id, &sub.TenantId, &sub.TmfApiCode, &sub.CallbackUrl, &sub.QueryFilter, &sub.Active, &createdAt); err != nil {
		return nil, err
	}
	sub.CreatedAt = timestamppb.New(createdAt)
	return &sub, nil
}

func (s *Store) lookupHubSubscription(ctx context.Context, sess SessionContext, tenants []string, subID string) (*v1.HubSubscription, error) {
	var sub *v1.HubSubscription
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		sub, err = scanSubscription(tx.QueryRow(ctx, subscriptionSelect+`WHERE tenant_id=ANY($1::uuid[]) AND id=$2::uuid`, tenants, subID))
		return err
	})
	return sub, err
}

func (s *Store) ListHubSubscriptions(ctx context.Context, sess SessionContext, tenantID, tmfAPICode string, w EventWindow) ([]*v1.HubSubscription, int64, error) {
	const filter = `WHERE tenant_id=$1::uuid AND ($2='' OR tmf_api_code=$2)`
	var out []*v1.HubSubscription
	var total int64
	err := s.WithTxOptions(ctx, sess, w.readOptions(), func(tx pgx.Tx) error {
		if w.IncludeTotal {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.tmf_hub_subscriptions `+filter, tenantID, tmfAPICode).Scan(&total); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, subscriptionSelect+filter+`
            AND ($3::timestamptz IS NULL OR (created_at,id) < ($3,$4::uuid))
            ORDER BY created_at DESC,id DESC OFFSET $5 LIMIT $6`, tenantID, tmfAPICode, w.Before, nullableString(w.BeforeID), w.Offset, w.Limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.HubSubscription, error) { return scanSubscription(row) })
		return err
	})
	return out, total, err
}
