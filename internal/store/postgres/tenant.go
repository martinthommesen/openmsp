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
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/tenancy"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var ErrTenantExists = errors.New("tenant slug or identity organization is already in use")

func tenantWriteError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrTenantExists
	}
	return err
}

const (
	ignoreExistingTenant = "ON CONFLICT (id) DO NOTHING"
	tenantColumns        = `id::text, provider_id::text, slug, display_name, is_provider_root_infra,
        status, COALESCE(zitadel_org_id, ''), openbao_transit_kek_name,
        default_autonomy_tier::text, llm_routing_policy, autonomy_governance,
        white_label_config, version, created_at, updated_at`
)

// A retry must not create a fresh key for an existing tenant. Reserve
// the identity first and keep initialization in the insert transaction.
func (s *Store) insertTenantTx(ctx context.Context, tx pgx.Tx, t *v1.Tenant, conflictClause string) error {
	if err := tenancy.CheckDirectory(t.Status); err != nil {
		return err
	}
	if t.AutonomyGovernance != nil {
		if err := tenancy.ValidateGovernance(t.AutonomyGovernance); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `
        INSERT INTO public.tenants (
            id, provider_id, slug, display_name, is_provider_root_infra, status,
            zitadel_org_id, openbao_transit_kek_name, default_autonomy_tier,
            llm_routing_policy, autonomy_governance, white_label_config, version
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10::jsonb,'{}'),
                COALESCE($11::jsonb,'{}'),COALESCE($12::jsonb,'{}'),$13)
        `+conflictClause, t.Id, t.ProviderId, t.Slug, t.DisplayName, t.IsProviderRootInfra,
		ToSQLTenantStatus(t.Status), nullableString(t.ZitadelOrgId), "tenant-kek-"+t.Id,
		execution.AutonomyTierName(t.DefaultAutonomyTier), t.LlmRoutingPolicy, t.AutonomyGovernance, t.WhiteLabelConfig, max(int64(1), t.Version))
	if err != nil {
		return tenantWriteError(err)
	}
	if tag.RowsAffected() == 0 {
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM public.tenants WHERE id=$1 AND provider_id=$2`, t.Id, t.ProviderId).Scan(&status); err != nil {
			return err
		}
		return tenancy.CheckDirectory(FromSQLTenantStatus(status))
	}
	return s.KMS.EnsureTenantKEK(ctx, t.Id)
}

func (s *Store) CreateTenant(ctx context.Context, sess SessionContext, t *v1.Tenant) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return s.insertTenantTx(ctx, tx, t, "")
	})
}

func (s *Store) UpdateTenant(ctx context.Context, sess SessionContext, t *v1.Tenant, expected int64) error {
	if err := tenancy.ValidateGovernance(t.AutonomyGovernance); err != nil {
		return err
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var updated time.Time
		err := tx.QueryRow(ctx, `UPDATE public.tenants SET display_name=$1, status=$2,
            zitadel_org_id=$3, default_autonomy_tier=$4, llm_routing_policy=COALESCE($5::jsonb,'{}'),
            autonomy_governance=$6::jsonb, white_label_config=COALESCE($7::jsonb,'{}'),
            version=version+1, updated_at=now()
            WHERE id=$8 AND provider_id=$9 AND version=$10 AND status IN ('active','suspended')
            RETURNING version,updated_at`, t.DisplayName, ToSQLTenantStatus(t.Status),
			nullableString(t.ZitadelOrgId), execution.AutonomyTierName(t.DefaultAutonomyTier),
			t.LlmRoutingPolicy, t.AutonomyGovernance, t.WhiteLabelConfig, t.Id, sess.ProviderID, expected).Scan(&t.Version, &updated)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		if err != nil {
			return tenantWriteError(err)
		}
		t.UpdatedAt = timestamppb.New(updated)
		return nil
	})
}

func (s *Store) EnsureTenantIfMissing(ctx context.Context, sess SessionContext, t *v1.Tenant) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return s.insertTenantTx(ctx, tx, t, ignoreExistingTenant)
	})
}

func scanTenantRow(scan func(dest ...any) error) (*v1.Tenant, error) {
	var (
		t                     v1.Tenant
		statusStr, tierStr    string
		llmRaw, govRaw, wlRaw []byte
		createdAt, updatedAt  time.Time
	)
	if err := scan(
		&t.Id, &t.ProviderId, &t.Slug, &t.DisplayName, &t.IsProviderRootInfra,
		&statusStr, &t.ZitadelOrgId, &t.OpenbaoTransitKekName,
		&tierStr, &llmRaw, &govRaw, &wlRaw, &t.Version, &createdAt, &updatedAt,
	); err != nil {
		return nil, err
	}
	t.Status = FromSQLTenantStatus(statusStr)
	t.DefaultAutonomyTier = execution.ParseAutonomyTier(tierStr)
	t.CreatedAt = timestamppb.New(createdAt)
	t.UpdatedAt = timestamppb.New(updatedAt)
	if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return &t, nil
	}
	if err := json.Unmarshal(llmRaw, &t.LlmRoutingPolicy); err != nil {
		return nil, fmt.Errorf("read tenant routing policy: %w", err)
	}
	if err := json.Unmarshal(govRaw, &t.AutonomyGovernance); err != nil {
		return nil, fmt.Errorf("read tenant governance: %w", err)
	}
	if err := tenancy.ValidateGovernance(t.AutonomyGovernance); err != nil {
		return nil, fmt.Errorf("read tenant governance: %w", err)
	}
	if err := json.Unmarshal(wlRaw, &t.WhiteLabelConfig); err != nil {
		return nil, fmt.Errorf("read tenant branding: %w", err)
	}
	return &t, nil
}

func (s *Store) GetTenant(ctx context.Context, sess SessionContext, idOrSlug string) (*v1.Tenant, error) {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return nil, pgx.ErrNoRows
	}
	var out *v1.Tenant
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		predicate := "lower(slug) = lower($1)"
		if id.IsUUID(trimmed) {
			predicate = "id = $1::uuid"
		}
		row := tx.QueryRow(ctx, `SELECT `+tenantColumns+` FROM public.tenants
            WHERE provider_id = $2::UUID AND `+predicate, trimmed, sess.ProviderID)
		var sErr error
		out, sErr = scanTenantRow(row.Scan)
		return sErr
	})
	return out, err
}

func (s *Store) ListTenants(ctx context.Context, sess SessionContext) ([]*v1.Tenant, error) {
	var out []*v1.Tenant
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+tenantColumns+` FROM public.tenants
			 WHERE provider_id = $1::UUID AND status <> 'shredded'
			 ORDER BY is_provider_root_infra ASC, display_name ASC, id ASC
		`, sess.ProviderID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, sErr := scanTenantRow(rows.Scan)
			if sErr != nil {
				return sErr
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// A new profile or SCIM identity may introduce a hold. Serialize retirement
// with these writes without requiring tenant UPDATE rights from directory workers.
func lockDirectoryWriter(ctx context.Context, tx pgx.Tx, tenantID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('directory:'||$1::uuid::text,0))`, tenantID); err != nil {
		return err
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM public.tenants WHERE id=$1`, tenantID).Scan(&status); err != nil {
		return err
	}
	return tenancy.CheckDirectory(FromSQLTenantStatus(status))
}

func lockTenantRetirement(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('directory:'||$1::uuid::text,0))`, tenantID)
	return err
}

func checkTenantHolds(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var held bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.subject_encryption_keys
        WHERE tenant_id=$1 AND key_state='active' AND erasure_hold_until>clock_timestamp())`, tenantID).Scan(&held); err != nil {
		return err
	}
	if held {
		return tenancy.ErrForensicHold
	}
	return nil
}

func (s *Store) BeginTenantOffboarding(ctx context.Context, sess SessionContext, tenantID string, expected int64, shred bool) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockTenantRetirement(ctx, tx, tenantID); err != nil {
			return err
		}
		if err := lockAttachmentReservations(ctx, tx, tenantID); err != nil {
			return err
		}
		var isRoot bool
		var version int64
		var status string
		if err := tx.QueryRow(ctx, `
			SELECT is_provider_root_infra, status, version
			  FROM public.tenants
			 WHERE id = $1::UUID
			   FOR UPDATE
		`, tenantID).Scan(&isRoot, &status, &version); err != nil {
			return err
		}
		if isRoot {
			return tenancy.ErrProtectedTenant
		}
		if status == "shredded" {
			return tenancy.ErrDirectoryClosed
		}
		if expected <= 0 || version != expected {
			return ErrVersionConflict
		}
		if shred {
			if err := checkTenantHolds(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		if status == "offboarding" {
			return nil
		}
		tag, err := tx.Exec(ctx, `
			UPDATE public.tenants
			   SET status = 'offboarding',
			       version = version + 1, updated_at = now()
			 WHERE id = $1::UUID AND NOT is_provider_root_infra
		`, tenantID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("unauthorized or nonexistent tenant for offboarding")
		}
		return nil
	})
}

func (s *Store) CompleteTenantShred(ctx context.Context, sess SessionContext, tenantID string, purgeAttachments func(context.Context, string, []string) error) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockTenantRetirement(ctx, tx, tenantID); err != nil {
			return err
		}
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM public.tenants WHERE id=$1 AND NOT is_provider_root_infra FOR UPDATE`, tenantID).Scan(&status); err != nil {
			return err
		}
		if status == "shredded" {
			return nil
		}
		if status != "offboarding" {
			return errors.New("tenant is not awaiting offboarding")
		}
		// Check again before external effects, including recovery of queued deliveries.
		if err := checkTenantHolds(ctx, tx, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM public.scim_external_identities WHERE tenant_id=$1`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM public.scim_group_role_mappings WHERE tenant_id=$1`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM public.scim_tokens WHERE tenant_id=$1`, tenantID); err != nil {
			return err
		}
		// Retain the exact object keys on rollback. Repeating an external
		// delete is safe even when a previous attempt reached the bucket.
		rows, err := tx.Query(ctx, `DELETE FROM public.work_item_attachments
            WHERE tenant_id=$1 RETURNING object_store_key`, tenantID)
		if err != nil {
			return err
		}
		keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if err := purgeAttachments(ctx, tenantID, keys); err != nil {
			return err
		}
		if err := s.KMS.ShredTenantKEK(ctx, tenantID); err != nil {
			return fmt.Errorf("shred tenant key: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE public.subject_encryption_keys
			   SET external_idp_subject = NULL,
			       email_hmac_sha256 = NULL,
			       wrapped_dek_ciphertext = NULL,
			       encrypted_profile_jwe = NULL,
			       profile_version = profile_version + CASE WHEN key_state='active' THEN 1 ELSE 0 END,
			       is_external_guest = false,
			       key_state = 'shredded',
			       shredded_at = COALESCE(shredded_at,now())
			 WHERE tenant_id = $1::UUID
		`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public.connector_bindings SET enabled = false, updated_at = now() WHERE tenant_id = $1::UUID`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public.tmf_hub_subscriptions SET active = false WHERE tenant_id = $1::UUID`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public.edge_tasks SET status = 'cancelled', completed_at = now() WHERE tenant_id = $1::UUID AND status IN ('queued', 'leased')`, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public.approval_requests SET status = 'expired', resolved_at = now(), version=version+1 WHERE tenant_id = $1::UUID AND status = 'pending'`, tenantID); err != nil {
			return err
		}

		if _, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
			TenantID:      tenantID,
			NATSSubject:   fmt.Sprintf("openmsp.%s.control", tenantID),
			Visibility:    v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			EntityType:    "tenant_scope",
			EntityID:      "*",
			EntityVersion: 1,
			Operation:     "delete",
			PayloadJSON:   []byte(`{"reason":"tenant_shredded","collections":["WORK_ITEMS","ALARMS","APPROVALS","CFS_HEALTH"]}`),
			CEType:        "io.openmsp.v1.scope.tombstoned",
		}); err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			UPDATE public.tenants
			   SET status = 'shredded',
			       version = version + 1, updated_at = now()
			 WHERE id = $1::UUID
		`, tenantID)
		return err
	})
}
