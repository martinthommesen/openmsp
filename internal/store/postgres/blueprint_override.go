package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// LockOverrideBase shares the publication locks with provider and tenant
// authors until the override, audit and command receipt have committed.
func (s *Store) LockOverrideBase(ctx context.Context, sess SessionContext, tenant, key string) ([]*v1.Blueprint, error) {
	if _, ok := ctx.Value(commandKey{}).(*commandTx); !ok {
		return nil, errors.New("override validation needs an active command")
	}
	var versions []*v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		for _, owner := range []string{"", tenant} {
			if err := lockBlueprintKeyTx(ctx, tx, sess.ProviderID, owner, key); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, selectBlueprint+` WHERE provider_id=$1::uuid AND key=$2 AND
            (owner_tenant_id IS NULL OR owner_tenant_id=$3::uuid)`, sess.ProviderID, key, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			bp, err := scanBlueprintRow(rows.Scan)
			if err != nil {
				return err
			}
			versions = append(versions, bp)
		}
		return rows.Err()
	})
	return versions, err
}

const overrideColumns = `id::text, tenant_id::text, provider_id::text, blueprint_key, compatible_major_version,
    override_version, schema_subtype_patch::text, cel_guard_extensions,
    COALESCE(autonomy_cap::text, ''), enabled, updated_at`

func scanOverride(scan func(...any) error) (*v1.TenantBlueprintOverride, error) {
	var ov v1.TenantBlueprintOverride
	var celRaw []byte
	var capStr string
	var updatedAt time.Time
	if err := scan(&ov.Id, &ov.TenantId, &ov.ProviderId, &ov.BlueprintKey, &ov.CompatibleMajorVersion, &ov.OverrideVersion,
		(*blueprintDocument)(&ov.SchemaSubtypePatchJson), &celRaw, &capStr, &ov.Enabled, &updatedAt); err != nil {
		return nil, err
	}
	if capStr != "" {
		ov.AutonomyCap = execution.ParseAutonomyTier(capStr)
	}
	if len(celRaw) > 0 {
		if err := json.Unmarshal(celRaw, &ov.CelGuardExtensions); err != nil {
			return nil, fmt.Errorf("decode override rules: %w", err)
		}
	}
	ov.UpdatedAt = timestamppb.New(updatedAt)
	return &ov, nil
}

// UpsertTenantBlueprintOverride creates only with an empty identity. Supplying
// the previous ID and version requests an update of that exact row.
func (s *Store) UpsertTenantBlueprintOverride(ctx context.Context, sess SessionContext, ov *v1.TenantBlueprintOverride) (*v1.TenantBlueprintOverride, error) {
	var saved *v1.TenantBlueprintOverride
	var capVal any
	if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		capVal = execution.AutonomyTierName(ov.AutonomyCap)
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var row pgx.Row
		values := []any{ov.TenantId, ov.ProviderId, ov.BlueprintKey, ov.CompatibleMajorVersion, jsonOrEmptyObject(ov.SchemaSubtypePatchJson), marshalJSONOrEmpty(ov.CelGuardExtensions), capVal, ov.Enabled}
		if ov.Id == "" && ov.OverrideVersion == 0 {
			row = tx.QueryRow(ctx, `INSERT INTO public.tenant_blueprint_overrides (
                tenant_id,provider_id,blueprint_key,compatible_major_version,schema_subtype_patch,cel_guard_extensions,
                autonomy_cap,enabled,id,override_version)
                VALUES ($1::uuid,$2::uuid,$3,$4,$5::jsonb,$6::jsonb,$7::autonomy_tier,$8,$9::uuid,1)
                ON CONFLICT (tenant_id,blueprint_key,compatible_major_version) WHERE NOT removed DO NOTHING RETURNING `+overrideColumns,
				append(values, id.NewV7())...)
		} else {
			row = tx.QueryRow(ctx, `UPDATE public.tenant_blueprint_overrides
                SET schema_subtype_patch=$5::jsonb,cel_guard_extensions=$6::jsonb,autonomy_cap=$7::autonomy_tier,
                    enabled=$8,override_version=override_version+1,updated_at=clock_timestamp()
                WHERE tenant_id=$1::uuid AND provider_id=$2::uuid AND blueprint_key=$3 AND compatible_major_version=$4
                  AND NOT removed AND id=$9::uuid AND override_version=$10 RETURNING `+overrideColumns,
				append(values, ov.Id, ov.OverrideVersion)...)
		}
		var err error
		saved, err = scanOverride(row.Scan)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		return err
	})
	return saved, err
}

func (s *Store) ListTenantBlueprintOverrides(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.TenantBlueprintOverride, error) {
	var out []*v1.TenantBlueprintOverride
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+overrideColumns+` FROM public.tenant_blueprint_overrides
            WHERE tenant_id=$1::uuid AND provider_id=$2::uuid AND NOT removed ORDER BY blueprint_key ASC,compatible_major_version DESC`, tenantID, sess.ProviderID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			ov, err := scanOverride(rows.Scan)
			if err != nil {
				return err
			}
			out = append(out, ov)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteTenantBlueprintOverride(ctx context.Context, sess SessionContext, ov *v1.TenantBlueprintOverride) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE public.tenant_blueprint_overrides
            SET removed=true, enabled=false, schema_subtype_patch='{}', cel_guard_extensions='{}',
                autonomy_cap=NULL, updated_at=clock_timestamp()
            WHERE tenant_id=$1::uuid AND provider_id=$2::uuid AND blueprint_key=$3 AND compatible_major_version=$4
              AND NOT removed AND id=$5::uuid AND override_version=$6`, ov.TenantId, ov.ProviderId, ov.BlueprintKey, ov.CompatibleMajorVersion, ov.Id, ov.OverrideVersion)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		return err
	})
}
