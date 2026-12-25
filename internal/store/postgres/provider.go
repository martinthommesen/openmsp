package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const providerColumns = `id::text, slug, display_name, COALESCE(zitadel_instance_id, ''),
 root_infra_tenant_id::text, COALESCE(oidc_web_client_id, ''), COALESCE(zitadel_project_id, ''),
 created_at, updated_at, version`

func scanProvider(row rowScanner) (*v1.Provider, error) {
	var p v1.Provider
	var created, updated time.Time
	if err := row.Scan(&p.Id, &p.Slug, &p.DisplayName, &p.ZitadelInstanceId, &p.RootInfraTenantId,
		&p.OidcWebClientId, &p.ZitadelProjectId, &created, &updated, &p.Version); err != nil {
		return nil, err
	}
	p.CreatedAt, p.UpdatedAt = timestamppb.New(created), timestamppb.New(updated)
	return &p, nil
}

// Discover a single configured provider only at startup. RLS permits
// discovery of provider IDs but requires the selected provider's scope
// before the root tenant can be read.
func (s *Store) LoadProvider(ctx context.Context, providerID string) (*v1.Provider, error) {
	var provider *v1.Provider
	sess := SessionContext{ScopeMode: "system_projector", ProviderID: providerID}
	err := s.WithTxOptions(ctx, sess, snapshotReadOptions(providerID == ""), func(tx pgx.Tx) error {
		if sess.ProviderID == "" {
			rows, err := tx.Query(ctx, `SELECT id::text FROM public.providers WHERE root_infra_tenant_id IS NOT NULL LIMIT 2`)
			if err != nil {
				return err
			}
			sess.ProviderID, err = pgx.CollectExactlyOneRow(rows, pgx.RowTo[string])
			if errors.Is(err, pgx.ErrTooManyRows) {
				return errors.New("multiple configured providers, set OPENMSP_PROVIDER_ID")
			}
			if err != nil {
				return err
			}
			if err := applySession(ctx, tx, sess); err != nil {
				return err
			}
		}
		var err error
		provider, err = scanProvider(tx.QueryRow(ctx, `SELECT `+providerColumns+` FROM public.providers p
     WHERE p.id=$1 AND EXISTS (
       SELECT 1 FROM public.tenants t
       WHERE t.id=p.root_infra_tenant_id AND t.provider_id=p.id
         AND t.is_provider_root_infra AND t.status='active'
     )`, sess.ProviderID))
		return err
	})
	return provider, err
}

func (s *Store) RenameProvider(ctx context.Context, sess SessionContext, displayName string, version int64) (*v1.Provider, error) {
	var provider *v1.Provider
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		provider, err = scanProvider(tx.QueryRow(ctx, `UPDATE public.providers
        SET display_name=$2, version=version+1, updated_at=clock_timestamp()
        WHERE id=$1 AND version=$3 AND root_infra_tenant_id=$4
        RETURNING `+providerColumns, sess.ProviderID, displayName, version, sess.WriteTenantID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		return err
	})
	return provider, err
}
