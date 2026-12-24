package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
)

// JITEvidence separates the evidence for an elevation from the optional
// ticket foreign key. An alarm may be active before an incident is opened.
type JITEvidence struct {
	ReferenceID, WorkItemID string
	Policy                  *v1.AutonomyGovernancePolicy
}

// LockJITEvidence reads only the fields needed to authorize an elevation.
// The enclosing command holds the locks until the decision and grant commit.
func (s *Store) LockJITEvidence(ctx context.Context, provider, tenant, ref string) (JITEvidence, error) {
	// PostgreSQL also applies the tenants UPDATE policy to FOR SHARE.
	// Keep this provider-scoped lock local to these three reads.
	sess := SessionContext{ScopeMode: "platform_admin", ProviderID: provider,
		AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant}
	var proof JITEvidence
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT autonomy_governance FROM public.tenants
			WHERE provider_id = $1 AND id = $2 AND status = 'active' FOR SHARE`, provider, tenant).Scan(&raw); err != nil {
			return err
		}
		proof.Policy = &v1.AutonomyGovernancePolicy{}
		if err := json.Unmarshal(raw, proof.Policy); err != nil {
			return err
		}

		key := "display_key = $2"
		if id.IsUUID(ref) {
			key = "id = $2::uuid"
		}
		var lifecycle string
		err := tx.QueryRow(ctx, `SELECT id::text, lifecycle_state::text FROM public.work_items
			WHERE tenant_id = $1 AND `+key+` FOR SHARE`, tenant, ref).Scan(&proof.WorkItemID, &lifecycle)
		if err == nil {
			if sla.IsTerminal(lifecycle) {
				return pgx.ErrNoRows
			}
			proof.ReferenceID = proof.WorkItemID
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) || !id.IsUUID(ref) {
			return err
		}
		return tx.QueryRow(ctx, `SELECT id::text, COALESCE(work_item_id::text, '') FROM public.signals_alarms
			WHERE tenant_id = $1 AND id = $2 AND alarm_state IN ('raised', 'updated') FOR SHARE`,
			tenant, ref).Scan(&proof.ReferenceID, &proof.WorkItemID)
	})
	return proof, err
}
