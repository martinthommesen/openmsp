package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const AuditSignTimeout = 1500 * time.Millisecond

var (
	protoJSONMarshal   = protojson.MarshalOptions{UseProtoNames: true}
	protoJSONUnmarshal = protojson.UnmarshalOptions{DiscardUnknown: true}
)

func MarshalProtoWALPayload(msg proto.Message) []byte {
	if msg == nil {
		return []byte("{}")
	}
	b, err := protoJSONMarshal.Marshal(msg)
	if err != nil || len(b) == 0 {
		return []byte("{}")
	}
	return b
}

type WALEventInput struct {
	EventID            string
	TenantID           string
	NATSSubject        string
	Visibility         v1.VisibilityTier
	PreviousVisibility *v1.VisibilityTier
	EntityType         string
	EntityID           string
	EntityVersion      int64
	Operation          string // 'upsert' | 'delete' | 'state_change' | 'start_workflow' | 'signal_workflow'
	PayloadJSON        []byte
	CEType             string
	TraceID            string
}

type AuditAppendInput struct {
	TenantID         string
	ActorPseudonymID string
	ActorKind        string
	Action           string
	TargetURI        string
	SpiceDBZedToken  string
	OPADecisionID    string
	TraceID          string
	ForensicPayload  any
}

type preSealedAuditEnvelope struct {
	in           AuditAppendInput
	sqlActorKind string
	jcsSHA       string
	envelopeJSON string
}

func nullableUUID(s string) any {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || !id.IsUUID(trimmed) {
		return nil
	}
	return trimmed
}

func nullableString(s string) any {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return trimmed
}

func jsonOrEmptyObject(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []byte("{}")
	}
	return []byte(trimmed)
}

func marshalJSONOrEmpty(v any) []byte {
	if v == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return []byte("{}")
	}
	return b
}

func auditEnvelopeAAD(tenantID, jcsSHA256 string) []byte {
	return []byte("openmsp.audit.envelope.v1|" + tenantID + "|" + jcsSHA256)
}

func subjectProfileAAD(tenantID, subjectID string) []byte {
	return []byte("openmsp.subject.profile.v2|" + tenantID + "|" + subjectID)
}

func legacySubjectProfileAAD(tenantID, subjectID string) []byte {
	return []byte("openmsp.subject.profile.v1|" + tenantID + "|" + subjectID)
}

// preparePreSealedAudit canonicalizes RFC-8785 JCS and encrypts the forensic payload
// under `tenant-kek-<tenantID>` BEFORE opening a Postgres transaction so zero DB locks
// are held during payload encryption.
func (s *Store) preparePreSealedAudit(ctx context.Context, in *AuditAppendInput) (*preSealedAuditEnvelope, error) {
	if in == nil {
		return nil, nil
	}
	canonicalBytes, jcsSHA, err := audit.CanonicalizeJCS(in.ForensicPayload)
	if err != nil {
		return nil, fmt.Errorf("canonicalize audit JCS: %w", err)
	}
	actorID := strings.TrimSpace(in.ActorPseudonymID)
	if !id.IsUUID(actorID) {
		actorID = id.CanonicalOrV5("actor", actorID)
	}
	cleanIn := *in
	cleanIn.ActorPseudonymID = actorID
	sqlActorKind := ToSQLAuditActorKind(in.ActorKind)

	var envBytes []byte
	ct, sealErr := s.KMS.SealTenantEnvelope(ctx, in.TenantID, canonicalBytes, auditEnvelopeAAD(in.TenantID, jcsSHA))
	if sealErr != nil {
		if errors.Is(sealErr, kms.ErrKeyShredded) {
			// Allows terminal `tenant.shredded` audit seals to be recorded and signed by
			// `openmsp-audit-root` immediately after `tenant-kek-<id>` is destroyed.
			envBytes, _ = json.Marshal(map[string]any{"shredded": true, "jcs_sha256": jcsSHA})
		} else {
			return nil, fmt.Errorf("encrypt audit forensic envelope via KMS: %w", sealErr)
		}
	} else {
		envBytes, _ = json.Marshal(map[string]string{"ciphertext": ct})
	}

	return &preSealedAuditEnvelope{
		in:           cleanIn,
		sqlActorKind: sqlActorKind,
		jcsSHA:       jcsSHA,
		envelopeJSON: string(envBytes),
	}, nil
}

// commitChainBoundAuditTx locks ONLY this tenant's `audit_ledger_heads` row (`FOR UPDATE`),
// computes the 13-field chained `entry_hash` in PL/pgSQL (`app.reserve_audit_chain_slot`),
// signs `entry_hash` via OpenBao Transit (`openmsp-audit-root`) under a strict 1.5s timeout,
// and inserts the immutable `audit_ledger` row (without `RETURNING`, so `client_requester` and
// `client_approver` can append audit seals without holding `SELECT` access on `audit_ledger`).
func (s *Store) commitChainBoundAuditTx(ctx context.Context, tx pgx.Tx, pre *preSealedAuditEnvelope) (audit.Entry, error) {
	if pre == nil {
		return audit.Entry{}, nil
	}
	var e audit.Entry
	e.TenantID = pre.in.TenantID
	e.ActorPseudonymID = pre.in.ActorPseudonymID
	e.ActorKind = pre.sqlActorKind
	e.Action = pre.in.Action
	e.TargetURI = pre.in.TargetURI
	e.SpiceDBZedToken = pre.in.SpiceDBZedToken
	e.OPADecisionID = pre.in.OPADecisionID
	e.TraceID = pre.in.TraceID
	e.JCSPayloadSHA256 = pre.jcsSHA
	e.TenantKEKForensicEnvelope = pre.envelopeJSON

	err := tx.QueryRow(ctx, `
		SELECT out_seq, out_prev_hash, out_occurred_epoch_us, out_stored_sha256, out_entry_hash
		  FROM app.reserve_audit_chain_slot(
		      $1::UUID, $2::UUID, $3, $4, $5, $6, $7, $8, $9, $10::JSONB
		  )
	`,
		e.TenantID, e.ActorPseudonymID, e.ActorKind, e.Action, e.TargetURI,
		e.SpiceDBZedToken, e.OPADecisionID, e.TraceID, e.JCSPayloadSHA256,
		[]byte(pre.envelopeJSON),
	).Scan(&e.TenantSeq, &e.PrevHash, &e.OccurredEpochUS, &e.StoredPayloadSHA256, &e.EntryHash)
	if err != nil {
		return audit.Entry{}, fmt.Errorf("reserve audit chain slot: %w", err)
	}

	signCtx, cancel := context.WithTimeout(ctx, AuditSignTimeout)
	defer cancel()
	sig, err := s.KMS.SignAuditFrame(signCtx, audit.FormatChainHMACFrame(e.EntryHash))
	if err != nil {
		return audit.Entry{}, fmt.Errorf("sign chained audit entry_hash via KMS: %w", err)
	}
	e.OpenBaoTransitHMAC = sig

	_, err = tx.Exec(ctx, `
		INSERT INTO public.audit_ledger (
			tenant_id, tenant_seq, actor_pseudonym_id, actor_kind, action, target_uri,
			spicedb_zed_token, opa_decision_id, trace_id, jcs_payload_sha256,
			stored_payload_sha256, tenant_kek_forensic_envelope, openbao_transit_hmac,
			occurred_epoch_us, prev_hash, entry_hash
		) VALUES (
			$1::UUID, $2, $3::UUID, $4, $5, $6,
			$7, $8, $9, $10,
			$11, $12::JSONB, $13,
			$14, $15, $16
		)
	`,
		e.TenantID, e.TenantSeq, e.ActorPseudonymID, e.ActorKind, e.Action, e.TargetURI,
		e.SpiceDBZedToken, e.OPADecisionID, e.TraceID, e.JCSPayloadSHA256,
		e.StoredPayloadSHA256, []byte(pre.envelopeJSON), e.OpenBaoTransitHMAC,
		e.OccurredEpochUS, e.PrevHash, e.EntryHash,
	)
	if err != nil {
		return audit.Entry{}, fmt.Errorf("insert sealed audit_ledger row: %w", err)
	}
	return e, nil
}

func (s *Store) GetStoreEpochID(ctx context.Context) (string, error) {
	var epoch string
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT store_epoch_id::TEXT FROM public.store_metadata WHERE singleton_key = true`).Scan(&epoch)
	})
	return epoch, err
}

func (s *Store) SetStoreEpochID(ctx context.Context, sess SessionContext, epochID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.store_metadata SET store_epoch_id = $1::UUID, updated_at = now() WHERE singleton_key = true`, epochID)
		return err
	})
}

// FetchWALRelayEventPayload resolves a TOASTed `tokenized_payload` column when PostgreSQL
// `pgoutput` emits `TupleDataTypeToast` (`'u'`) on large JSONB payloads.
func (s *Store) FetchWALRelayEventPayload(ctx context.Context, eventID string, createdAt time.Time) ([]byte, error) {
	var raw []byte
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		if !createdAt.IsZero() {
			err := tx.QueryRow(ctx, `
				SELECT tokenized_payload
				  FROM public.wal_relay_events
				 WHERE event_id = $1::UUID AND created_at = $2
			`, eventID, createdAt).Scan(&raw)
			if err == nil {
				return nil
			}
		}
		return tx.QueryRow(ctx, `
			SELECT tokenized_payload
			  FROM public.wal_relay_events
			 WHERE event_id = $1::UUID
			 ORDER BY created_at DESC
			 LIMIT 1
		`, eventID).Scan(&raw)
	})
	return raw, err
}

// WALRelayOutboxRow represents a committed row from `public.wal_relay_events` used during
// failover / missing-slot outbox catch-up reconciliation (`D09`).
type WALRelayOutboxRow struct {
	EventID            string
	TenantID           string
	NATSSubject        string
	Visibility         string
	PreviousVisibility string
	EntityType         string
	EntityID           string
	EntityVersion      int64
	Operation          string
	TokenizedPayload   []byte
	CEType             string
	TraceID            string
	CreatedAt          time.Time
}

// ListWALRelayEventsSince reads committed `wal_relay_events` rows at or after `since` in
// deterministic `(created_at ASC, event_id ASC)` order under `system_projector` scope so
// WALRelay failover/slot-recreation never strands committed outbox events (`D09`).
func (s *Store) ListWALRelayEventsSince(ctx context.Context, since time.Time, limit int) ([]WALRelayOutboxRow, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	var out []WALRelayOutboxRow
	err := s.WithTxOptions(ctx, SessionContext{ScopeMode: "system_projector"}, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT event_id::TEXT,
			       tenant_id::TEXT,
			       nats_subject,
			       visibility::TEXT,
			       COALESCE(previous_visibility::TEXT, ''),
			       entity_type,
			       entity_id,
			       entity_version,
			       operation,
			       tokenized_payload,
			       ce_type,
			       COALESCE(trace_id, ''),
			       created_at
			  FROM public.wal_relay_events
			 WHERE ($1::TIMESTAMPTZ IS NULL OR created_at >= $1::TIMESTAMPTZ)
			 ORDER BY created_at ASC, event_id ASC
			 LIMIT $2
		`, nullableTime(since), limit)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var r WALRelayOutboxRow
			if sErr := rows.Scan(
				&r.EventID,
				&r.TenantID,
				&r.NATSSubject,
				&r.Visibility,
				&r.PreviousVisibility,
				&r.EntityType,
				&r.EntityID,
				&r.EntityVersion,
				&r.Operation,
				&r.TokenizedPayload,
				&r.CEType,
				&r.TraceID,
				&r.CreatedAt,
			); sErr != nil {
				return sErr
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// =============================================================================
// Providers, Tenants, SubUnits, Teams, PartyRoles & Subject Vault
// =============================================================================

func (s *Store) GetRootProvider(ctx context.Context) (*v1.Provider, error) {
	sess := SessionContext{ScopeMode: "system_projector"}
	var prov v1.Provider
	var createdAt, updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, slug, display_name, COALESCE(zitadel_instance_id, ''),
			       COALESCE(root_infra_tenant_id::TEXT, ''),
			       COALESCE(oidc_web_client_id, ''), COALESCE(zitadel_project_id, ''),
			       created_at, updated_at
			  FROM public.providers
			 ORDER BY created_at ASC
			 LIMIT 1
		`).Scan(
			&prov.Id, &prov.Slug, &prov.DisplayName, &prov.ZitadelInstanceId,
			&prov.RootInfraTenantId, &prov.OidcWebClientId, &prov.ZitadelProjectId,
			&createdAt, &updatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	prov.CreatedAt = timestamppb.New(createdAt)
	prov.UpdatedAt = timestamppb.New(updatedAt)
	return &prov, nil
}

func (s *Store) UpdateProvider(ctx context.Context, sess SessionContext, providerID, displayName, rootInfraTenantID string) (*v1.Provider, error) {
	var prov v1.Provider
	var createdAt, updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE public.providers
			   SET display_name = CASE WHEN $2 <> '' THEN $2 ELSE display_name END,
			       root_infra_tenant_id = COALESCE($3::UUID, root_infra_tenant_id),
			       updated_at = now()
			 WHERE id = $1::UUID
			 RETURNING id::TEXT, slug, display_name, COALESCE(zitadel_instance_id, ''),
			           COALESCE(root_infra_tenant_id::TEXT, ''),
			           COALESCE(oidc_web_client_id, ''), COALESCE(zitadel_project_id, ''),
			           created_at, updated_at
		`, providerID, strings.TrimSpace(displayName), nullableUUID(rootInfraTenantID)).Scan(
			&prov.Id, &prov.Slug, &prov.DisplayName, &prov.ZitadelInstanceId,
			&prov.RootInfraTenantId, &prov.OidcWebClientId, &prov.ZitadelProjectId,
			&createdAt, &updatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	prov.CreatedAt = timestamppb.New(createdAt)
	prov.UpdatedAt = timestamppb.New(updatedAt)
	return &prov, nil
}

func (s *Store) UpsertProviderAndRootTenant(ctx context.Context, sess SessionContext, prov *v1.Provider, rootTenant *v1.Tenant) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.providers (
				id, slug, display_name, zitadel_instance_id, root_infra_tenant_id,
				oidc_web_client_id, zitadel_project_id
			)
			VALUES ($1::UUID, $2, $3, $4, $5::UUID, $6, $7)
			ON CONFLICT (id) DO UPDATE
			   SET display_name = EXCLUDED.display_name,
			       zitadel_instance_id = COALESCE(EXCLUDED.zitadel_instance_id, public.providers.zitadel_instance_id),
			       oidc_web_client_id = COALESCE(EXCLUDED.oidc_web_client_id, public.providers.oidc_web_client_id),
			       zitadel_project_id = COALESCE(EXCLUDED.zitadel_project_id, public.providers.zitadel_project_id),
			       updated_at = now()
		`,
			prov.Id, prov.Slug, prov.DisplayName, nullableString(prov.ZitadelInstanceId), nullableUUID(prov.RootInfraTenantId),
			nullableString(prov.OidcWebClientId), nullableString(prov.ZitadelProjectId),
		); err != nil {
			return fmt.Errorf("upsert provider: %w", err)
		}
		if rootTenant != nil {
			if err := upsertTenantTx(ctx, tx, rootTenant); err != nil {
				return err
			}
		}
		return nil
	})
}

// EnsureProviderAndRootTenantIfMissing performs a strictly non-destructive first-install insert
// for the provider and root infra tenant (`D05`). Existing operator-edited provider display names,
// tenant governance policies, status, white-label settings, and versions are NEVER overwritten;
// only blank Zitadel/OIDC client IDs on an existing provider row are backfilled when provided.
func (s *Store) EnsureProviderAndRootTenantIfMissing(ctx context.Context, sess SessionContext, prov *v1.Provider, rootTenant *v1.Tenant) error {
	return s.BootstrapProvider(ctx, sess, prov, rootTenant, nil)
}

// BootstrapProvider applies the initial provider relationships while the root
// policy is locked. The callback must be idempotent in case the commit fails.
// A failed first write leaves the initial administrator eligible for retry.
func (s *Store) BootstrapProvider(ctx context.Context, sess SessionContext, prov *v1.Provider, rootTenant *v1.Tenant, reconcile func(newProvider, allowGlobal bool) error) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		created, err := tx.Exec(ctx, `
			INSERT INTO public.providers (
				id, slug, display_name, zitadel_instance_id, root_infra_tenant_id,
				oidc_web_client_id, zitadel_project_id
			)
			VALUES ($1::UUID, $2, $3, $4, $5::UUID, $6, $7)
			ON CONFLICT DO NOTHING
		`,
			prov.Id, prov.Slug, prov.DisplayName, nullableString(prov.ZitadelInstanceId), nullableUUID(prov.RootInfraTenantId),
			nullableString(prov.OidcWebClientId), nullableString(prov.ZitadelProjectId),
		)
		if err != nil {
			return fmt.Errorf("ensure provider: %w", err)
		}
		if strings.TrimSpace(prov.OidcWebClientId) != "" || strings.TrimSpace(prov.ZitadelProjectId) != "" {
			if _, err := tx.Exec(ctx, `
				UPDATE public.providers
				   SET zitadel_instance_id = CASE WHEN COALESCE(zitadel_instance_id, '') = '' AND $2::TEXT IS NOT NULL THEN $2::TEXT ELSE zitadel_instance_id END,
				       oidc_web_client_id  = CASE WHEN COALESCE(oidc_web_client_id, '') = ''  AND $3::TEXT IS NOT NULL THEN $3::TEXT ELSE oidc_web_client_id END,
				       zitadel_project_id  = CASE WHEN COALESCE(zitadel_project_id, '') = ''  AND $4::TEXT IS NOT NULL THEN $4::TEXT ELSE zitadel_project_id END
				 WHERE id = $1::UUID
				   AND (
				       (COALESCE(oidc_web_client_id, '') = '' AND $3::TEXT IS NOT NULL)
				       OR (COALESCE(zitadel_project_id, '') = '' AND $4::TEXT IS NOT NULL)
				   )
			`, prov.Id, nullableString(prov.ZitadelInstanceId), nullableString(prov.OidcWebClientId), nullableString(prov.ZitadelProjectId)); err != nil {
				return fmt.Errorf("backfill provider oidc ids: %w", err)
			}
		}
		if rootTenant != nil {
			if err := insertTenantIfMissingTx(ctx, tx, rootTenant); err != nil {
				return err
			}
			if reconcile != nil {
				var permitted bool
				// Serialize with governance edits and reject a mismatched provider/root pair.
				err := tx.QueryRow(ctx, `
					SELECT t.status = 'active' AND NOT COALESCE((t.autonomy_governance->>'require_jit_for_msp')::boolean, false)
					  FROM public.providers p JOIN public.tenants t ON p.root_infra_tenant_id = t.id AND p.id = t.provider_id
					 WHERE p.id = $1 AND t.id = $2 AND t.is_provider_root_infra
					   FOR UPDATE OF t`, prov.Id, rootTenant.Id).Scan(&permitted)
				if err != nil {
					return fmt.Errorf("read root tenant governance: %w", err)
				}
				return reconcile(created.RowsAffected() == 1, permitted)
			}
		}
		return nil
	})
}

func insertTenantIfMissingTx(ctx context.Context, tx pgx.Tx, t *v1.Tenant) error {
	kekName := "tenant-kek-" + t.Id
	statusSQL := ToSQLTenantStatus(t.Status)
	if statusSQL == "shredded" {
		statusSQL = "active"
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO public.tenants (
			id, provider_id, slug, display_name, is_provider_root_infra, status,
			zitadel_org_id, openbao_transit_kek_name, default_autonomy_tier,
			llm_routing_policy, autonomy_governance, white_label_config, version
		) VALUES (
			$1::UUID, $2::UUID, $3, $4, $5, $6,
			$7, $8, $9::autonomy_tier,
			$10::JSONB, $11::JSONB, $12::JSONB, $13
		)
		ON CONFLICT DO NOTHING
	`,
		t.Id,
		t.ProviderId,
		t.Slug,
		t.DisplayName,
		t.IsProviderRootInfra,
		statusSQL,
		nullableString(t.ZitadelOrgId),
		kekName,
		ToSQLAutonomyTier(t.DefaultAutonomyTier),
		marshalJSONOrEmpty(t.LlmRoutingPolicy),
		marshalJSONOrEmpty(t.AutonomyGovernance),
		marshalJSONOrEmpty(t.WhiteLabelConfig),
		max(int64(1), t.Version),
	)
	if err != nil {
		return fmt.Errorf("ensure tenant %s: %w", t.Slug, err)
	}
	return nil
}

// EnsureTenantIfMissing ensures the tenant KEK exists and inserts the tenant row using
// `ON CONFLICT DO NOTHING` so repeated bootstrap/demo runs never clobber operator edits (`D05`).
func (s *Store) EnsureTenantIfMissing(ctx context.Context, sess SessionContext, t *v1.Tenant) error {
	if err := s.KMS.EnsureTenantKEK(ctx, t.Id); err != nil {
		return fmt.Errorf("ensure tenant KEK: %w", err)
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return insertTenantIfMissingTx(ctx, tx, t)
	})
}

// HasExistingWorkItems returns true if `public.work_items` already contains any rows,
// allowing bootstrap to guard against seeding demo tickets onto a populated database (`D05`).
func (s *Store) HasExistingWorkItems(ctx context.Context, sess SessionContext) (bool, error) {
	if strings.TrimSpace(sess.ScopeMode) == "" {
		sess.ScopeMode = "system_projector"
	}
	var exists bool
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.work_items LIMIT 1)`).Scan(&exists)
	})
	return exists, err
}

func upsertTenantTx(ctx context.Context, tx pgx.Tx, t *v1.Tenant) error {
	kekName := "tenant-kek-" + t.Id
	statusSQL := ToSQLTenantStatus(t.Status)
	if statusSQL == "shredded" {
		statusSQL = "active"
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO public.tenants (
			id, provider_id, slug, display_name, is_provider_root_infra, status,
			zitadel_org_id, openbao_transit_kek_name, default_autonomy_tier,
			llm_routing_policy, autonomy_governance, white_label_config, version
		) VALUES (
			$1::UUID, $2::UUID, $3, $4, $5, $6,
			$7, $8, $9::autonomy_tier,
			$10::JSONB, $11::JSONB, $12::JSONB, $13
		)
		ON CONFLICT (id) DO UPDATE
		   SET display_name = EXCLUDED.display_name,
		       status = EXCLUDED.status,
		       zitadel_org_id = COALESCE(EXCLUDED.zitadel_org_id, public.tenants.zitadel_org_id),
		       default_autonomy_tier = EXCLUDED.default_autonomy_tier,
		       llm_routing_policy = EXCLUDED.llm_routing_policy,
		       autonomy_governance = EXCLUDED.autonomy_governance,
		       white_label_config = EXCLUDED.white_label_config,
		       version = EXCLUDED.version,
		       updated_at = now()
	`,
		t.Id,
		t.ProviderId,
		t.Slug,
		t.DisplayName,
		t.IsProviderRootInfra,
		statusSQL,
		nullableString(t.ZitadelOrgId),
		kekName,
		ToSQLAutonomyTier(t.DefaultAutonomyTier),
		marshalJSONOrEmpty(t.LlmRoutingPolicy),
		marshalJSONOrEmpty(t.AutonomyGovernance),
		marshalJSONOrEmpty(t.WhiteLabelConfig),
		max(int64(1), t.Version),
	)
	if err != nil {
		return fmt.Errorf("upsert tenant %s: %w", t.Slug, err)
	}
	return nil
}

func (s *Store) UpsertTenant(ctx context.Context, sess SessionContext, t *v1.Tenant) error {
	if err := s.KMS.EnsureTenantKEK(ctx, t.Id); err != nil {
		return fmt.Errorf("ensure tenant KEK: %w", err)
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return upsertTenantTx(ctx, tx, t)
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
	t.DefaultAutonomyTier = FromSQLAutonomyTier(tierStr)
	t.LlmRoutingPolicy = &v1.LlmRoutingPolicy{}
	_ = json.Unmarshal(llmRaw, t.LlmRoutingPolicy)
	t.AutonomyGovernance = &v1.AutonomyGovernancePolicy{}
	_ = json.Unmarshal(govRaw, t.AutonomyGovernance)
	t.WhiteLabelConfig = &v1.WhiteLabelConfig{}
	_ = json.Unmarshal(wlRaw, t.WhiteLabelConfig)
	t.CreatedAt = timestamppb.New(createdAt)
	t.UpdatedAt = timestamppb.New(updatedAt)
	return &t, nil
}

func (s *Store) GetTenant(ctx context.Context, sess SessionContext, tenantID string) (*v1.Tenant, error) {
	return s.GetTenantByIDOrSlug(ctx, sess, tenantID)
}

func (s *Store) GetTenantByIDOrSlug(ctx context.Context, sess SessionContext, idOrSlug string) (*v1.Tenant, error) {
	trimmed := strings.TrimSpace(idOrSlug)
	if trimmed == "" {
		return nil, pgx.ErrNoRows
	}
	var out *v1.Tenant
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var row pgx.Row
		if id.IsUUID(trimmed) {
			row = tx.QueryRow(ctx, `
				SELECT id::TEXT, provider_id::TEXT, slug, display_name, is_provider_root_infra,
				       status, COALESCE(zitadel_org_id, ''), openbao_transit_kek_name,
				       default_autonomy_tier::TEXT, llm_routing_policy, autonomy_governance,
				       white_label_config, version, created_at, updated_at
				  FROM public.tenants
				 WHERE id = $1::UUID
			`, trimmed)
		} else {
			row = tx.QueryRow(ctx, `
				SELECT id::TEXT, provider_id::TEXT, slug, display_name, is_provider_root_infra,
				       status, COALESCE(zitadel_org_id, ''), openbao_transit_kek_name,
				       default_autonomy_tier::TEXT, llm_routing_policy, autonomy_governance,
				       white_label_config, version, created_at, updated_at
				  FROM public.tenants
				 WHERE lower(slug) = lower($1)
				 LIMIT 1
			`, trimmed)
		}
		var sErr error
		out, sErr = scanTenantRow(row.Scan)
		return sErr
	})
	return out, err
}

func (s *Store) ListTenants(ctx context.Context, sess SessionContext) ([]*v1.Tenant, error) {
	var out []*v1.Tenant
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, provider_id::TEXT, slug, display_name, is_provider_root_infra,
			       status, COALESCE(zitadel_org_id, ''), openbao_transit_kek_name,
			       default_autonomy_tier::TEXT, llm_routing_policy, autonomy_governance,
			       white_label_config, version, created_at, updated_at
			  FROM public.tenants
			 WHERE status <> 'shredded'
			 ORDER BY is_provider_root_infra ASC, display_name ASC
		`)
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

// ShredTenant enforces DB authorization & `NOT is_provider_root_infra` FIRST (`status = 'offboarding'`)
// BEFORE destroying `tenant-kek-<tenantID>` in OpenBao Transit, then finalizes `'shredded'`,
// disables connectors/webhooks, cancels pending edge tasks/approvals, and emits a WAL tombstone!
func (s *Store) ShredTenant(ctx context.Context, sess SessionContext, tenantID string) error {
	// Phase 1: DB authorization & non-root-infra fence BEFORE touching OpenBao Transit!
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var isRoot bool
		var status string
		if err := tx.QueryRow(ctx, `
			SELECT is_provider_root_infra, status
			  FROM public.tenants
			 WHERE id = $1::UUID
			   FOR UPDATE
		`, tenantID).Scan(&isRoot, &status); err != nil {
			return err
		}
		if isRoot {
			return errors.New("provider root_infra tenant cannot be offboarded or shredded")
		}
		if status == "shredded" {
			return nil
		}
		tag, err := tx.Exec(ctx, `
			UPDATE public.tenants
			   SET status = 'offboarding',
			       updated_at = now()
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
	if err != nil {
		return err
	}

	// Phase 2: Permanently destroy `tenant-kek-<tenantID>` in OpenBao Transit
	if err := s.KMS.ShredTenantKEK(ctx, tenantID); err != nil {
		return fmt.Errorf("shred OpenBao tenant KEK: %w", err)
	}

	// Phase 3: Wipe subject wrappers, disable connectors/webhooks, cancel tasks, and mark terminal `'shredded'`
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE public.subject_encryption_keys
			   SET external_idp_subject = NULL,
			       email_hmac_sha256 = NULL,
			       wrapped_dek_ciphertext = NULL,
			       encrypted_profile_jwe = NULL,
			       key_state = 'shredded',
			       shredded_at = now()
			 WHERE tenant_id = $1::UUID
		`, tenantID); err != nil {
			return err
		}
		_, _ = tx.Exec(ctx, `UPDATE public.connector_bindings SET enabled = false, updated_at = now() WHERE tenant_id = $1::UUID`, tenantID)
		_, _ = tx.Exec(ctx, `UPDATE public.tmf_hub_subscriptions SET active = false WHERE tenant_id = $1::UUID`, tenantID)
		_, _ = tx.Exec(ctx, `UPDATE public.edge_tasks SET status = 'cancelled', completed_at = now() WHERE tenant_id = $1::UUID AND status IN ('queued', 'leased')`, tenantID)
		_, _ = tx.Exec(ctx, `UPDATE public.approval_requests SET status = 'expired', resolved_at = now() WHERE tenant_id = $1::UUID AND status = 'pending'`, tenantID)

		if _, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
			TenantID:      tenantID,
			NATSSubject:   fmt.Sprintf("openmsp.%s.control", tenantID),
			Visibility:    v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			EntityType:    "tenant_scope",
			EntityID:      "*",
			EntityVersion: 1,
			Operation:     "delete",
			PayloadJSON:   []byte(`{"reason":"tenant_shredded","collections":["WORK_ITEMS","ALARMS","APPROVALS"]}`),
			CEType:        "io.openmsp.v1.scope.tombstoned",
		}); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `
			UPDATE public.tenants
			   SET status = 'shredded',
			       updated_at = now()
			 WHERE id = $1::UUID
		`, tenantID)
		return err
	})
}

func (s *Store) UpsertSubUnit(ctx context.Context, sess SessionContext, su *v1.SubUnit) (*v1.SubUnit, error) {
	if su.Id == "" || !id.IsUUID(su.Id) {
		su.Id = id.NewV7()
	}
	kind := strings.TrimSpace(su.UnitKind)
	if kind == "" {
		kind = "department"
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.sub_units (id, tenant_id, slug, name, unit_kind)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5)
			ON CONFLICT (tenant_id, slug) DO UPDATE
			   SET name = EXCLUDED.name,
			       unit_kind = EXCLUDED.unit_kind
			RETURNING id::TEXT, created_at
		`, su.Id, su.TenantId, su.Slug, su.Name, kind).Scan(&su.Id, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	su.UnitKind = kind
	su.CreatedAt = timestamppb.New(createdAt)
	return su, nil
}

func (s *Store) ListSubUnits(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.SubUnit, error) {
	var out []*v1.SubUnit
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, slug, name, unit_kind, created_at
			  FROM public.sub_units
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY slug ASC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var su v1.SubUnit
			var createdAt time.Time
			if err := rows.Scan(&su.Id, &su.TenantId, &su.Slug, &su.Name, &su.UnitKind, &createdAt); err != nil {
				return err
			}
			su.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &su)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteSubUnit(ctx context.Context, sess SessionContext, tenantID, subUnitID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.sub_units WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, subUnitID)
		return err
	})
}

func (s *Store) UpsertTeam(ctx context.Context, sess SessionContext, tm *v1.Team) error {
	if tm.Id == "" || !id.IsUUID(tm.Id) {
		tm.Id = id.NewV7()
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.teams (id, tenant_id, slug, display_name, paging_webhook, paging_webhook_secret_ref_uri)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, slug) DO UPDATE
			   SET display_name = EXCLUDED.display_name,
			       paging_webhook = EXCLUDED.paging_webhook,
			       paging_webhook_secret_ref_uri = EXCLUDED.paging_webhook_secret_ref_uri
			RETURNING id::TEXT, created_at
		`,
			tm.Id,
			tm.TenantId,
			tm.Slug,
			tm.DisplayName,
			nullableString(tm.PagingWebhook),
			nullableString(tm.PagingWebhookSecretRefUri),
		).Scan(&tm.Id, &createdAt)
	})
	if err == nil {
		tm.CreatedAt = timestamppb.New(createdAt)
	}
	return err
}

// UpsertTeamForSCIMGroup creates or renames a SCIM-managed Team keyed strictly by `(tenant_id, id)`,
// appending a deterministic suffix if `slug` is already owned by another Team in `tenant_id` and
// preserving any configured `paging_webhook` / `paging_webhook_secret_ref_uri` (`M5-P2-01`).
func (s *Store) UpsertTeamForSCIMGroup(ctx context.Context, sess SessionContext, tm *v1.Team) error {
	if tm.Id == "" || !id.IsUUID(tm.Id) {
		tm.Id = id.NewV7()
	}
	baseSlug := strings.TrimSpace(tm.Slug)
	shortID := strings.ReplaceAll(strings.ToLower(tm.Id), "-", "")
	if len(shortID) > 6 {
		shortID = shortID[:6]
	}
	fallbackSlug := baseSlug + "-" + shortID
	if len(fallbackSlug) > 63 {
		fallbackSlug = strings.Trim(baseSlug[:min(len(baseSlug), 56)], "-") + "-" + shortID
	}
	var resolvedSlug string
	var webhook, secretRef string
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var slugTaken bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM public.teams
				 WHERE tenant_id = $1::UUID AND slug = $2 AND id <> $3::UUID
			)
		`, tm.TenantId, baseSlug, tm.Id).Scan(&slugTaken); err != nil {
			return err
		}
		effSlug := baseSlug
		if slugTaken {
			effSlug = fallbackSlug
		}
		return tx.QueryRow(ctx, `
			INSERT INTO public.teams (id, tenant_id, slug, display_name)
			VALUES ($1::UUID, $2::UUID, $3, $4)
			ON CONFLICT (tenant_id, id) DO UPDATE
			   SET slug = EXCLUDED.slug,
			       display_name = EXCLUDED.display_name
			RETURNING slug, COALESCE(paging_webhook, ''), COALESCE(paging_webhook_secret_ref_uri, ''), created_at
		`, tm.Id, tm.TenantId, effSlug, tm.DisplayName).Scan(&resolvedSlug, &webhook, &secretRef, &createdAt)
	})
	if err == nil {
		tm.Slug = resolvedSlug
		tm.PagingWebhook = webhook
		tm.PagingWebhookSecretRefUri = secretRef
		tm.CreatedAt = timestamppb.New(createdAt)
	}
	return err
}

func (s *Store) ListTeams(ctx context.Context, sess SessionContext) ([]*v1.Team, error) {
	return s.ListTeamsByTenant(ctx, sess, "")
}

func (s *Store) ListTeamsByTenant(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.Team, error) {
	var out []*v1.Team
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, slug, display_name,
			       COALESCE(paging_webhook, ''), COALESCE(paging_webhook_secret_ref_uri, ''), created_at
			  FROM public.teams
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY slug ASC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tm v1.Team
			var createdAt time.Time
			if err := rows.Scan(
				&tm.Id, &tm.TenantId, &tm.Slug, &tm.DisplayName,
				&tm.PagingWebhook, &tm.PagingWebhookSecretRefUri, &createdAt,
			); err != nil {
				return err
			}
			tm.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &tm)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteTeam(ctx context.Context, sess SessionContext, tenantID, teamID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.teams WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, teamID)
		return err
	})
}

func (s *Store) UpsertPartyRole(ctx context.Context, sess SessionContext, pr *v1.PartyRole) (*v1.PartyRole, error) {
	if pr.Id == "" || !id.IsUUID(pr.Id) {
		pr.Id = id.NewV7()
	}
	if !id.IsUUID(pr.EngagedSubjectId) {
		pr.EngagedSubjectId = id.CanonicalOrV5("actor", pr.EngagedSubjectId)
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// Ensure pseudonymous subject anchor exists so `party_roles` FK succeeds cleanly!
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.subject_encryption_keys (tenant_id, subject_pseudonym_id, key_state)
			VALUES ($1::UUID, $2::UUID, 'active')
			ON CONFLICT (tenant_id, subject_pseudonym_id) DO NOTHING
		`, pr.TenantId, pr.EngagedSubjectId); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			INSERT INTO public.party_roles (id, tenant_id, role_name, engaged_subject_id, spicedb_relation, status)
			VALUES ($1::UUID, $2::UUID, $3, $4::UUID, $5, 'approved')
			ON CONFLICT (id) DO UPDATE
			   SET role_name = EXCLUDED.role_name,
			       spicedb_relation = EXCLUDED.spicedb_relation,
			       status = 'approved'
			RETURNING id::TEXT, status, created_at
		`, pr.Id, pr.TenantId, pr.RoleName, pr.EngagedSubjectId, pr.SpicedbRelation).Scan(&pr.Id, &pr.Status, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	pr.CreatedAt = timestamppb.New(createdAt)
	return pr, nil
}

func (s *Store) ListPartyRoles(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.PartyRole, error) {
	var out []*v1.PartyRole
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, role_name, engaged_subject_id::TEXT, spicedb_relation, status, created_at
			  FROM public.party_roles
			 WHERE tenant_id = $1::UUID
			 ORDER BY created_at ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pr v1.PartyRole
			var createdAt time.Time
			if err := rows.Scan(&pr.Id, &pr.TenantId, &pr.RoleName, &pr.EngagedSubjectId, &pr.SpicedbRelation, &pr.Status, &createdAt); err != nil {
				return err
			}
			pr.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &pr)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) RevokePartyRole(ctx context.Context, sess SessionContext, tenantID, partyRoleID string) (*v1.PartyRole, error) {
	var pr v1.PartyRole
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE public.party_roles
			   SET status = 'revoked'
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING id::TEXT, tenant_id::TEXT, role_name, engaged_subject_id::TEXT, spicedb_relation, status, created_at
		`, tenantID, partyRoleID).Scan(&pr.Id, &pr.TenantId, &pr.RoleName, &pr.EngagedSubjectId, &pr.SpicedbRelation, &pr.Status, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	pr.CreatedAt = timestamppb.New(createdAt)
	return &pr, nil
}

// RegisterSubject preserves any existing active Subject DEK on upsert (so previously
// tokenized `{{pii:<pseudonym>:...}}` envelopes stay decryptable) and encrypts
// `encrypted_profile_jwe` under the **Subject DEK** (`subdek:v1:...`), ensuring GDPR
// Art. 17 subject erasure shreds personal profiles without touching the Tenant KEK!
func (s *Store) RegisterSubject(ctx context.Context, sess SessionContext, tenantID, subjectID, externalSub, emailHMAC, displayName, email string, erasureHoldUntil *time.Time) (*v1.ResolvedSubject, error) {
	return s.RegisterSubjectWithFlags(ctx, sess, tenantID, subjectID, externalSub, emailHMAC, displayName, email, false, erasureHoldUntil)
}

func (s *Store) RegisterSubjectWithFlags(ctx context.Context, sess SessionContext, tenantID, subjectID, externalSub, emailHMAC, displayName, email string, isExternalGuest bool, erasureHoldUntil *time.Time) (*v1.ResolvedSubject, error) {
	var existingID, existingWrapped, existingState string
	cleanSubjectUUID := ""
	if subjectID != "" && id.IsUUID(subjectID) {
		cleanSubjectUUID = strings.TrimSpace(subjectID)
	}
	cleanExtSub := strings.TrimSpace(externalSub)
	cleanEmailHMAC := strings.TrimSpace(emailHMAC)
	_ = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if cleanSubjectUUID == "" && cleanExtSub == "" && cleanEmailHMAC == "" {
			return nil
		}
		return tx.QueryRow(ctx, `
			SELECT subject_pseudonym_id::TEXT, COALESCE(wrapped_dek_ciphertext, ''), key_state
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID
			   AND (
			       ($2::TEXT <> '' AND subject_pseudonym_id = NULLIF($2::TEXT, '')::UUID)
			       OR ($3::TEXT <> '' AND external_idp_subject = $3::TEXT)
			       OR ($4::TEXT <> '' AND email_hmac_sha256 = $4::TEXT)
			   )
			 ORDER BY
			   CASE
			       WHEN $2::TEXT <> '' AND subject_pseudonym_id = NULLIF($2::TEXT, '')::UUID THEN 0
			       WHEN $3::TEXT <> '' AND external_idp_subject = $3::TEXT THEN 1
			       ELSE 2
			   END ASC
			 LIMIT 1
		`, tenantID, cleanSubjectUUID, cleanExtSub, cleanEmailHMAC).Scan(&existingID, &existingWrapped, &existingState)
	})

	if existingID != "" {
		subjectID = existingID
	} else if subjectID == "" || !id.IsUUID(subjectID) {
		if subjectID != "" {
			subjectID = id.CanonicalOrV5("actor", subjectID)
		} else {
			subjectID = id.NewV7()
		}
	}

	var wrappedDEK string
	var dek []byte
	if existingState == "active" && existingWrapped != "" {
		unwrapped, uErr := s.KMS.UnwrapSubjectDEK(ctx, tenantID, subjectID, existingWrapped)
		if uErr == nil && len(unwrapped) == 32 {
			wrappedDEK = existingWrapped
			dek = unwrapped
		}
	}
	if len(dek) == 0 {
		var err error
		wrappedDEK, dek, err = s.KMS.GenerateSubjectDEK(ctx, tenantID, subjectID)
		if err != nil {
			return nil, err
		}
	}

	profilePlain, _ := json.Marshal(map[string]string{
		"display_name": displayName,
		"email":        email,
	})
	encProfile, err := kms.SealWithSubjectDEK(dek, profilePlain, subjectProfileAAD(tenantID, subjectID))
	if err != nil {
		return nil, err
	}

	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.subject_encryption_keys (
				tenant_id, subject_pseudonym_id, external_idp_subject, email_hmac_sha256,
				is_external_guest, erasure_hold_until, wrapped_dek_ciphertext, encrypted_profile_jwe, key_state
			) VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6, $7, $8, 'active')
			ON CONFLICT (tenant_id, subject_pseudonym_id) DO UPDATE
			   SET external_idp_subject = COALESCE(EXCLUDED.external_idp_subject, public.subject_encryption_keys.external_idp_subject),
			       email_hmac_sha256 = COALESCE(EXCLUDED.email_hmac_sha256, public.subject_encryption_keys.email_hmac_sha256),
			       is_external_guest = EXCLUDED.is_external_guest,
			       erasure_hold_until = COALESCE(EXCLUDED.erasure_hold_until, public.subject_encryption_keys.erasure_hold_until),
			       wrapped_dek_ciphertext = CASE
			           WHEN public.subject_encryption_keys.key_state = 'active' AND COALESCE(public.subject_encryption_keys.wrapped_dek_ciphertext, '') <> ''
			               THEN public.subject_encryption_keys.wrapped_dek_ciphertext
			           ELSE EXCLUDED.wrapped_dek_ciphertext
			       END,
			       encrypted_profile_jwe = EXCLUDED.encrypted_profile_jwe,
			       key_state = 'active',
			       shredded_at = NULL
		`, tenantID, subjectID, nullableString(externalSub), nullableString(emailHMAC), isExternalGuest, erasureHoldUntil, wrappedDEK, encProfile)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &v1.ResolvedSubject{
		SubjectPseudonymId: subjectID,
		DisplayName:        displayName,
		Email:              email,
		IsExternalGuest:    isExternalGuest,
	}, nil
}

// ResolveOrCreateSubjectDEKByEmail backs stateless `TokenizeInlinePII` across replicas.
func (s *Store) ResolveOrCreateSubjectDEKByEmail(ctx context.Context, sess SessionContext, tenantID, emailHMAC, email string) (string, []byte, error) {
	var subID, wrapped, keyState string
	lookupSess := sess
	if lookupSess.ScopeMode == "client_requester" || lookupSess.ScopeMode == "client_approver" {
		// Requesters cannot `SELECT` from `subject_encryption_keys`; run blind-index lookup via `system_projector` scoped strictly to `tenantID`.
		lookupSess = SessionContext{ScopeMode: "system_projector", AuthorizedTenantIDs: []string{tenantID}, WriteTenantID: tenantID}
	}
	_ = s.WithTx(ctx, lookupSess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT subject_pseudonym_id::TEXT, COALESCE(wrapped_dek_ciphertext, ''), key_state
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID AND email_hmac_sha256 = $2
		`, tenantID, emailHMAC).Scan(&subID, &wrapped, &keyState)
	})
	if subID != "" && keyState == "active" && wrapped != "" {
		dek, err := s.KMS.UnwrapSubjectDEK(ctx, tenantID, subID, wrapped)
		if err == nil {
			return subID, dek, nil
		}
	}

	newID := id.NewV7()
	newWrapped, dek, err := s.KMS.GenerateSubjectDEK(ctx, tenantID, newID)
	if err != nil {
		return "", nil, err
	}
	profilePlain, _ := json.Marshal(map[string]string{"display_name": email, "email": email})
	encProfile, err := kms.SealWithSubjectDEK(dek, profilePlain, subjectProfileAAD(tenantID, newID))
	if err != nil {
		return "", nil, err
	}
	err = s.WithTx(ctx, lookupSess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.subject_encryption_keys (
				tenant_id, subject_pseudonym_id, email_hmac_sha256, wrapped_dek_ciphertext, encrypted_profile_jwe, key_state
			) VALUES ($1::UUID, $2::UUID, $3, $4, $5, 'active')
			ON CONFLICT (tenant_id, email_hmac_sha256) DO UPDATE
			   SET email_hmac_sha256 = EXCLUDED.email_hmac_sha256
			RETURNING subject_pseudonym_id::TEXT, COALESCE(wrapped_dek_ciphertext, '')
		`, tenantID, newID, emailHMAC, newWrapped, encProfile).Scan(&subID, &wrapped)
	})
	if err != nil {
		return "", nil, err
	}
	if wrapped != newWrapped {
		dek, err = s.KMS.UnwrapSubjectDEK(ctx, tenantID, subID, wrapped)
		if err != nil {
			return "", nil, err
		}
	}
	return subID, dek, nil
}

func (s *Store) decodeResolvedSubject(ctx context.Context, tenantID, subjectID, wrapped, encProfile, keyState string, isGuest bool) (*v1.ResolvedSubject, error) {
	if keyState == "shredded" || wrapped == "" || encProfile == "" {
		return &v1.ResolvedSubject{
			SubjectPseudonymId: subjectID,
			DisplayName:        "[GDPR-ERASED-SUBJECT]",
			IsShredded:         true,
			IsExternalGuest:    isGuest,
		}, nil
	}
	dek, err := s.KMS.UnwrapSubjectDEK(ctx, tenantID, subjectID, wrapped)
	if err != nil {
		if errors.Is(err, kms.ErrKeyShredded) || errors.Is(err, kms.ErrKeyNotFound) {
			return &v1.ResolvedSubject{
				SubjectPseudonymId: subjectID,
				DisplayName:        "[CRYPTO-SHREDDED-SUBJECT]",
				IsShredded:         true,
				IsExternalGuest:    isGuest,
			}, nil
		}
		return nil, err
	}

	var pt []byte
	if strings.HasPrefix(encProfile, "subdek:v1:") {
		pt, err = kms.OpenWithSubjectDEK(dek, encProfile, subjectProfileAAD(tenantID, subjectID))
		if err != nil {
			return nil, fmt.Errorf("decrypt subject profile with Subject DEK: %w", err)
		}
	} else {
		pt, err = s.KMS.OpenTenantEnvelope(ctx, tenantID, encProfile, legacySubjectProfileAAD(tenantID, subjectID))
		if err != nil {
			if errors.Is(err, kms.ErrKeyShredded) || errors.Is(err, kms.ErrKeyNotFound) {
				return &v1.ResolvedSubject{
					SubjectPseudonymId: subjectID,
					DisplayName:        "[CRYPTO-SHREDDED-SUBJECT]",
					IsShredded:         true,
					IsExternalGuest:    isGuest,
				}, nil
			}
			return nil, err
		}
	}

	var prof struct {
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
	}
	_ = json.Unmarshal(pt, &prof)
	return &v1.ResolvedSubject{
		SubjectPseudonymId: subjectID,
		DisplayName:        prof.DisplayName,
		Email:              prof.Email,
		IsExternalGuest:    isGuest,
	}, nil
}

func (s *Store) ResolveSubject(ctx context.Context, sess SessionContext, tenantID, subjectID string) (*v1.ResolvedSubject, error) {
	var wrapped, encProfile, keyState string
	var isGuest bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(wrapped_dek_ciphertext, ''), COALESCE(encrypted_profile_jwe, ''), key_state, is_external_guest
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID AND subject_pseudonym_id = $2::UUID
		`, tenantID, subjectID).Scan(&wrapped, &encProfile, &keyState, &isGuest)
	})
	if err != nil {
		return nil, err
	}
	return s.decodeResolvedSubject(ctx, tenantID, subjectID, wrapped, encProfile, keyState, isGuest)
}

func (s *Store) ResolveSubjectByEmailHMAC(ctx context.Context, sess SessionContext, tenantID, emailHMAC string) (*v1.ResolvedSubject, error) {
	var subjectID, wrapped, encProfile, keyState string
	var isGuest bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT subject_pseudonym_id::TEXT, COALESCE(wrapped_dek_ciphertext, ''), COALESCE(encrypted_profile_jwe, ''), key_state, is_external_guest
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID AND email_hmac_sha256 = $2
		`, tenantID, emailHMAC).Scan(&subjectID, &wrapped, &encProfile, &keyState, &isGuest)
	})
	if err != nil {
		return nil, err
	}
	return s.decodeResolvedSubject(ctx, tenantID, subjectID, wrapped, encProfile, keyState, isGuest)
}

type NIS2ForensicHoldError struct {
	HoldExpiresAt time.Time
}

func (e *NIS2ForensicHoldError) Error() string {
	return fmt.Sprintf("NIS2 forensic hold active until %s", e.HoldExpiresAt.UTC().Format(time.RFC3339))
}

func (s *Store) EraseSubjectPersonalData(ctx context.Context, sess SessionContext, tenantID, subjectID string, now time.Time) error {
	s.KMS.EvictSubjectDEK(tenantID, subjectID)
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var holdUntil *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT erasure_hold_until
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID AND subject_pseudonym_id = $2::UUID
			   FOR UPDATE
		`, tenantID, subjectID).Scan(&holdUntil); err != nil {
			return err
		}
		if holdUntil != nil && now.Before(*holdUntil) {
			return &NIS2ForensicHoldError{HoldExpiresAt: *holdUntil}
		}
		_, err := tx.Exec(ctx, `
			UPDATE public.subject_encryption_keys
			   SET external_idp_subject = NULL,
			       email_hmac_sha256 = NULL,
			       wrapped_dek_ciphertext = NULL,
			       encrypted_profile_jwe = NULL,
			       key_state = 'shredded',
			       shredded_at = now()
			 WHERE tenant_id = $1::UUID AND subject_pseudonym_id = $2::UUID
		`, tenantID, subjectID)
		return err
	})
	// Evict AFTER commit as well (paired with `dekCache.evictGen` to defeat concurrent unwrap races)!
	s.KMS.EvictSubjectDEK(tenantID, subjectID)
	return err
}

// =============================================================================
// Blueprints, Layer-2 Overrides, Calendars, SLAs, Maintenance Windows & Knowledge
// =============================================================================

func lockBlueprintKeyTx(ctx context.Context, tx pgx.Tx, providerID, ownerTenantID, key string) error {
	ownerScope := strings.TrimSpace(ownerTenantID)
	if ownerScope == "" {
		ownerScope = "provider"
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('blueprint:' || $1::TEXT || ':' || $2 || ':' || $3, 0))`,
		strings.TrimSpace(providerID), ownerScope, strings.TrimSpace(key))
	if err != nil {
		return fmt.Errorf("lock blueprint key %s: %w", key, err)
	}
	return nil
}

func blueprintSQLStatus(st v1.BlueprintStatus) string {
	switch st {
	case v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT:
		return "draft"
	case v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED:
		return "deprecated"
	default:
		return "published"
	}
}

func upsertBlueprintTx(ctx context.Context, tx pgx.Tx, bp *v1.Blueprint) error {
	major := max(int32(1), bp.MajorVersion)
	minor := max(int32(0), bp.MinorVersion)
	if err := lockBlueprintKeyTx(ctx, tx, bp.ProviderId, bp.OwnerTenantId, bp.Key); err != nil {
		return err
	}

	ownerUUID := nullableUUID(bp.OwnerTenantId)

	// Check whether this exact immutable `(provider_id, owner_tenant_id, key, major_version, minor_version)`
	// revision already exists. If so, keep its existing UUID; otherwise ensure the new minor revision
	// receives a distinct UUID so prior minor rows remain immutable (`B07`, `B23`).
	var existingSameMinorID string
	sameMinorErr := tx.QueryRow(ctx, `
		SELECT id::TEXT
		  FROM public.blueprints
		 WHERE provider_id = $1::UUID
		   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
		   AND key = $3
		   AND major_version = $4
		   AND minor_version = $5
	`, bp.ProviderId, ownerUUID, bp.Key, major, minor).Scan(&existingSameMinorID)
	if sameMinorErr != nil && !errors.Is(sameMinorErr, pgx.ErrNoRows) {
		return sameMinorErr
	}

	if existingSameMinorID != "" {
		bp.Id = existingSameMinorID
	} else {
		needFreshID := bp.Id == "" || !id.IsUUID(bp.Id)
		if !needFreshID {
			var idInUse bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.blueprints WHERE id = $1::UUID)`, bp.Id).Scan(&idInUse); err != nil {
				return err
			}
			if idInUse {
				needFreshID = true
			}
		}
		if needFreshID {
			ownerTag := strings.TrimSpace(bp.OwnerTenantId)
			var seedKey string
			if minor == 0 {
				if ownerTag != "" {
					seedKey = fmt.Sprintf("blueprint:%s:%s@v%d", ownerTag, bp.Key, major)
				} else {
					seedKey = fmt.Sprintf("blueprint:%s@v%d", bp.Key, major)
				}
			} else {
				if ownerTag != "" {
					seedKey = fmt.Sprintf("blueprint:%s:%s@v%d.%d", ownerTag, bp.Key, major, minor)
				} else {
					seedKey = fmt.Sprintf("blueprint:%s@v%d.%d", bp.Key, major, minor)
				}
			}
			cand := id.DeterministicV5(seedKey)
			var candInUse bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.blueprints WHERE id = $1::UUID)`, cand).Scan(&candInUse); err != nil {
				return err
			}
			if candInUse {
				cand = id.NewV7()
			}
			bp.Id = cand
		}
	}

	// Determine whether this revision is the highest minor in `(provider_id, owner_tenant_id, key, major_version)`.
	var maxExistingMinor int32 = -1
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(minor_version), -1)
		  FROM public.blueprints
		 WHERE provider_id = $1::UUID
		   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
		   AND key = $3
		   AND major_version = $4
	`, bp.ProviderId, ownerUUID, bp.Key, major).Scan(&maxExistingMinor); err != nil {
		return err
	}
	isLatest := minor >= maxExistingMinor
	if isLatest {
		if _, err := tx.Exec(ctx, `
			UPDATE public.blueprints
			   SET is_latest_in_major = false
			 WHERE provider_id = $1::UUID
			   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
			   AND key = $3
			   AND major_version = $4
			   AND minor_version <> $5
			   AND is_latest_in_major = true
		`, bp.ProviderId, ownerUUID, bp.Key, major, minor); err != nil {
			return err
		}
	}

	status := blueprintSQLStatus(bp.Status)
	var createdAt time.Time
	err := tx.QueryRow(ctx, `
		INSERT INTO public.blueprints (
			id, provider_id, owner_tenant_id, key, major_version, minor_version,
			kind, title, description, json_schema, ui_form_layout, cel_expressions,
			fulfillment_workflow_name, max_autonomy_tier, gitops_source_ref, status,
			gitops_managed, gitops_manifest_sha256, is_latest_in_major
		) VALUES (
			$1::UUID, $2::UUID, $3, $4, $5, $6,
			$7::blueprint_kind, $8, $9, $10::JSONB, $11::JSONB, $12::JSONB,
			$13, $14::autonomy_tier, $15, $16,
			$17, $18, $19
		)
		ON CONFLICT ON CONSTRAINT blueprints_provider_tenant_key_major_minor_uniq DO UPDATE
		   SET kind = EXCLUDED.kind,
		       title = EXCLUDED.title,
		       description = EXCLUDED.description,
		       json_schema = EXCLUDED.json_schema,
		       ui_form_layout = EXCLUDED.ui_form_layout,
		       cel_expressions = EXCLUDED.cel_expressions,
		       fulfillment_workflow_name = EXCLUDED.fulfillment_workflow_name,
		       max_autonomy_tier = EXCLUDED.max_autonomy_tier,
		       gitops_source_ref = EXCLUDED.gitops_source_ref,
		       status = EXCLUDED.status,
		       gitops_managed = EXCLUDED.gitops_managed,
		       gitops_manifest_sha256 = EXCLUDED.gitops_manifest_sha256,
		       is_latest_in_major = EXCLUDED.is_latest_in_major
		RETURNING id::TEXT, created_at
	`,
		bp.Id, bp.ProviderId, ownerUUID, bp.Key, major, minor,
		ToSQLBlueprintKind(bp.Kind), bp.Title, bp.Description,
		jsonOrEmptyObject(bp.JsonSchema), jsonOrEmptyObject(bp.UiFormLayoutJson), marshalJSONOrEmpty(bp.CelRules),
		nullableString(bp.FulfillmentWorkflowName), ToSQLAutonomyTier(bp.MaxAutonomyTier),
		nullableString(bp.GitopsSourceRef), status,
		bp.GitopsManaged, nullableString(bp.GitopsManifestSha256), isLatest,
	).Scan(&bp.Id, &createdAt)
	if err == nil {
		bp.MajorVersion = major
		bp.MinorVersion = minor
		bp.CreatedAt = timestamppb.New(createdAt)
	}
	return err
}

// EnsureStarterBlueprintIfMissing inserts a Day-1 starter blueprint ONLY if neither `bp.Id`
// nor any revision of `(provider_id, owner_tenant_id, key, major_version)` already exists (`D05`).
// Operator or GitOps-managed blueprints (`gitops_managed`, `gitops_manifest_sha256`, minor revisions,
// schema content, status) are strictly untouched across upgrade / re-run bootstrap cycles.
func (s *Store) EnsureStarterBlueprintIfMissing(ctx context.Context, sess SessionContext, bp *v1.Blueprint) error {
	major := max(int32(1), bp.MajorVersion)
	minor := max(int32(0), bp.MinorVersion)
	if bp.Id == "" || !id.IsUUID(bp.Id) {
		seedKey := fmt.Sprintf("blueprint:%s@v%d", bp.Key, major)
		if strings.TrimSpace(bp.OwnerTenantId) != "" {
			seedKey = fmt.Sprintf("blueprint:%s:%s@v%d", strings.TrimSpace(bp.OwnerTenantId), bp.Key, major)
		}
		bp.Id = id.DeterministicV5(seedKey)
	}
	ownerUUID := nullableUUID(bp.OwnerTenantId)
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockBlueprintKeyTx(ctx, tx, bp.ProviderId, bp.OwnerTenantId, bp.Key); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				  FROM public.blueprints
				 WHERE id = $1::UUID
				    OR (
				        provider_id = $2::UUID
				        AND owner_tenant_id IS NOT DISTINCT FROM $3::UUID
				        AND key = $4
				        AND major_version = $5
				    )
			)
		`, bp.Id, bp.ProviderId, ownerUUID, bp.Key, major).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return nil
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO public.blueprints (
				id, provider_id, owner_tenant_id, key, major_version, minor_version,
				kind, title, description, json_schema, ui_form_layout, cel_expressions,
				fulfillment_workflow_name, max_autonomy_tier, gitops_source_ref, status,
				gitops_managed, gitops_manifest_sha256, is_latest_in_major
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5, $6,
				$7::blueprint_kind, $8, $9, $10::JSONB, $11::JSONB, $12::JSONB,
				$13, $14::autonomy_tier, $15, $16,
				$17, $18, true
			)
			ON CONFLICT DO NOTHING
		`,
			bp.Id, bp.ProviderId, ownerUUID, bp.Key, major, minor,
			ToSQLBlueprintKind(bp.Kind), bp.Title, bp.Description,
			jsonOrEmptyObject(bp.JsonSchema), jsonOrEmptyObject(bp.UiFormLayoutJson), marshalJSONOrEmpty(bp.CelRules),
			nullableString(bp.FulfillmentWorkflowName), ToSQLAutonomyTier(bp.MaxAutonomyTier),
			nullableString(bp.GitopsSourceRef), blueprintSQLStatus(bp.Status),
			bp.GitopsManaged, nullableString(bp.GitopsManifestSha256),
		)
		return err
	})
}

func (s *Store) UpsertBlueprint(ctx context.Context, sess SessionContext, bp *v1.Blueprint) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return upsertBlueprintTx(ctx, tx, bp)
	})
}

// ApplyBlueprintAtomic acquires `pg_advisory_xact_lock` on `(provider_id, owner_tenant_id, key)`
// BEFORE reading existing rows so concurrent first-time GitOps publishes serialize cleanly (`B28`),
// runs `checkLock` atomically to enforce GitOps drift locks, scopes `break_gitops_lock` strictly
// to `(provider_id, owner_tenant_id, key, major_version)` (`W30`), and inserts/updates the immutable
// minor revision in the same transaction.
func (s *Store) ApplyBlueprintAtomic(
	ctx context.Context,
	sess SessionContext,
	bp *v1.Blueprint,
	checkLock func(existingVersions []*v1.Blueprint) (bool, error),
) (bool, error) {
	brokeLock, _, err := s.ApplyBlueprintAtomicWithAudit(ctx, sess, bp, checkLock, nil)
	return brokeLock, err
}

// ApplyBlueprintAtomicWithAudit executes `ApplyBlueprintAtomic` and seals `auditIn` inside
// the SAME ACID PostgreSQL transaction so publication and audit logging never diverge (`B04`, `B28`, `W30`).
func (s *Store) ApplyBlueprintAtomicWithAudit(
	ctx context.Context,
	sess SessionContext,
	bp *v1.Blueprint,
	checkLock func(existingVersions []*v1.Blueprint) (bool, error),
	auditIn *AuditAppendInput,
) (bool, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return false, nil, err
	}
	var (
		brokeLock bool
		sealed    *audit.Entry
	)
	major := max(int32(1), bp.MajorVersion)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// Serialize even when 0 rows exist for `(provider_id, owner_tenant_id, key)` (`B28`).
		if lErr := lockBlueprintKeyTx(ctx, tx, bp.ProviderId, bp.OwnerTenantId, bp.Key); lErr != nil {
			return lErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, kind::TEXT, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status,
			       gitops_managed, COALESCE(gitops_manifest_sha256, ''), created_at
			  FROM public.blueprints
			 WHERE provider_id = $1::UUID
			   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
			   AND key = $3
			 ORDER BY major_version DESC, minor_version DESC
			   FOR UPDATE
		`, bp.ProviderId, nullableUUID(bp.OwnerTenantId), bp.Key)
		if qErr != nil {
			return qErr
		}
		var existing []*v1.Blueprint
		for rows.Next() {
			rec, sErr := scanBlueprintRow(rows.Scan)
			if sErr != nil {
				rows.Close()
				return sErr
			}
			existing = append(existing, rec)
		}
		rows.Close()
		if rErr := rows.Err(); rErr != nil {
			return rErr
		}
		if checkLock != nil {
			var lErr error
			brokeLock, lErr = checkLock(existing)
			if lErr != nil {
				return lErr
			}
		}
		if brokeLock {
			// Strictly scope `break_gitops_lock` to `(provider_id, owner_tenant_id, key, major_version)` (`W30`)!
			if _, cErr := tx.Exec(ctx, `
				UPDATE public.blueprints
				   SET gitops_managed = false,
				       gitops_manifest_sha256 = NULL
				 WHERE provider_id = $1::UUID
				   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
				   AND key = $3
				   AND major_version = $4
				   AND gitops_managed = true
			`, bp.ProviderId, nullableUUID(bp.OwnerTenantId), bp.Key, major); cErr != nil {
				return cErr
			}
		}
		if uErr := upsertBlueprintTx(ctx, tx, bp); uErr != nil {
			return uErr
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		return nil
	})
	return brokeLock, sealed, err
}

func scanBlueprintRow(scan func(dest ...any) error) (*v1.Blueprint, error) {
	var (
		bp                        v1.Blueprint
		celRaw                    []byte
		kindStr, tierStr, statStr string
		createdAt                 time.Time
	)
	if err := scan(
		&bp.Id, &bp.ProviderId, &bp.OwnerTenantId, &bp.Key,
		&bp.MajorVersion, &bp.MinorVersion, &kindStr, &bp.Title, &bp.Description,
		&bp.JsonSchema, &bp.UiFormLayoutJson, &celRaw,
		&bp.FulfillmentWorkflowName, &tierStr,
		&bp.GitopsSourceRef, &statStr, &bp.GitopsManaged, &bp.GitopsManifestSha256, &createdAt,
	); err != nil {
		return nil, err
	}
	bp.Kind = FromSQLBlueprintKind(kindStr)
	bp.MaxAutonomyTier = FromSQLAutonomyTier(tierStr)
	bp.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	if statStr == "draft" {
		bp.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT
	} else if statStr == "deprecated" {
		bp.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED
	}
	if len(celRaw) > 0 {
		bp.CelRules = &v1.BlueprintCelRules{}
		_ = json.Unmarshal(celRaw, bp.CelRules)
	}
	bp.CreatedAt = timestamppb.New(createdAt)
	return &bp, nil
}

func (s *Store) GetBlueprint(ctx context.Context, sess SessionContext, blueprintID string) (*v1.Blueprint, error) {
	var out *v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, kind::TEXT, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status,
			       gitops_managed, COALESCE(gitops_manifest_sha256, ''), created_at
			  FROM public.blueprints
			 WHERE id = $1::UUID
		`, blueprintID)
		var sErr error
		out, sErr = scanBlueprintRow(row.Scan)
		return sErr
	})
	return out, err
}

// GetBlueprintByVersion loads an exact immutable `(provider_id, owner_tenant_id, key, major, minor)` revision (`B07`).
func (s *Store) GetBlueprintByVersion(ctx context.Context, sess SessionContext, providerID, ownerTenantID, key string, major, minor int32) (*v1.Blueprint, error) {
	var out *v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, kind::TEXT, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status,
			       gitops_managed, COALESCE(gitops_manifest_sha256, ''), created_at
			  FROM public.blueprints
			 WHERE provider_id = $1::UUID
			   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
			   AND key = $3
			   AND major_version = $4
			   AND minor_version = $5
		`, providerID, nullableUUID(ownerTenantID), key, major, minor)
		var sErr error
		out, sErr = scanBlueprintRow(row.Scan)
		return sErr
	})
	return out, err
}

// GetLatestBlueprintByKeyMajor loads the active head (`is_latest_in_major = true`) for a major version.
func (s *Store) GetLatestBlueprintByKeyMajor(ctx context.Context, sess SessionContext, providerID, ownerTenantID, key string, major int32) (*v1.Blueprint, error) {
	var out *v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, kind::TEXT, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status,
			       gitops_managed, COALESCE(gitops_manifest_sha256, ''), created_at
			  FROM public.blueprints
			 WHERE provider_id = $1::UUID
			   AND owner_tenant_id IS NOT DISTINCT FROM $2::UUID
			   AND key = $3
			   AND major_version = $4
			   AND is_latest_in_major = true
		`, providerID, nullableUUID(ownerTenantID), key, major)
		var sErr error
		out, sErr = scanBlueprintRow(row.Scan)
		return sErr
	})
	return out, err
}

func (s *Store) ListBlueprints(ctx context.Context, sess SessionContext) ([]*v1.Blueprint, error) {
	var out []*v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, kind::TEXT, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status,
			       gitops_managed, COALESCE(gitops_manifest_sha256, ''), created_at
			  FROM public.blueprints
			 ORDER BY key ASC, major_version DESC, minor_version DESC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			bp, sErr := scanBlueprintRow(rows.Scan)
			if sErr != nil {
				return sErr
			}
			out = append(out, bp)
		}
		return rows.Err()
	})
	return out, err
}

// ListLatestBlueprints returns only the `is_latest_in_major = true` head revision per `(provider, owner, key, major)`.
func (s *Store) ListLatestBlueprints(ctx context.Context, sess SessionContext) ([]*v1.Blueprint, error) {
	var out []*v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, kind::TEXT, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status,
			       gitops_managed, COALESCE(gitops_manifest_sha256, ''), created_at
			  FROM public.blueprints
			 WHERE is_latest_in_major = true
			 ORDER BY key ASC, major_version DESC, minor_version DESC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			bp, sErr := scanBlueprintRow(rows.Scan)
			if sErr != nil {
				return sErr
			}
			out = append(out, bp)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpsertTenantBlueprintOverride(ctx context.Context, sess SessionContext, ov *v1.TenantBlueprintOverride) (*v1.TenantBlueprintOverride, error) {
	if ov.Id == "" || !id.IsUUID(ov.Id) {
		ov.Id = id.NewV7()
	}
	var capVal any
	if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		capVal = ToSQLAutonomyTier(ov.AutonomyCap)
	}
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.tenant_blueprint_overrides (
				id, tenant_id, provider_id, blueprint_key, compatible_major_version,
				override_version, schema_subtype_patch, cel_guard_extensions, autonomy_cap, enabled
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5,
				$6, $7::JSONB, $8::JSONB, $9::autonomy_tier, $10
			)
			ON CONFLICT (tenant_id, blueprint_key, compatible_major_version) DO UPDATE
			   SET override_version = public.tenant_blueprint_overrides.override_version + 1,
			       schema_subtype_patch = EXCLUDED.schema_subtype_patch,
			       cel_guard_extensions = EXCLUDED.cel_guard_extensions,
			       autonomy_cap = EXCLUDED.autonomy_cap,
			       enabled = EXCLUDED.enabled,
			       updated_at = now()
			RETURNING id::TEXT, override_version, updated_at
		`,
			ov.Id, ov.TenantId, ov.ProviderId, ov.BlueprintKey, max(int32(1), ov.CompatibleMajorVersion),
			max(int32(1), ov.OverrideVersion), jsonOrEmptyObject(ov.SchemaSubtypePatchJson),
			marshalJSONOrEmpty(ov.CelGuardExtensions), capVal, ov.Enabled,
		).Scan(&ov.Id, &ov.OverrideVersion, &updatedAt)
	})
	if err != nil {
		return nil, err
	}
	ov.UpdatedAt = timestamppb.New(updatedAt)
	return ov, nil
}

func (s *Store) ListTenantBlueprintOverrides(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.TenantBlueprintOverride, error) {
	var out []*v1.TenantBlueprintOverride
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, provider_id::TEXT, blueprint_key, compatible_major_version,
			       override_version, schema_subtype_patch::TEXT, cel_guard_extensions,
			       COALESCE(autonomy_cap::TEXT, ''), enabled, updated_at
			  FROM public.tenant_blueprint_overrides
			 WHERE tenant_id = $1::UUID
			 ORDER BY blueprint_key ASC, compatible_major_version DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ov v1.TenantBlueprintOverride
			var celRaw []byte
			var capStr string
			var updatedAt time.Time
			if err := rows.Scan(
				&ov.Id, &ov.TenantId, &ov.ProviderId, &ov.BlueprintKey, &ov.CompatibleMajorVersion,
				&ov.OverrideVersion, &ov.SchemaSubtypePatchJson, &celRaw,
				&capStr, &ov.Enabled, &updatedAt,
			); err != nil {
				return err
			}
			if capStr != "" {
				ov.AutonomyCap = FromSQLAutonomyTier(capStr)
			}
			if len(celRaw) > 0 {
				ov.CelGuardExtensions = &v1.BlueprintCelRules{}
				_ = json.Unmarshal(celRaw, ov.CelGuardExtensions)
			}
			ov.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &ov)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteTenantBlueprintOverride(ctx context.Context, sess SessionContext, tenantID, key string, major int32) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.tenant_blueprint_overrides
			 WHERE tenant_id = $1::UUID AND blueprint_key = $2 AND compatible_major_version = $3
		`, tenantID, key, major)
		return err
	})
}

func (s *Store) UpsertBusinessCalendar(ctx context.Context, sess SessionContext, cal *v1.BusinessCalendar) (*v1.BusinessCalendar, error) {
	if cal.Id == "" || !id.IsUUID(cal.Id) {
		cal.Id = id.NewV7()
	}
	tz := strings.TrimSpace(cal.IanaTimezone)
	if tz == "" {
		tz = "Europe/Oslo"
	}
	winJSON := strings.TrimSpace(cal.WeeklyWindowsJson)
	if winJSON == "" {
		winJSON = `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`
	}
	holidays := cal.HolidayIsoDates
	if holidays == nil {
		holidays = []string{}
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.business_calendars (id, tenant_id, name, iana_timezone, weekly_windows, holiday_iso_dates)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5::JSONB, $6::DATE[])
			ON CONFLICT (tenant_id, name) DO UPDATE
			   SET iana_timezone = EXCLUDED.iana_timezone,
			       weekly_windows = EXCLUDED.weekly_windows,
			       holiday_iso_dates = EXCLUDED.holiday_iso_dates
			RETURNING id::TEXT
		`, cal.Id, cal.TenantId, cal.Name, tz, []byte(winJSON), holidays).Scan(&cal.Id)
	})
	cal.IanaTimezone = tz
	cal.WeeklyWindowsJson = winJSON
	return cal, err
}

func (s *Store) ListBusinessCalendars(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.BusinessCalendar, error) {
	var out []*v1.BusinessCalendar
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, name, iana_timezone, weekly_windows::TEXT,
			       ARRAY(SELECT to_char(d, 'YYYY-MM-DD') FROM unnest(holiday_iso_dates) AS d)
			  FROM public.business_calendars
			 WHERE tenant_id = $1::UUID
			 ORDER BY name ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c v1.BusinessCalendar
			if err := rows.Scan(&c.Id, &c.TenantId, &c.Name, &c.IanaTimezone, &c.WeeklyWindowsJson, &c.HolidayIsoDates); err != nil {
				return err
			}
			out = append(out, &c)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteBusinessCalendar(ctx context.Context, sess SessionContext, tenantID, calID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.business_calendars WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, calID)
		return err
	})
}

func (s *Store) UpsertSlaPolicy(ctx context.Context, sess SessionContext, pol *v1.SlaPolicy) error {
	if pol.Id == "" || !id.IsUUID(pol.Id) {
		pol.Id = id.NewV7()
	}
	tier := strings.ToLower(strings.TrimSpace(pol.TierCode))
	if tier == "" {
		tier = "silver"
	}
	pauseStates := pol.PauseOnStates
	if len(pauseStates) == 0 {
		pauseStates = []string{"held", "pending"}
	}
	validFrom := time.Now().UTC()
	if pol.ValidFrom != nil {
		validFrom = pol.ValidFrom.AsTime()
	}
	var validUntil any
	if pol.ValidUntil != nil {
		validUntil = pol.ValidUntil.AsTime()
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.sla_policies (
				id, tenant_id, calendar_id, name, tier_code, valid_from, valid_until,
				target_matrix, pause_on_states, breach_routing_spec, version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5, $6, $7,
				$8::JSONB, $9, $10::JSONB, $11
			)
			ON CONFLICT (tenant_id, name) DO UPDATE
			   SET calendar_id = EXCLUDED.calendar_id,
			       tier_code = EXCLUDED.tier_code,
			       target_matrix = EXCLUDED.target_matrix,
			       pause_on_states = EXCLUDED.pause_on_states,
			       breach_routing_spec = EXCLUDED.breach_routing_spec,
			       version = public.sla_policies.version + 1
			RETURNING id::TEXT, version
		`,
			pol.Id, pol.TenantId, nullableUUID(pol.CalendarId), pol.Name, tier, validFrom, validUntil,
			marshalJSONOrEmpty(pol.TargetRules), pauseStates, jsonOrEmptyObject(pol.BreachRoutingSpecJson),
			max(int64(1), pol.Version),
		).Scan(&pol.Id, &pol.Version)
	})
}

func (s *Store) ListSlaPolicies(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.SlaPolicy, error) {
	var out []*v1.SlaPolicy
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, COALESCE(calendar_id::TEXT, ''), name, tier_code,
			       valid_from, valid_until, target_matrix, pause_on_states, breach_routing_spec::TEXT, version
			  FROM public.sla_policies
			 WHERE tenant_id = $1::UUID
			 ORDER BY name ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p v1.SlaPolicy
			var validFrom time.Time
			var validUntil *time.Time
			var matrixRaw []byte
			if err := rows.Scan(
				&p.Id, &p.TenantId, &p.CalendarId, &p.Name, &p.TierCode,
				&validFrom, &validUntil, &matrixRaw, &p.PauseOnStates, &p.BreachRoutingSpecJson, &p.Version,
			); err != nil {
				return err
			}
			p.ValidFrom = timestamppb.New(validFrom)
			if validUntil != nil {
				p.ValidUntil = timestamppb.New(*validUntil)
			}
			_ = json.Unmarshal(matrixRaw, &p.TargetRules)
			out = append(out, &p)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteSlaPolicy(ctx context.Context, sess SessionContext, tenantID, policyID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.sla_policies WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, policyID)
		return err
	})
}

func (s *Store) UpsertMaintenanceWindow(ctx context.Context, sess SessionContext, mw *v1.MaintenanceWindow) (*v1.MaintenanceWindow, error) {
	if mw.Id == "" || !id.IsUUID(mw.Id) {
		mw.Id = id.NewV7()
	}
	if !id.IsUUID(mw.CreatedByPseudonymId) {
		mw.CreatedByPseudonymId = id.CanonicalOrV5("actor", mw.CreatedByPseudonymId)
	}
	affected := mw.AffectedSidUris
	if affected == nil {
		affected = []string{}
	}
	startsAt := time.Now().UTC()
	if mw.StartsAt != nil {
		startsAt = mw.StartsAt.AsTime()
	}
	endsAt := startsAt.Add(1 * time.Hour)
	if mw.EndsAt != nil {
		endsAt = mw.EndsAt.AsTime()
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.maintenance_windows (
				id, tenant_id, title, window_kind, affected_sid_uris, starts_at, ends_at, ical_rrule, created_by_pseudonym
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5, $6, $7, $8, $9::UUID
			)
			ON CONFLICT (id) DO UPDATE
			   SET title = EXCLUDED.title,
			       window_kind = EXCLUDED.window_kind,
			       affected_sid_uris = EXCLUDED.affected_sid_uris,
			       starts_at = EXCLUDED.starts_at,
			       ends_at = EXCLUDED.ends_at,
			       ical_rrule = EXCLUDED.ical_rrule
			RETURNING id::TEXT
		`, mw.Id, mw.TenantId, mw.Title, mw.WindowKind, affected, startsAt, endsAt, nullableString(mw.IcalRrule), mw.CreatedByPseudonymId).Scan(&mw.Id)
	})
	return mw, err
}

func (s *Store) ListMaintenanceWindows(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.MaintenanceWindow, error) {
	var out []*v1.MaintenanceWindow
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, title, window_kind, affected_sid_uris,
			       starts_at, ends_at, COALESCE(ical_rrule, ''), created_by_pseudonym::TEXT
			  FROM public.maintenance_windows
			 WHERE tenant_id = $1::UUID
			 ORDER BY starts_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var mw v1.MaintenanceWindow
			var startsAt, endsAt time.Time
			if err := rows.Scan(&mw.Id, &mw.TenantId, &mw.Title, &mw.WindowKind, &mw.AffectedSidUris, &startsAt, &endsAt, &mw.IcalRrule, &mw.CreatedByPseudonymId); err != nil {
				return err
			}
			mw.StartsAt = timestamppb.New(startsAt)
			mw.EndsAt = timestamppb.New(endsAt)
			out = append(out, &mw)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteMaintenanceWindow(ctx context.Context, sess SessionContext, tenantID, windowID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.maintenance_windows WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, windowID)
		return err
	})
}

func (s *Store) UpsertKnowledgeEntry(ctx context.Context, sess SessionContext, ke *v1.KnowledgeEntry) (*v1.KnowledgeEntry, error) {
	if ke.Id == "" || !id.IsUUID(ke.Id) {
		ke.Id = id.NewV7()
	}
	related := ke.RelatedCfsUris
	if related == nil {
		related = []string{}
	}
	kind := strings.TrimSpace(ke.EntryKind)
	if kind == "" {
		kind = "runbook"
	}
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.knowledge_entries (
				id, provider_id, tenant_id, entry_kind, visibility, title,
				body_tokenized_markdown, source_work_item, related_cfs_uris, version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5::visibility_tier, $6,
				$7, $8, $9, $10
			)
			ON CONFLICT (id) DO UPDATE
			   SET entry_kind = EXCLUDED.entry_kind,
			       visibility = EXCLUDED.visibility,
			       title = EXCLUDED.title,
			       body_tokenized_markdown = EXCLUDED.body_tokenized_markdown,
			       related_cfs_uris = EXCLUDED.related_cfs_uris,
			       version = public.knowledge_entries.version + 1,
			       updated_at = now()
			 WHERE public.knowledge_entries.tenant_id IS NOT DISTINCT FROM EXCLUDED.tenant_id
			RETURNING id::TEXT, version, updated_at
		`,
			ke.Id, ke.ProviderId, nullableUUID(ke.TenantId), kind, ToSQLVisibility(ke.Visibility),
			ke.Title, ke.BodyTokenizedMarkdown, nullableUUID(ke.SourceWorkItemId), related, max(int64(1), ke.Version),
		).Scan(&ke.Id, &ke.Version, &updatedAt)
	})
	if err != nil {
		return nil, err
	}
	ke.EntryKind = kind
	ke.UpdatedAt = timestamppb.New(updatedAt)
	return ke, nil
}

func (s *Store) GetKnowledgeEntry(ctx context.Context, sess SessionContext, entryID string) (*v1.KnowledgeEntry, error) {
	var ke v1.KnowledgeEntry
	var visStr string
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(tenant_id::TEXT, ''), entry_kind, visibility::TEXT,
			       title, body_tokenized_markdown, COALESCE(source_work_item::TEXT, ''), related_cfs_uris, version, updated_at
			  FROM public.knowledge_entries
			 WHERE id = $1::UUID
		`, entryID).Scan(
			&ke.Id, &ke.ProviderId, &ke.TenantId, &ke.EntryKind, &visStr,
			&ke.Title, &ke.BodyTokenizedMarkdown, &ke.SourceWorkItemId, &ke.RelatedCfsUris, &ke.Version, &updatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	ke.Visibility = FromSQLVisibility(visStr)
	ke.UpdatedAt = timestamppb.New(updatedAt)
	return &ke, nil
}

func (s *Store) ListKnowledgeEntries(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.KnowledgeEntry, error) {
	var out []*v1.KnowledgeEntry
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(tenant_id::TEXT, ''), entry_kind, visibility::TEXT,
			       title, body_tokenized_markdown, COALESCE(source_work_item::TEXT, ''), related_cfs_uris, version, updated_at
			  FROM public.knowledge_entries
			 WHERE ($1::TEXT = '' OR tenant_id IS NULL OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY updated_at DESC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ke v1.KnowledgeEntry
			var visStr string
			var updatedAt time.Time
			if err := rows.Scan(
				&ke.Id, &ke.ProviderId, &ke.TenantId, &ke.EntryKind, &visStr,
				&ke.Title, &ke.BodyTokenizedMarkdown, &ke.SourceWorkItemId, &ke.RelatedCfsUris, &ke.Version, &updatedAt,
			); err != nil {
				return err
			}
			ke.Visibility = FromSQLVisibility(visStr)
			ke.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &ke)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteKnowledgeEntry(ctx context.Context, sess SessionContext, tenantID, entryID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.knowledge_entries
			 WHERE id = $1::UUID
			   AND (($2::TEXT = '' AND tenant_id IS NULL) OR tenant_id = NULLIF($2::TEXT, '')::UUID)
		`, entryID, strings.TrimSpace(tenantID))
		return err
	})
}

// =============================================================================
// Connectors & TMF `/hub` Subscriptions + Webhook Deliveries
// =============================================================================

func (s *Store) UpsertConnectorBinding(ctx context.Context, sess SessionContext, cb *v1.ConnectorBinding) error {
	if cb.Id == "" || !id.IsUUID(cb.Id) {
		cb.Id = id.NewV7()
	}
	var createdAt, updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.connector_bindings (
				id, tenant_id, connector_type, name, max_source_prio, execution_plane,
				edge_zone, secret_ref_uri, inbound_hmac_ref, config_payload, enabled, version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5, $6,
				$7, $8, $9, $10::JSONB, $11, $12
			)
			ON CONFLICT (id) DO UPDATE
			   SET secret_ref_uri = EXCLUDED.secret_ref_uri,
			       inbound_hmac_ref = EXCLUDED.inbound_hmac_ref,
			       config_payload = EXCLUDED.config_payload,
			       enabled = EXCLUDED.enabled,
			       version = EXCLUDED.version,
			       updated_at = now()
			RETURNING id::TEXT, created_at, updated_at
		`,
			cb.Id, cb.TenantId, cb.ConnectorType, cb.Name, max(int32(1), cb.MaxSourcePrio),
			ToSQLExecutionPlane(cb.ExecutionPlane), nullableString(cb.EdgeZone),
			cb.SecretRefUri, nullableString(cb.InboundHmacRef),
			jsonOrEmptyObject(cb.ConfigPayloadJson), cb.Enabled, max(int64(1), cb.Version),
		).Scan(&cb.Id, &createdAt, &updatedAt)
	})
	if err == nil {
		cb.CreatedAt = timestamppb.New(createdAt)
		cb.UpdatedAt = timestamppb.New(updatedAt)
	}
	return err
}

func (s *Store) GetConnectorBinding(ctx context.Context, sess SessionContext, tenantID, bindingID string) (*v1.ConnectorBinding, error) {
	var cb v1.ConnectorBinding
	var sqlPlane string
	var createdAt, updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, connector_type, name, max_source_prio,
			       execution_plane, COALESCE(edge_zone, ''), secret_ref_uri,
			       COALESCE(inbound_hmac_ref, ''), config_payload::TEXT, enabled, version,
			       created_at, updated_at
			  FROM public.connector_bindings
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, bindingID).Scan(
			&cb.Id, &cb.TenantId, &cb.ConnectorType, &cb.Name, &cb.MaxSourcePrio,
			&sqlPlane, &cb.EdgeZone, &cb.SecretRefUri,
			&cb.InboundHmacRef, &cb.ConfigPayloadJson, &cb.Enabled, &cb.Version,
			&createdAt, &updatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	cb.ExecutionPlane = FromSQLExecutionPlane(sqlPlane)
	cb.CreatedAt = timestamppb.New(createdAt)
	cb.UpdatedAt = timestamppb.New(updatedAt)
	return &cb, nil
}

func (s *Store) ListConnectorBindings(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.ConnectorBinding, error) {
	var out []*v1.ConnectorBinding
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, connector_type, name, max_source_prio,
			       execution_plane, COALESCE(edge_zone, ''), secret_ref_uri,
			       COALESCE(inbound_hmac_ref, ''), config_payload::TEXT, enabled, version,
			       created_at, updated_at
			  FROM public.connector_bindings
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY name ASC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cb v1.ConnectorBinding
			var sqlPlane string
			var createdAt, updatedAt time.Time
			if err := rows.Scan(
				&cb.Id, &cb.TenantId, &cb.ConnectorType, &cb.Name, &cb.MaxSourcePrio,
				&sqlPlane, &cb.EdgeZone, &cb.SecretRefUri,
				&cb.InboundHmacRef, &cb.ConfigPayloadJson, &cb.Enabled, &cb.Version,
				&createdAt, &updatedAt,
			); err != nil {
				return err
			}
			cb.ExecutionPlane = FromSQLExecutionPlane(sqlPlane)
			cb.CreatedAt = timestamppb.New(createdAt)
			cb.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &cb)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteConnectorBinding(ctx context.Context, sess SessionContext, tenantID, bindingID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.connector_bindings WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, bindingID)
		return err
	})
}

// HubSubscriptionCursor carries a subscription's durable start (`CreatedSeq`) and last
// dispatched JetStream sequence (`LastDispatchedSeq`) so webhook replay never drops events
// or retroactively delivers pre-subscription history (`B13`).
type HubSubscriptionCursor struct {
	Subscription      *v1.HubSubscription
	HMACSecretRefURI  string
	CreatedSeq        uint64
	LastDispatchedSeq uint64
}

func (s *Store) UpsertHubSubscription(ctx context.Context, sess SessionContext, sub *v1.HubSubscription, hmacSecretRef string) (*v1.HubSubscription, error) {
	return s.UpsertHubSubscriptionWithSeq(ctx, sess, sub, hmacSecretRef, 0)
}

// UpsertHubSubscriptionWithSeq persists a TMF `/hub` subscription anchored to `createdSeq`
// (and initializes `last_dispatched_seq = createdSeq` on insert without regressing existing cursors) (`B13`).
func (s *Store) UpsertHubSubscriptionWithSeq(ctx context.Context, sess SessionContext, sub *v1.HubSubscription, hmacSecretRef string, createdSeq uint64) (*v1.HubSubscription, error) {
	if sub.Id == "" || !id.IsUUID(sub.Id) {
		sub.Id = id.NewV7()
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.tmf_hub_subscriptions (
				id, tenant_id, tmf_api_code, callback_url, query_filter, hmac_secret_ref_uri, active,
				created_seq, last_dispatched_seq
			)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6, $7, $8, $8)
			ON CONFLICT (id) DO UPDATE
			   SET callback_url = EXCLUDED.callback_url,
			       query_filter = EXCLUDED.query_filter,
			       active = EXCLUDED.active
			RETURNING id::TEXT, created_at
		`, sub.Id, sub.TenantId, sub.TmfApiCode, sub.CallbackUrl, sub.QueryFilter, nullableString(hmacSecretRef), sub.Active, int64(createdSeq)).Scan(&sub.Id, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	sub.CreatedAt = timestamppb.New(createdAt)
	return sub, nil
}

// ListActiveHubSubscriptionsWithCursors reads active webhook subscriptions together with their
// durable `created_seq` and `last_dispatched_seq` sequence watermarks (`B13`).
func (s *Store) ListActiveHubSubscriptionsWithCursors(ctx context.Context, sess SessionContext, tenantID string) ([]HubSubscriptionCursor, error) {
	var out []HubSubscriptionCursor
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, tmf_api_code, callback_url, query_filter,
			       COALESCE(hmac_secret_ref_uri, ''), active, created_seq, last_dispatched_seq, created_at
			  FROM public.tmf_hub_subscriptions
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND active = true
			 ORDER BY last_dispatched_seq ASC, created_at ASC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sub v1.HubSubscription
			var hmacRef string
			var createdSeq, lastDispSeq int64
			var createdAt time.Time
			if sErr := rows.Scan(
				&sub.Id, &sub.TenantId, &sub.TmfApiCode, &sub.CallbackUrl, &sub.QueryFilter,
				&hmacRef, &sub.Active, &createdSeq, &lastDispSeq, &createdAt,
			); sErr != nil {
				return sErr
			}
			sub.CreatedAt = timestamppb.New(createdAt)
			out = append(out, HubSubscriptionCursor{
				Subscription:      &sub,
				HMACSecretRefURI:  hmacRef,
				CreatedSeq:        uint64(max(int64(0), createdSeq)),
				LastDispatchedSeq: uint64(max(int64(0), lastDispSeq)),
			})
		}
		return rows.Err()
	})
	return out, err
}

// AdvanceHubSubscriptionCursor monotonically advances a subscription's `last_dispatched_seq` (`B13`).
func (s *Store) AdvanceHubSubscriptionCursor(ctx context.Context, sess SessionContext, tenantID, subID string, dispatchedSeq uint64) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.tmf_hub_subscriptions
			   SET last_dispatched_seq = GREATEST(last_dispatched_seq, $3)
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, subID, int64(dispatchedSeq))
		return err
	})
}

func (s *Store) GetHubSubscription(ctx context.Context, sess SessionContext, tenantID, subID string) (*v1.HubSubscription, error) {
	var sub v1.HubSubscription
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, tmf_api_code, callback_url, query_filter, active, created_at
			  FROM public.tmf_hub_subscriptions
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, subID).Scan(&sub.Id, &sub.TenantId, &sub.TmfApiCode, &sub.CallbackUrl, &sub.QueryFilter, &sub.Active, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	sub.CreatedAt = timestamppb.New(createdAt)
	return &sub, nil
}

func (s *Store) ListHubSubscriptions(ctx context.Context, sess SessionContext, tenantID, tmfAPICode string) ([]*v1.HubSubscription, error) {
	var out []*v1.HubSubscription
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, tmf_api_code, callback_url, query_filter, active, created_at
			  FROM public.tmf_hub_subscriptions
			 WHERE tenant_id = $1::UUID AND ($2 = '' OR tmf_api_code = $2)
			 ORDER BY created_at DESC
		`, tenantID, strings.TrimSpace(tmfAPICode))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sub v1.HubSubscription
			var createdAt time.Time
			if err := rows.Scan(&sub.Id, &sub.TenantId, &sub.TmfApiCode, &sub.CallbackUrl, &sub.QueryFilter, &sub.Active, &createdAt); err != nil {
				return err
			}
			sub.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &sub)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteHubSubscription(ctx context.Context, sess SessionContext, tenantID, subID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.tmf_hub_subscriptions WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, subID)
		return err
	})
}

func (s *Store) ListWebhookDeliveries(ctx context.Context, sess SessionContext, tenantID, subID, statusFilter string) ([]*v1.WebhookDeliveryRecord, error) {
	var out []*v1.WebhookDeliveryRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, subscription_id::TEXT, jetstream_seq, attempt_count, status, COALESCE(last_http_status, 0), next_attempt_at
			  FROM public.tmf_webhook_deliveries
			 WHERE tenant_id = $1::UUID
			   AND ($2::TEXT = '' OR subscription_id = NULLIF($2::TEXT, '')::UUID)
			   AND ($3 = '' OR status = $3)
			 ORDER BY id DESC
		`, tenantID, strings.TrimSpace(subID), strings.TrimSpace(statusFilter))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d v1.WebhookDeliveryRecord
			var seq int64
			var nextAt time.Time
			if err := rows.Scan(&d.Id, &d.SubscriptionId, &seq, &d.AttemptCount, &d.Status, &d.LastHttpStatus, &nextAt); err != nil {
				return err
			}
			d.JetstreamSeq = uint64(max(int64(0), seq))
			d.NextAttemptAt = timestamppb.New(nextAt)
			out = append(out, &d)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) ReplayDeadLetterDeliveries(ctx context.Context, sess SessionContext, tenantID, subID string) (int32, error) {
	var count int32
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE public.tmf_webhook_deliveries
			   SET status = 'pending',
			       attempt_count = 0,
			       last_error = NULL,
			       next_attempt_at = now()
			 WHERE tenant_id = $1::UUID
			   AND ($2::TEXT = '' OR subscription_id = NULLIF($2::TEXT, '')::UUID)
			   AND status = 'dead_letter'
		`, tenantID, strings.TrimSpace(subID))
		if err != nil {
			return err
		}
		count = int32(tag.RowsAffected())
		return nil
	})
	return count, err
}

// =============================================================================
// WAL Outbox, Chain-Bound OpenBao Audit Ledger & WORM Merkle Anchors
// =============================================================================

func EmitWALRelayEventTx(ctx context.Context, tx pgx.Tx, ev WALEventInput) (string, error) {
	eventID := strings.TrimSpace(ev.EventID)
	if eventID == "" || !id.IsUUID(eventID) {
		eventID = id.NewV7()
	}
	var prevVis any
	if ev.PreviousVisibility != nil {
		prevVis = ToSQLVisibility(*ev.PreviousVisibility)
	}
	payload := ev.PayloadJSON
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO public.wal_relay_events (
			event_id, tenant_id, nats_subject, visibility, previous_visibility,
			entity_type, entity_id, entity_version, operation, tokenized_payload,
			ce_type, trace_id
		) VALUES (
			$1::UUID, $2::UUID, $3, $4::visibility_tier, $5::visibility_tier,
			$6, $7, $8, $9, $10::JSONB,
			$11, $12
		)
	`,
		eventID, ev.TenantID, ev.NATSSubject, ToSQLVisibility(ev.Visibility), prevVis,
		ev.EntityType, ev.EntityID, max(int64(1), ev.EntityVersion), ev.Operation, payload,
		ev.CEType, nullableString(ev.TraceID),
	)
	return eventID, err
}

func (s *Store) AppendAuditEntry(ctx context.Context, sess SessionContext, in AuditAppendInput) (audit.Entry, error) {
	pre, err := s.preparePreSealedAudit(ctx, &in)
	if err != nil {
		return audit.Entry{}, err
	}
	var entry audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var txErr error
		entry, txErr = s.commitChainBoundAuditTx(ctx, tx, pre)
		return txErr
	})
	return entry, err
}

// AuditLedgerQueryOptions controls sequence-range and reverse/latest pagination over `audit_ledger` (`W17`).
type AuditLedgerQueryOptions struct {
	FromSeq    int64
	ToSeq      int64
	Limit      int
	Descending bool
}

func (s *Store) ListAuditEntries(ctx context.Context, sess SessionContext, tenantID string, fromSeq, toSeq int64, includeDecryptedForensics bool) ([]*v1.AuditEntryView, error) {
	items, _, err := s.ListAuditEntriesPaged(ctx, sess, tenantID, AuditLedgerQueryOptions{
		FromSeq: fromSeq,
		ToSeq:   toSeq,
	}, includeDecryptedForensics)
	return items, err
}

// ListAuditEntriesPaged queries `public.audit_ledger` supporting arbitrary `[FromSeq, ToSeq]`
// ranges, reverse/latest inspection (`Descending: true`), and explicit `Limit`, returning both
// the requested slice and the tenant's current `headSeq` from `app.get_audit_head_seq` (`W17`).
func (s *Store) ListAuditEntriesPaged(
	ctx context.Context,
	sess SessionContext,
	tenantID string,
	opts AuditLedgerQueryOptions,
	includeDecryptedForensics bool,
) ([]*v1.AuditEntryView, int64, error) {
	var entries []audit.Entry
	var headSeq int64
	limit := opts.Limit
	if limit < 0 {
		limit = 0
	}
	if limit > 5000 {
		limit = 5000
	}
	orderSQL := "ORDER BY tenant_seq ASC"
	if opts.Descending {
		orderSQL = "ORDER BY tenant_seq DESC"
	}
	limitSQL := ""
	args := []any{tenantID, opts.FromSeq, opts.ToSeq}
	if limit > 0 {
		limitSQL = " LIMIT $4"
		args = append(args, limit)
	}

	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if hErr := tx.QueryRow(ctx, `SELECT app.get_audit_head_seq($1::UUID)`, tenantID).Scan(&headSeq); hErr != nil {
			return hErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT tenant_id::TEXT, tenant_seq, actor_pseudonym_id::TEXT, actor_kind,
			       action, target_uri, spicedb_zed_token, opa_decision_id, trace_id,
			       jcs_payload_sha256, stored_payload_sha256, tenant_kek_forensic_envelope::TEXT,
			       openbao_transit_hmac, occurred_epoch_us, prev_hash, entry_hash
			  FROM public.audit_ledger
			 WHERE tenant_id = $1::UUID
			   AND ($2 <= 0 OR tenant_seq >= $2)
			   AND ($3 <= 0 OR tenant_seq <= $3)
			 `+orderSQL+limitSQL, args...)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var e audit.Entry
			if sErr := rows.Scan(
				&e.TenantID, &e.TenantSeq, &e.ActorPseudonymID, &e.ActorKind,
				&e.Action, &e.TargetURI, &e.SpiceDBZedToken, &e.OPADecisionID, &e.TraceID,
				&e.JCSPayloadSHA256, &e.StoredPayloadSHA256, &e.TenantKEKForensicEnvelope,
				&e.OpenBaoTransitHMAC, &e.OccurredEpochUS, &e.PrevHash, &e.EntryHash,
			); sErr != nil {
				return sErr
			}
			entries = append(entries, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, err
	}

	out := make([]*v1.AuditEntryView, 0, len(entries))
	for _, e := range entries {
		view := &v1.AuditEntryView{
			Seal: &v1.AuditSeal{
				TenantId:            e.TenantID,
				TenantSeq:           e.TenantSeq,
				ActorPseudonymId:    e.ActorPseudonymID,
				ActorKind:           e.ActorKind,
				Action:              e.Action,
				TargetUri:           e.TargetURI,
				JcsPayloadSha256:    e.JCSPayloadSHA256,
				StoredPayloadSha256: e.StoredPayloadSHA256,
				OpenbaoTransitHmac:  e.OpenBaoTransitHMAC,
				OccurredEpochUs:     e.OccurredEpochUS,
				PrevHash:            e.PrevHash,
				EntryHash:           e.EntryHash,
				TraceId:             e.TraceID,
			},
			SpicedbZedToken: e.SpiceDBZedToken,
			OpaDecisionId:   e.OPADecisionID,
		}
		if includeDecryptedForensics {
			var env struct {
				Ciphertext string `json:"ciphertext"`
				Shredded   bool   `json:"shredded"`
			}
			if json.Unmarshal([]byte(e.TenantKEKForensicEnvelope), &env) == nil && env.Ciphertext != "" {
				pt, oErr := s.KMS.OpenTenantEnvelope(ctx, e.TenantID, env.Ciphertext, auditEnvelopeAAD(e.TenantID, e.JCSPayloadSHA256))
				if oErr == nil {
					view.DecryptedForensicPayloadJson = string(pt)
				} else if errors.Is(oErr, kms.ErrKeyShredded) {
					view.DecryptedForensicPayloadJson = `{"shredded":true}`
				}
			}
		}
		out = append(out, view)
	}
	return out, headSeq, nil
}

// AuditVerificationSnapshot holds a single `REPEATABLE READ` point-in-time snapshot of
// `audit_ledger_heads`, `audit_ledger` entry hashes, and finalized (`SEALED`) `audit_merkle_anchors`
// so concurrent Merkle seals can never cause false-positive corruption reports (`B20`).
type AuditVerificationSnapshot struct {
	ChainIntact       bool
	HMACsVerified     bool
	Count             int64
	HeadSeq           int64
	FirstCorruptedSeq int64
	EntryHashes       []string
	SealedAnchors     []*v1.MerkleAnchorView
}

// VerifyAuditChain verifies:
//  1. `len(entries) == audit_ledger_heads.last_seq` (catching tail truncation & 0-row RLS filtering!),
//  2. Sequential `tenant_seq == 1..N`, `prev_hash` linkage, and `stored_payload_sha256`,
//  3. 13-field length-prefixed SHA-256 `entry_hash` (`audit.ComputeEntryHash`),
//  4. OpenBao Transit HMAC (`openmsp-audit-root`) over `FormatChainHMACFrame(entry_hash)`!
func (s *Store) VerifyAuditChain(ctx context.Context, sess SessionContext, tenantID string) (chainIntact bool, hmacsVerified bool, count int64, firstCorruptedSeq int64, err error) {
	intact, hmacOK, cnt, firstBad, _, vErr := s.VerifyAuditChainWithSnapshot(ctx, sess, tenantID)
	return intact, hmacOK, cnt, firstBad, vErr
}

// VerifyAuditChainWithSnapshot executes `VerifyAuditChain` inside a single REPEATABLE READ transaction
// and returns the verified `entryHashes` slice (`1`-indexed at `seq-1`) so `VerifyTenantWORMAnchorsWithSnapshotContext`
// verifies WORM anchors against the exact consistent point-in-time `audit_ledger` snapshot (`M4-P1-05`).
func (s *Store) VerifyAuditChainWithSnapshot(ctx context.Context, sess SessionContext, tenantID string) (chainIntact bool, hmacsVerified bool, count int64, firstCorruptedSeq int64, entryHashes []string, err error) {
	snap, err := s.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tenantID)
	if err != nil {
		if snap != nil {
			return snap.ChainIntact, snap.HMACsVerified, snap.Count, snap.FirstCorruptedSeq, snap.EntryHashes, err
		}
		return false, false, 0, 0, nil, err
	}
	return snap.ChainIntact, snap.HMACsVerified, snap.Count, snap.FirstCorruptedSeq, snap.EntryHashes, nil
}

// VerifyAuditChainAndAnchorsSnapshot reads `app.get_audit_head_seq`, `audit_ledger`, and
// finalized `SEALED` `audit_merkle_anchors` inside ONE single `REPEATABLE READ` `ReadOnly`
// transaction so concurrent writes or seals never observe an inconsistent boundary (`B20`).
func (s *Store) VerifyAuditChainAndAnchorsSnapshot(ctx context.Context, sess SessionContext, tenantID string) (*AuditVerificationSnapshot, error) {
	var headSeq int64
	var entries []audit.Entry
	var anchors []*v1.MerkleAnchorView
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if hErr := tx.QueryRow(ctx, `SELECT app.get_audit_head_seq($1::UUID)`, tenantID).Scan(&headSeq); hErr != nil {
			return hErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT tenant_id::TEXT, tenant_seq, actor_pseudonym_id::TEXT, actor_kind,
			       action, target_uri, spicedb_zed_token, opa_decision_id, trace_id,
			       jcs_payload_sha256, stored_payload_sha256, tenant_kek_forensic_envelope::TEXT,
			       openbao_transit_hmac, occurred_epoch_us, prev_hash, entry_hash
			  FROM public.audit_ledger
			 WHERE tenant_id = $1::UUID
			 ORDER BY tenant_seq ASC
		`, tenantID)
		if qErr != nil {
			return qErr
		}
		for rows.Next() {
			var e audit.Entry
			if sErr := rows.Scan(
				&e.TenantID, &e.TenantSeq, &e.ActorPseudonymID, &e.ActorKind,
				&e.Action, &e.TargetURI, &e.SpiceDBZedToken, &e.OPADecisionID, &e.TraceID,
				&e.JCSPayloadSHA256, &e.StoredPayloadSHA256, &e.TenantKEKForensicEnvelope,
				&e.OpenBaoTransitHMAC, &e.OccurredEpochUS, &e.PrevHash, &e.EntryHash,
			); sErr != nil {
				rows.Close()
				return sErr
			}
			entries = append(entries, e)
		}
		if rErr := rows.Err(); rErr != nil {
			rows.Close()
			return rErr
		}
		rows.Close()

		aRows, aErr := tx.Query(ctx, `
			SELECT id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256, openbao_transit_sig,
			       worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
			  FROM public.audit_merkle_anchors
			 WHERE tenant_id = $1::UUID
			   AND upper(seal_status) = 'SEALED'
			 ORDER BY from_seq ASC, id ASC
		`, tenantID)
		if aErr != nil {
			return aErr
		}
		defer aRows.Close()
		for aRows.Next() {
			var m v1.MerkleAnchorView
			var anchoredAt time.Time
			if sErr := aRows.Scan(
				&m.Id, &m.TenantId, &m.FromSeq, &m.ToSeq, &m.MerkleRootSha256,
				&m.OpenbaoTransitSig, &m.WormObjectUri, &m.WormBundleSha256, &anchoredAt,
			); sErr != nil {
				return sErr
			}
			m.AnchoredAt = timestamppb.New(anchoredAt)
			anchors = append(anchors, &m)
		}
		return aRows.Err()
	})
	if err != nil {
		return nil, err
	}

	snap := &AuditVerificationSnapshot{
		HeadSeq:       headSeq,
		SealedAnchors: anchors,
	}
	expectedPrev := audit.GenesisPrevHash
	entryHashes := make([]string, 0, len(entries))
	for idx, e := range entries {
		expectedSeq := int64(idx + 1)
		storedSum := sha256.Sum256([]byte(e.TenantKEKForensicEnvelope))
		expectedStoredSHA := hex.EncodeToString(storedSum[:])
		if e.TenantSeq != expectedSeq || e.PrevHash != expectedPrev || e.StoredPayloadSHA256 != expectedStoredSHA {
			snap.Count = int64(idx)
			snap.FirstCorruptedSeq = expectedSeq
			return snap, nil
		}
		if audit.ComputeEntryHash(e) != e.EntryHash {
			snap.Count = int64(idx)
			snap.FirstCorruptedSeq = e.TenantSeq
			return snap, nil
		}
		validHMAC, vErr := s.KMS.VerifyAuditFrame(ctx, audit.FormatChainHMACFrame(e.EntryHash), e.OpenBaoTransitHMAC)
		if vErr != nil || !validHMAC {
			snap.ChainIntact = true
			snap.HMACsVerified = false
			snap.Count = int64(idx)
			snap.FirstCorruptedSeq = e.TenantSeq
			return snap, vErr
		}
		expectedPrev = e.EntryHash
		entryHashes = append(entryHashes, e.EntryHash)
	}
	if int64(len(entries)) != headSeq {
		snap.Count = int64(len(entries))
		snap.FirstCorruptedSeq = int64(len(entries)) + 1
		return snap, nil
	}
	snap.ChainIntact = true
	snap.HMACsVerified = true
	snap.Count = int64(len(entries))
	snap.EntryHashes = entryHashes
	return snap, nil
}

func (s *Store) ListMerkleAnchors(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.MerkleAnchorView, error) {
	var out []*v1.MerkleAnchorView
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256, openbao_transit_sig,
			       worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
			  FROM public.audit_merkle_anchors
			 WHERE tenant_id = $1::UUID
			   AND upper(seal_status) = 'SEALED'
			 ORDER BY id DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m v1.MerkleAnchorView
			var anchoredAt time.Time
			if err := rows.Scan(
				&m.Id, &m.TenantId, &m.FromSeq, &m.ToSeq, &m.MerkleRootSha256,
				&m.OpenbaoTransitSig, &m.WormObjectUri, &m.WormBundleSha256, &anchoredAt,
			); err != nil {
				return err
			}
			m.AnchoredAt = timestamppb.New(anchoredAt)
			out = append(out, &m)
		}
		return rows.Err()
	})
	return out, err
}

// PendingMerkleSealIntent represents a durable two-phase `PENDING_SEAL` anchor range persisted
// BEFORE external WORM S3 upload so retries always reconcile the exact same `[FromSeq, ToSeq]` (`B19`).
type PendingMerkleSealIntent struct {
	ID              int64
	TenantID        string
	FromSeq         int64
	ToSeq           int64
	MerkleRootSHA   string
	EntryHashes     []string
	TerminalEpochUS int64
}

// ReservePendingMerkleSeal executes Phase 1 of two-phase WORM Merkle anchoring (`B19`).
// If a `PENDING_SEAL` anchor already exists for `tenantID`, it deterministically resumes THAT
// exact `[from_seq, to_seq]` range; otherwise it persists a new `PENDING_SEAL` intent row for
// the next contiguous unanchored range and commits BEFORE any S3/KMS I/O runs.
func (s *Store) ReservePendingMerkleSeal(ctx context.Context, sess SessionContext, tenantID string, maxEntries int) (*PendingMerkleSealIntent, bool, error) {
	if maxEntries <= 0 {
		maxEntries = 256
	}
	var intent *PendingMerkleSealIntent
	var nonePending bool

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, lErr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('merkle_anchor:' || $1::TEXT))`, tenantID); lErr != nil {
			return lErr
		}

		// 1. Resume any previously reserved `PENDING_SEAL` intent first (`B19`).
		var (
			pendingID      int64
			pendingFrom    int64
			pendingTo      int64
			pendingRootSHA string
		)
		pErr := tx.QueryRow(ctx, `
			SELECT id, from_seq, to_seq, merkle_root_sha256
			  FROM public.audit_merkle_anchors
			 WHERE tenant_id = $1::UUID
			   AND upper(seal_status) = 'PENDING_SEAL'
			 ORDER BY from_seq ASC
			 LIMIT 1
		`, tenantID).Scan(&pendingID, &pendingFrom, &pendingTo, &pendingRootSHA)
		if pErr != nil && !errors.Is(pErr, pgx.ErrNoRows) {
			return pErr
		}
		if pErr == nil {
			rows, qErr := tx.Query(ctx, `
				SELECT tenant_seq, entry_hash, occurred_epoch_us
				  FROM public.audit_ledger
				 WHERE tenant_id = $1::UUID
				   AND tenant_seq >= $2
				   AND tenant_seq <= $3
				 ORDER BY tenant_seq ASC
			`, tenantID, pendingFrom, pendingTo)
			if qErr != nil {
				return qErr
			}
			var hashes []string
			var termUS int64
			expected := pendingFrom
			for rows.Next() {
				var seq, occUS int64
				var eh string
				if sErr := rows.Scan(&seq, &eh, &occUS); sErr != nil {
					rows.Close()
					return sErr
				}
				if seq != expected {
					rows.Close()
					return fmt.Errorf("audit_ledger sequence gap in pending seal [%d..%d] at %d", pendingFrom, pendingTo, expected)
				}
				hashes = append(hashes, eh)
				termUS = occUS
				expected++
			}
			if rErr := rows.Err(); rErr != nil {
				rows.Close()
				return rErr
			}
			rows.Close()
			intent = &PendingMerkleSealIntent{
				ID:              pendingID,
				TenantID:        tenantID,
				FromSeq:         pendingFrom,
				ToSeq:           pendingTo,
				MerkleRootSHA:   pendingRootSHA,
				EntryHashes:     hashes,
				TerminalEpochUS: termUS,
			}
			return nil
		}

		// 2. No pending seal exists; compute next contiguous unanchored range after latest SEALED row.
		var lastAnchored int64
		if qErr := tx.QueryRow(ctx, `
			SELECT COALESCE(MAX(to_seq), 0)
			  FROM public.audit_merkle_anchors
			 WHERE tenant_id = $1::UUID
			   AND upper(seal_status) = 'SEALED'
		`, tenantID).Scan(&lastAnchored); qErr != nil {
			return qErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT tenant_seq, entry_hash, occurred_epoch_us
			  FROM public.audit_ledger
			 WHERE tenant_id = $1::UUID
			   AND tenant_seq > $2
			 ORDER BY tenant_seq ASC
			 LIMIT $3
		`, tenantID, lastAnchored, maxEntries)
		if qErr != nil {
			return qErr
		}
		var (
			fromSeq         int64
			hashes          []string
			terminalEpochUS int64
		)
		expected := lastAnchored + 1
		for rows.Next() {
			var seq, occUS int64
			var eh string
			if sErr := rows.Scan(&seq, &eh, &occUS); sErr != nil {
				rows.Close()
				return sErr
			}
			if seq != expected {
				rows.Close()
				return fmt.Errorf("audit_ledger sequence gap at tenant %s: expected %d, got %d", tenantID, expected, seq)
			}
			if fromSeq == 0 {
				fromSeq = seq
			}
			hashes = append(hashes, eh)
			terminalEpochUS = occUS
			expected++
		}
		if rErr := rows.Err(); rErr != nil {
			rows.Close()
			return rErr
		}
		rows.Close()

		if len(hashes) == 0 {
			nonePending = true
			return nil
		}
		toSeq := fromSeq + int64(len(hashes)) - 1
		merkleRoot, mErr := audit.ComputeMerkleRoot(hashes)
		if mErr != nil {
			return fmt.Errorf("compute merkle root for pending seal: %w", mErr)
		}

		var reservedID int64
		if iErr := tx.QueryRow(ctx, `
			INSERT INTO public.audit_merkle_anchors (
				tenant_id, from_seq, to_seq, merkle_root_sha256,
				openbao_transit_sig, worm_object_uri, worm_bundle_sha256,
				seal_status, pending_seal_from_seq, pending_seal_to_seq
			) VALUES (
				$1::UUID, $2, $3, $4,
				'', '', repeat('0', 64),
				'PENDING_SEAL', $2, $3
			)
			RETURNING id
		`, tenantID, fromSeq, toSeq, merkleRoot).Scan(&reservedID); iErr != nil {
			return iErr
		}

		intent = &PendingMerkleSealIntent{
			ID:              reservedID,
			TenantID:        tenantID,
			FromSeq:         fromSeq,
			ToSeq:           toSeq,
			MerkleRootSHA:   merkleRoot,
			EntryHashes:     hashes,
			TerminalEpochUS: terminalEpochUS,
		}
		return nil
	})
	return intent, nonePending, err
}

// FinalizePendingMerkleSeal atomically transitions a `PENDING_SEAL` anchor row to `SEALED`
// once the immutable WORM object upload and OpenBao Transit signature succeed (`B19`).
func (s *Store) FinalizePendingMerkleSeal(
	ctx context.Context,
	sess SessionContext,
	tenantID string,
	fromSeq, toSeq int64,
	transitSig, wormObjectURI, wormBundleSHA256 string,
) (*v1.MerkleAnchorView, error) {
	var saved v1.MerkleAnchorView
	var anchoredAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			UPDATE public.audit_merkle_anchors
			   SET openbao_transit_sig = $4,
			       worm_object_uri     = $5,
			       worm_bundle_sha256  = $6,
			       seal_status         = 'SEALED',
			       sealed_at           = now()
			 WHERE tenant_id = $1::UUID
			   AND from_seq = $2
			   AND to_seq = $3
			   AND upper(seal_status) = 'PENDING_SEAL'
			 RETURNING id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256,
			           openbao_transit_sig, worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
		`, tenantID, fromSeq, toSeq, transitSig, wormObjectURI, wormBundleSHA256).Scan(
			&saved.Id, &saved.TenantId, &saved.FromSeq, &saved.ToSeq, &saved.MerkleRootSha256,
			&saved.OpenbaoTransitSig, &saved.WormObjectUri, &saved.WormBundleSha256, &anchoredAt,
		)
		if errors.Is(qErr, pgx.ErrNoRows) {
			// Idempotent replay if a concurrent worker already transitioned this exact range to SEALED.
			return tx.QueryRow(ctx, `
				SELECT id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256,
				       openbao_transit_sig, worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
				  FROM public.audit_merkle_anchors
				 WHERE tenant_id = $1::UUID
				   AND from_seq = $2
				   AND to_seq = $3
				   AND upper(seal_status) = 'SEALED'
			`, tenantID, fromSeq, toSeq).Scan(
				&saved.Id, &saved.TenantId, &saved.FromSeq, &saved.ToSeq, &saved.MerkleRootSha256,
				&saved.OpenbaoTransitSig, &saved.WormObjectUri, &saved.WormBundleSha256, &anchoredAt,
			)
		}
		return qErr
	})
	if err != nil {
		return nil, err
	}
	saved.AnchoredAt = timestamppb.New(anchoredAt)
	return &saved, nil
}

// ListPendingMerkleSeals returns unfinished `PENDING_SEAL` anchors needing reconciliation (`B19`).
func (s *Store) ListPendingMerkleSeals(ctx context.Context, sess SessionContext, tenantID string) ([]PendingMerkleSealIntent, error) {
	var out []PendingMerkleSealIntent
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256
			  FROM public.audit_merkle_anchors
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND upper(seal_status) = 'PENDING_SEAL'
			 ORDER BY from_seq ASC
		`, strings.TrimSpace(tenantID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var p PendingMerkleSealIntent
			if sErr := rows.Scan(&p.ID, &p.TenantID, &p.FromSeq, &p.ToSeq, &p.MerkleRootSHA); sErr != nil {
				return sErr
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// SealMerkleAnchorWithUpload executes two-phase WORM Merkle anchoring (`B19`):
//  1. Reserves (or resumes) a durable `PENDING_SEAL` intent row for `[from_seq, to_seq]` in tx 1.
//  2. Runs `uploadFn` OUTSIDE the DB transaction to sign & upload the immutable WORM bundle.
//  3. Finalizes `PENDING_SEAL` -> `SEALED` in tx 2.
func (s *Store) SealMerkleAnchorWithUpload(
	ctx context.Context,
	sess SessionContext,
	tenantID string,
	maxEntries int,
	uploadFn func(fromSeq, toSeq int64, hashes []string, terminalEpochUS int64) (*v1.MerkleAnchorView, error),
) (*v1.MerkleAnchorView, bool, error) {
	intent, nonePending, err := s.ReservePendingMerkleSeal(ctx, sess, tenantID, maxEntries)
	if err != nil {
		return nil, false, err
	}
	if nonePending || intent == nil {
		return nil, true, nil
	}
	prepared, uErr := uploadFn(intent.FromSeq, intent.ToSeq, intent.EntryHashes, intent.TerminalEpochUS)
	if uErr != nil {
		return nil, false, uErr
	}
	if prepared.MerkleRootSha256 != "" && prepared.MerkleRootSha256 != intent.MerkleRootSHA {
		return nil, false, fmt.Errorf("merkle root mismatch for pending seal [%d..%d]: expected=%s got=%s",
			intent.FromSeq, intent.ToSeq, intent.MerkleRootSHA, prepared.MerkleRootSha256)
	}
	saved, fErr := s.FinalizePendingMerkleSeal(
		ctx, sess, tenantID,
		intent.FromSeq, intent.ToSeq,
		prepared.OpenbaoTransitSig, prepared.WormObjectUri, prepared.WormBundleSha256,
	)
	if fErr != nil {
		return nil, false, fErr
	}
	return saved, false, nil
}

func (s *Store) ListUnanchoredAuditEntryHashes(ctx context.Context, sess SessionContext, tenantID string, maxEntries int) (fromSeq int64, hashes []string, err error) {
	if maxEntries <= 0 {
		maxEntries = 256
	}
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var lastAnchored int64
		if qErr := tx.QueryRow(ctx, `
			SELECT COALESCE(MAX(to_seq), 0)
			  FROM public.audit_merkle_anchors
			 WHERE tenant_id = $1::UUID
			   AND upper(seal_status) = 'SEALED'
		`, tenantID).Scan(&lastAnchored); qErr != nil {
			return qErr
		}
		rows, qErr := tx.Query(ctx, `
			SELECT tenant_seq, entry_hash
			  FROM public.audit_ledger
			 WHERE tenant_id = $1::UUID
			   AND tenant_seq > $2
			 ORDER BY tenant_seq ASC
			 LIMIT $3
		`, tenantID, lastAnchored, maxEntries)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		expected := lastAnchored + 1
		for rows.Next() {
			var seq int64
			var eh string
			if sErr := rows.Scan(&seq, &eh); sErr != nil {
				return sErr
			}
			if seq != expected {
				return fmt.Errorf("audit_ledger sequence gap at tenant %s: expected %d, got %d", tenantID, expected, seq)
			}
			if fromSeq == 0 {
				fromSeq = seq
			}
			hashes = append(hashes, eh)
			expected++
		}
		return rows.Err()
	})
	return fromSeq, hashes, err
}

func (s *Store) ListAuditEntryHashesInRange(ctx context.Context, sess SessionContext, tenantID string, fromSeq, toSeq int64) ([]string, error) {
	var out []string
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT tenant_seq, entry_hash
			  FROM public.audit_ledger
			 WHERE tenant_id = $1::UUID
			   AND tenant_seq >= $2
			   AND tenant_seq <= $3
			 ORDER BY tenant_seq ASC
		`, tenantID, fromSeq, toSeq)
		if err != nil {
			return err
		}
		defer rows.Close()
		expected := fromSeq
		for rows.Next() {
			var seq int64
			var eh string
			if sErr := rows.Scan(&seq, &eh); sErr != nil {
				return sErr
			}
			if seq != expected {
				return fmt.Errorf("audit_ledger gap in range [%d, %d] at %d", fromSeq, toSeq, expected)
			}
			out = append(out, eh)
			expected++
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) InsertMerkleAnchor(ctx context.Context, sess SessionContext, anchor *v1.MerkleAnchorView) (*v1.MerkleAnchorView, error) {
	var saved v1.MerkleAnchorView
	var anchoredAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			INSERT INTO public.audit_merkle_anchors (
				tenant_id, from_seq, to_seq, merkle_root_sha256,
				openbao_transit_sig, worm_object_uri, worm_bundle_sha256,
				seal_status, sealed_at
			) VALUES (
				$1::UUID, $2, $3, $4,
				$5, $6, $7,
				'SEALED', now()
			)
			ON CONFLICT (tenant_id, from_seq) DO NOTHING
			RETURNING id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256,
			          openbao_transit_sig, worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
		`,
			anchor.TenantId, anchor.FromSeq, anchor.ToSeq, anchor.MerkleRootSha256,
			anchor.OpenbaoTransitSig, anchor.WormObjectUri, anchor.WormBundleSha256,
		).Scan(
			&saved.Id, &saved.TenantId, &saved.FromSeq, &saved.ToSeq, &saved.MerkleRootSha256,
			&saved.OpenbaoTransitSig, &saved.WormObjectUri, &saved.WormBundleSha256, &anchoredAt,
		)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return tx.QueryRow(ctx, `
				SELECT id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256,
				       openbao_transit_sig, worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
				  FROM public.audit_merkle_anchors
				 WHERE tenant_id = $1::UUID AND from_seq = $2
			`, anchor.TenantId, anchor.FromSeq).Scan(
				&saved.Id, &saved.TenantId, &saved.FromSeq, &saved.ToSeq, &saved.MerkleRootSha256,
				&saved.OpenbaoTransitSig, &saved.WormObjectUri, &saved.WormBundleSha256, &anchoredAt,
			)
		}
		return qErr
	})
	if err != nil {
		return nil, err
	}
	saved.AnchoredAt = timestamppb.New(anchoredAt)
	return &saved, nil
}

func (s *Store) GetMerkleAnchorAndEntryForSeq(ctx context.Context, sess SessionContext, tenantID string, seq int64) (*v1.MerkleAnchorView, audit.Entry, error) {
	var m v1.MerkleAnchorView
	var anchoredAt time.Time
	var e audit.Entry
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if aErr := tx.QueryRow(ctx, `
			SELECT id, tenant_id::TEXT, from_seq, to_seq, merkle_root_sha256,
			       openbao_transit_sig, worm_object_uri, COALESCE(worm_bundle_sha256, ''), anchored_at
			  FROM public.audit_merkle_anchors
			 WHERE tenant_id = $1::UUID
			   AND from_seq <= $2
			   AND to_seq >= $2
			   AND upper(seal_status) = 'SEALED'
			 ORDER BY id ASC
			 LIMIT 1
		`, tenantID, seq).Scan(
			&m.Id, &m.TenantId, &m.FromSeq, &m.ToSeq, &m.MerkleRootSha256,
			&m.OpenbaoTransitSig, &m.WormObjectUri, &m.WormBundleSha256, &anchoredAt,
		); aErr != nil {
			return aErr
		}
		return tx.QueryRow(ctx, `
			SELECT tenant_id::TEXT, tenant_seq, actor_pseudonym_id::TEXT, actor_kind,
			       action, target_uri, spicedb_zed_token, opa_decision_id, trace_id,
			       jcs_payload_sha256, stored_payload_sha256, tenant_kek_forensic_envelope::TEXT,
			       openbao_transit_hmac, occurred_epoch_us, prev_hash, entry_hash
			  FROM public.audit_ledger
			 WHERE tenant_id = $1::UUID AND tenant_seq = $2
		`, tenantID, seq).Scan(
			&e.TenantID, &e.TenantSeq, &e.ActorPseudonymID, &e.ActorKind,
			&e.Action, &e.TargetURI, &e.SpiceDBZedToken, &e.OPADecisionID, &e.TraceID,
			&e.JCSPayloadSHA256, &e.StoredPayloadSHA256, &e.TenantKEKForensicEnvelope,
			&e.OpenBaoTransitHMAC, &e.OccurredEpochUS, &e.PrevHash, &e.EntryHash,
		)
	})
	if err != nil {
		return nil, audit.Entry{}, err
	}
	m.AnchoredAt = timestamppb.New(anchoredAt)
	return &m, e, nil
}

func (s *Store) GetMerkleAnchorContainingSeq(ctx context.Context, sess SessionContext, tenantID string, seq int64) (*v1.MerkleAnchorView, string, error) {
	m, e, err := s.GetMerkleAnchorAndEntryForSeq(ctx, sess, tenantID, seq)
	if err != nil {
		return nil, "", err
	}
	return m, e.EntryHash, nil
}

// ConsumeCapabilityJTI atomically claims a single-use capability JTI in PostgreSQL,
// returning `false` on any replay attempt across any control-plane replica.
func (s *Store) ConsumeCapabilityJTI(ctx context.Context, sess SessionContext, tenantID, jti string, expiresAt time.Time) (bool, error) {
	return s.ConsumeCapabilityJTIIdempotent(ctx, sess, tenantID, jti, "", expiresAt, false)
}

// ConsumeCapabilityJTIIdempotent atomically records a capability JTI bound to `agentExecID`
// in PostgreSQL `consumed_capability_tokens`. When `allowSameExecRetry == true` and `agentExecID`
// is a canonical UUID, retries by the exact same `agent_execution_id` before `expires_at` succeed
// idempotently (`M3H-Q3`), whereas cross-execution or unbound replays return `false`.
func (s *Store) ConsumeCapabilityJTIIdempotent(
	ctx context.Context,
	sess SessionContext,
	tenantID, jti, agentExecID string,
	expiresAt time.Time,
	allowSameExecRetry bool,
) (bool, error) {
	if !id.IsUUID(jti) {
		jti = id.CanonicalOrV5("jti", jti)
	}
	trimmedExec := strings.TrimSpace(agentExecID)
	var execParam any
	if id.IsUUID(trimmedExec) {
		execParam = trimmedExec
	} else {
		trimmedExec = ""
	}
	var consumed bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO public.consumed_capability_tokens (tenant_id, jti, agent_execution_id, expires_at)
			VALUES ($1::UUID, $2::UUID, $3, $4)
			ON CONFLICT (tenant_id, jti) DO NOTHING
		`, tenantID, jti, execParam, expiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			consumed = true
			return nil
		}
		if allowSameExecRetry && trimmedExec != "" {
			var existingExec string
			var existingExp time.Time
			qErr := tx.QueryRow(ctx, `
				SELECT COALESCE(agent_execution_id::TEXT, ''), expires_at
				  FROM public.consumed_capability_tokens
				 WHERE tenant_id = $1::UUID AND jti = $2::UUID
			`, tenantID, jti).Scan(&existingExec, &existingExp)
			if qErr == nil && strings.EqualFold(existingExec, trimmedExec) && time.Now().UTC().Before(existingExp) {
				consumed = true
			}
		}
		return nil
	})
	return consumed, err
}
