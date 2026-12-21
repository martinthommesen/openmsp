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
	"google.golang.org/protobuf/types/known/timestamppb"
)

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

func nullableUUID(s string) any {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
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

// FormatAuditTransitFrame builds the deterministic length-prefixed frame signed by
// OpenBao Transit (`openmsp-audit-root`) BEFORE acquiring the Postgres `audit_ledger_heads`
// row lock, eliminating external network calls inside DB `FOR UPDATE` locks while
// binding tenant, actor, action, target, and RFC-8785 JCS SHA-256 digest!
func FormatAuditTransitFrame(tenantID, actorPseudonymID, sqlActorKind, action, targetURI, jcsSHA256 string) []byte {
	var b strings.Builder
	b.WriteString(audit.LengthPrefixedField(tenantID))
	b.WriteString(audit.LengthPrefixedField(actorPseudonymID))
	b.WriteString(audit.LengthPrefixedField(sqlActorKind))
	b.WriteString(audit.LengthPrefixedField(action))
	b.WriteString(audit.LengthPrefixedField(targetURI))
	b.WriteString(audit.LengthPrefixedField(jcsSHA256))
	return []byte(b.String())
}

func auditEnvelopeAAD(tenantID, jcsSHA256 string) []byte {
	return []byte("openmsp.audit.envelope.v1|" + tenantID + "|" + jcsSHA256)
}

func (s *Store) GetStoreEpochID(ctx context.Context) (string, error) {
	var epoch string
	err := s.Pool.QueryRow(ctx, `SELECT store_epoch_id::TEXT FROM public.store_metadata WHERE singleton_key = true`).Scan(&epoch)
	return epoch, err
}

func (s *Store) SetStoreEpochID(ctx context.Context, sess SessionContext, epochID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.store_metadata SET store_epoch_id = $1::UUID, updated_at = now() WHERE singleton_key = true`, epochID)
		return err
	})
}

// UpsertProviderAndRootTenantTx atomically bootstraps the root Provider and its
// `root_infra_tenant_id` in a single transaction (leveraging `DEFERRABLE INITIALLY DEFERRED`
// on `fk_providers_root_infra_tenant`!).
func (s *Store) UpsertProviderAndRootTenant(ctx context.Context, sess SessionContext, prov *v1.Provider, rootTenant *v1.Tenant) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.providers (id, slug, display_name, zitadel_instance_id, root_infra_tenant_id)
			VALUES ($1::UUID, $2, $3, $4, $5::UUID)
			ON CONFLICT (id) DO UPDATE
			   SET display_name = EXCLUDED.display_name,
			       zitadel_instance_id = EXCLUDED.zitadel_instance_id,
			       updated_at = now()
		`, prov.Id, prov.Slug, prov.DisplayName, nullableString(prov.ZitadelInstanceId), nullableUUID(prov.RootInfraTenantId)); err != nil {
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

func upsertTenantTx(ctx context.Context, tx pgx.Tx, t *v1.Tenant) error {
	kekName := t.OpenbaoTransitKekName
	expectedKEK := "tenant-kek-" + t.Id
	if kekName != expectedKEK {
		kekName = expectedKEK
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO public.tenants (
			id, provider_id, slug, display_name, is_provider_root_infra, status,
			zitadel_org_id, openbao_transit_kek_name, default_autonomy_tier,
			llm_routing_policy, autonomy_governance, white_label_config, version
		) VALUES (
			$1::UUID, $2::UUID, $3, $4, $5, 'active',
			$6, $7, $8::autonomy_tier,
			$9::JSONB, $10::JSONB, $11::JSONB, $12
		)
		ON CONFLICT (id) DO UPDATE
		   SET display_name = EXCLUDED.display_name,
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
			var (
				t                         v1.Tenant
				statusStr, tierStr        string
				llmRaw, govRaw, wlRaw     []byte
				createdAt, updatedAt      time.Time
			)
			if err := rows.Scan(
				&t.Id, &t.ProviderId, &t.Slug, &t.DisplayName, &t.IsProviderRootInfra,
				&statusStr, &t.ZitadelOrgId, &t.OpenbaoTransitKekName,
				&tierStr, &llmRaw, &govRaw, &wlRaw, &t.Version, &createdAt, &updatedAt,
			); err != nil {
				return err
			}
			t.Status = v1.TenantStatus_TENANT_STATUS_ACTIVE
			if statusStr == "suspended" {
				t.Status = v1.TenantStatus_TENANT_STATUS_SUSPENDED
			}
			t.DefaultAutonomyTier = FromSQLAutonomyTier(tierStr)
			t.LlmRoutingPolicy = &v1.LlmRoutingPolicy{}
			_ = json.Unmarshal(llmRaw, t.LlmRoutingPolicy)
			t.AutonomyGovernance = &v1.AutonomyGovernancePolicy{}
			_ = json.Unmarshal(govRaw, t.AutonomyGovernance)
			t.WhiteLabelConfig = &v1.WhiteLabelConfig{}
			_ = json.Unmarshal(wlRaw, t.WhiteLabelConfig)
			t.CreatedAt = timestamppb.New(createdAt)
			t.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &t)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) ShredTenant(ctx context.Context, sess SessionContext, tenantID string) error {
	if err := s.KMS.ShredTenantKEK(ctx, tenantID); err != nil {
		return fmt.Errorf("shred OpenBao tenant KEK: %w", err)
	}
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
		_, err := tx.Exec(ctx, `
			UPDATE public.tenants
			   SET status = 'shredded',
			       updated_at = now()
			 WHERE id = $1::UUID
		`, tenantID)
		return err
	})
}

func (s *Store) UpsertTeam(ctx context.Context, sess SessionContext, tm *v1.Team) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.teams (id, tenant_id, slug, display_name, paging_webhook)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5)
			ON CONFLICT (tenant_id, slug) DO UPDATE
			   SET display_name = EXCLUDED.display_name,
			       paging_webhook = EXCLUDED.paging_webhook
		`, tm.Id, tm.TenantId, tm.Slug, tm.DisplayName, nullableString(tm.PagingWebhook))
		return err
	})
}

func (s *Store) GetRootProvider(ctx context.Context) (*v1.Provider, error) {
	sess := SessionContext{ScopeMode: "system_projector"}
	var prov v1.Provider
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, slug, display_name, COALESCE(zitadel_instance_id, ''), COALESCE(root_infra_tenant_id::TEXT, '')
			  FROM public.providers
			 ORDER BY created_at ASC
			 LIMIT 1
		`).Scan(&prov.Id, &prov.Slug, &prov.DisplayName, &prov.ZitadelInstanceId, &prov.RootInfraTenantId)
	})
	if err != nil {
		return nil, err
	}
	return &prov, nil
}

func (s *Store) ListTeams(ctx context.Context, sess SessionContext) ([]*v1.Team, error) {
	var out []*v1.Team
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, slug, display_name, COALESCE(paging_webhook, '')
			  FROM public.teams
			 ORDER BY slug ASC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tm v1.Team
			if err := rows.Scan(&tm.Id, &tm.TenantId, &tm.Slug, &tm.DisplayName, &tm.PagingWebhook); err != nil {
				return err
			}
			out = append(out, &tm)
		}
		return rows.Err()
	})
	return out, err
}

// RegisterSubject stores a wrapped Subject DEK + encrypted profile envelope + blind email HMAC index.
func (s *Store) RegisterSubject(ctx context.Context, sess SessionContext, tenantID, subjectID, externalSub, emailHMAC, displayName, email string, erasureHoldUntil *time.Time) (*v1.ResolvedSubject, error) {
	if subjectID == "" {
		subjectID = id.NewV7()
	}
	wrappedDEK, _, err := s.KMS.GenerateSubjectDEK(ctx, tenantID, subjectID)
	if err != nil {
		return nil, err
	}
	profilePlain, _ := json.Marshal(map[string]string{
		"display_name": displayName,
		"email":        email,
	})
	encProfile, err := s.KMS.SealTenantEnvelope(ctx, tenantID, profilePlain, []byte("openmsp.subject.profile.v1|"+tenantID+"|"+subjectID))
	if err != nil {
		return nil, err
	}

	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.subject_encryption_keys (
				tenant_id, subject_pseudonym_id, external_idp_subject, email_hmac_sha256,
				erasure_hold_until, wrapped_dek_ciphertext, encrypted_profile_jwe, key_state
			) VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6, $7, 'active')
			ON CONFLICT (tenant_id, subject_pseudonym_id) DO UPDATE
			   SET email_hmac_sha256 = EXCLUDED.email_hmac_sha256,
			       wrapped_dek_ciphertext = EXCLUDED.wrapped_dek_ciphertext,
			       encrypted_profile_jwe = EXCLUDED.encrypted_profile_jwe,
			       key_state = 'active'
		`, tenantID, subjectID, nullableString(externalSub), nullableString(emailHMAC), erasureHoldUntil, wrappedDEK, encProfile)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &v1.ResolvedSubject{
		SubjectPseudonymId: subjectID,
		DisplayName:        displayName,
		Email:              email,
	}, nil
}

func (s *Store) ResolveSubject(ctx context.Context, sess SessionContext, tenantID, subjectID string) (*v1.ResolvedSubject, error) {
	var wrapped, encProfile, keyState string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(wrapped_dek_ciphertext, ''), COALESCE(encrypted_profile_jwe, ''), key_state
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID AND subject_pseudonym_id = $2::UUID
		`, tenantID, subjectID).Scan(&wrapped, &encProfile, &keyState)
	})
	if err != nil {
		return nil, err
	}
	if keyState == "shredded" || wrapped == "" || encProfile == "" {
		return &v1.ResolvedSubject{
			SubjectPseudonymId: subjectID,
			DisplayName:        "[GDPR-ERASED-SUBJECT]",
			IsShredded:         true,
		}, nil
	}
	if _, err := s.KMS.UnwrapSubjectDEK(ctx, tenantID, subjectID, wrapped); err != nil {
		return &v1.ResolvedSubject{
			SubjectPseudonymId: subjectID,
			DisplayName:        "[CRYPTO-SHREDDED-SUBJECT]",
			IsShredded:         true,
		}, nil
	}
	pt, err := s.KMS.OpenTenantEnvelope(ctx, tenantID, encProfile, []byte("openmsp.subject.profile.v1|"+tenantID+"|"+subjectID))
	if err != nil {
		return &v1.ResolvedSubject{
			SubjectPseudonymId: subjectID,
			DisplayName:        "[CRYPTO-SHREDDED-SUBJECT]",
			IsShredded:         true,
		}, nil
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
	}, nil
}

func (s *Store) EraseSubjectPersonalData(ctx context.Context, sess SessionContext, tenantID, subjectID string, now time.Time) error {
	s.KMS.EvictSubjectDEK(tenantID, subjectID)
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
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
			return fmt.Errorf("NIS2 forensic hold active until %s", holdUntil.UTC().Format(time.RFC3339))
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
}

func toSQLBlueprintKind(k v1.BlueprintKind) string {
	switch k {
	case v1.BlueprintKind_BLUEPRINT_KIND_RESOURCE_SPEC:
		return "resource_spec"
	case v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION:
		return "work_item_extension"
	case v1.BlueprintKind_BLUEPRINT_KIND_GRAPH_NODE_CLASS:
		return "graph_node_class"
	case v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW:
		return "runbook_workflow"
	default:
		return "catalog_spec"
	}
}

func (s *Store) UpsertBlueprint(ctx context.Context, sess SessionContext, bp *v1.Blueprint) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		status := "published"
		if bp.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT {
			status = "draft"
		} else if bp.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED {
			status = "deprecated"
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO public.blueprints (
				id, provider_id, owner_tenant_id, key, major_version, minor_version,
				kind, title, description, json_schema, ui_form_layout, cel_expressions,
				fulfillment_workflow_name, max_autonomy_tier, gitops_source_ref, status
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5, $6,
				$7::blueprint_kind, $8, $9, $10::JSONB, $11::JSONB, $12::JSONB,
				$13, $14::autonomy_tier, $15, $16
			)
			ON CONFLICT (id) DO UPDATE
			   SET minor_version = EXCLUDED.minor_version,
			       title = EXCLUDED.title,
			       description = EXCLUDED.description,
			       json_schema = EXCLUDED.json_schema,
			       ui_form_layout = EXCLUDED.ui_form_layout,
			       cel_expressions = EXCLUDED.cel_expressions,
			       status = EXCLUDED.status
		`,
			bp.Id, bp.ProviderId, nullableUUID(bp.OwnerTenantId), bp.Key, max(int32(1), bp.MajorVersion), bp.MinorVersion,
			toSQLBlueprintKind(bp.Kind), bp.Title, bp.Description,
			jsonOrEmptyObject(bp.JsonSchema), jsonOrEmptyObject(bp.UiFormLayoutJson), marshalJSONOrEmpty(bp.CelRules),
			nullableString(bp.FulfillmentWorkflowName), ToSQLAutonomyTier(bp.MaxAutonomyTier),
			nullableString(bp.GitopsSourceRef), status,
		)
		return err
	})
}

func (s *Store) ListBlueprints(ctx context.Context, sess SessionContext) ([]*v1.Blueprint, error) {
	var out []*v1.Blueprint
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(owner_tenant_id::TEXT, ''), key,
			       major_version, minor_version, title, description,
			       json_schema::TEXT, ui_form_layout::TEXT, cel_expressions,
			       COALESCE(fulfillment_workflow_name, ''), max_autonomy_tier::TEXT,
			       COALESCE(gitops_source_ref, ''), status
			  FROM public.blueprints
			 ORDER BY key ASC, major_version DESC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				bp                    v1.Blueprint
				celRaw                []byte
				tierStr, statusStr    string
			)
			if err := rows.Scan(
				&bp.Id, &bp.ProviderId, &bp.OwnerTenantId, &bp.Key,
				&bp.MajorVersion, &bp.MinorVersion, &bp.Title, &bp.Description,
				&bp.JsonSchema, &bp.UiFormLayoutJson, &celRaw,
				&bp.FulfillmentWorkflowName, &tierStr,
				&bp.GitopsSourceRef, &statusStr,
			); err != nil {
				return err
			}
			bp.Kind = v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC
			bp.MaxAutonomyTier = FromSQLAutonomyTier(tierStr)
			bp.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
			if statusStr == "draft" {
				bp.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT
			} else if statusStr == "deprecated" {
				bp.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED
			}
			if len(celRaw) > 0 {
				bp.CelRules = &v1.BlueprintCelRules{}
				_ = json.Unmarshal(celRaw, bp.CelRules)
			}
			out = append(out, &bp)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpsertSlaPolicy(ctx context.Context, sess SessionContext, pol *v1.SlaPolicy) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.sla_policies (id, tenant_id, name, tier_code, target_matrix, version)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5::JSONB, $6)
			ON CONFLICT (id) DO UPDATE
			   SET target_matrix = EXCLUDED.target_matrix,
			       version = EXCLUDED.version
		`, pol.Id, pol.TenantId, pol.Name, strings.ToLower(pol.TierCode), marshalJSONOrEmpty(pol.TargetRules), max(int64(1), pol.Version))
		return err
	})
}

func (s *Store) UpsertConnectorBinding(ctx context.Context, sess SessionContext, cb *v1.ConnectorBinding) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.connector_bindings (
				id, tenant_id, connector_type, name, max_source_prio, execution_plane,
				edge_zone, secret_ref_uri, inbound_hmac_ref, config_payload, enabled, version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5, $6,
				$7, $8, $9, $10::JSONB, $11, $12
			)
			ON CONFLICT (id) DO UPDATE
			   SET config_payload = EXCLUDED.config_payload,
			       enabled = EXCLUDED.enabled,
			       version = EXCLUDED.version,
			       updated_at = now()
		`,
			cb.Id, cb.TenantId, cb.ConnectorType, cb.Name, max(int32(1), cb.MaxSourcePrio),
			ToSQLExecutionPlane(cb.ExecutionPlane), nullableString(cb.EdgeZone),
			cb.SecretRefUri, nullableString(cb.InboundHmacRef),
			jsonOrEmptyObject(cb.ConfigPayloadJson), cb.Enabled, max(int64(1), cb.Version),
		)
		return err
	})
}

func EmitWALRelayEventTx(ctx context.Context, tx pgx.Tx, ev WALEventInput) (string, error) {
	eventID := strings.TrimSpace(ev.EventID)
	if eventID == "" {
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

// CreateOrUpsertWorkItem persists a WorkItem + optional ServiceOrderItems + WAL outbox
// event + OpenBao-HMAC-signed JCS Audit Ledger entry atomically inside a single RLS transaction!
func (s *Store) CreateOrUpsertWorkItem(ctx context.Context, sess SessionContext, wi *v1.WorkItem, emitWAL bool, auditIn *AuditAppendInput) (*audit.Entry, error) {
	var sealedEntry *audit.Entry
	var preSignedHMAC, preEncryptedEnvelope, preJCSSHA string
	var sqlActorKind string

	if auditIn != nil {
		_, jcsSHA, err := audit.CanonicalizeJCS(auditIn.ForensicPayload)
		if err != nil {
			return nil, fmt.Errorf("canonicalize audit JCS: %w", err)
		}
		canonicalBytes, _, _ := audit.CanonicalizeJCS(auditIn.ForensicPayload)
		sqlActorKind = ToSQLAuditActorKind(auditIn.ActorKind)
		frame := FormatAuditTransitFrame(auditIn.TenantID, auditIn.ActorPseudonymID, sqlActorKind, auditIn.Action, auditIn.TargetURI, jcsSHA)
		sig, err := s.KMS.SignAuditFrame(ctx, frame)
		if err != nil {
			return nil, fmt.Errorf("sign audit frame via KMS: %w", err)
		}
		ct, err := s.KMS.SealTenantEnvelope(ctx, auditIn.TenantID, canonicalBytes, auditEnvelopeAAD(auditIn.TenantID, jcsSHA))
		if err != nil {
			return nil, fmt.Errorf("encrypt audit forensic envelope via KMS: %w", err)
		}
		envBytes, _ := json.Marshal(map[string]string{"ciphertext": ct})
		preSignedHMAC = sig
		preEncryptedEnvelope = string(envBytes)
		preJCSSHA = jcsSHA
	}

	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		wiID := wi.Id
		if wiID == "" {
			wiID = id.NewV7()
			wi.Id = wiID
		}
		displayKey := strings.TrimSpace(wi.DisplayKey)
		if displayKey == "" {
			if err := tx.QueryRow(ctx, `SELECT app.allocate_display_key($1::UUID, $2::work_item_kind)`, wi.TenantId, ToSQLWorkItemKind(wi.Kind)).Scan(&displayKey); err != nil {
				return fmt.Errorf("allocate display_key: %w", err)
			}
			wi.DisplayKey = displayKey
		}
		impacted := wi.ImpactedCfsUris
		if impacted == nil {
			impacted = []string{}
		}
		prio := wi.Priority
		if prio < 1 || prio > 5 {
			prio = 3
		}
		sqlState := ToSQLLifecycleState(wi.Kind, wi.LifecycleState)
		_, err := tx.Exec(ctx, `
			INSERT INTO public.work_items (
				id, tenant_id, sub_unit_id, kind, display_key, title, description_tokenized_md,
				lifecycle_state, status_change_reason, severity, priority, visibility,
				requester_pseudonym_id, assigned_team_id, assignee_pseudonym_id,
				primary_resource_uri, impacted_cfs_uris, blueprint_id, custom_fields,
				sla_policy_id, temporal_workflow_id, version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4::work_item_kind, $5, $6, $7,
				$8, $9, $10::severity_level, $11, $12::visibility_tier,
				$13::UUID, $14, $15,
				$16, $17, $18, $19::JSONB,
				$20, $21, $22
			)
			ON CONFLICT (id) DO UPDATE
			   SET lifecycle_state = EXCLUDED.lifecycle_state,
			       status_change_reason = EXCLUDED.status_change_reason,
			       title = EXCLUDED.title,
			       version = EXCLUDED.version,
			       updated_at = now()
		`,
			wiID, wi.TenantId, nullableUUID(wi.SubUnitId), ToSQLWorkItemKind(wi.Kind),
			displayKey, wi.Title, wi.DescriptionTokenizedMd,
			sqlState, wi.StatusChangeReason, ToSQLSeverity(wi.Severity), prio, ToSQLVisibility(wi.Visibility),
			wi.RequesterPseudonymId, nullableUUID(wi.AssignedTeamId), nullableUUID(wi.AssigneePseudonymId),
			nullableString(wi.PrimaryResourceUri), impacted, nullableUUID(wi.BlueprintId),
			jsonOrEmptyObject(wi.CustomFieldsJson), nullableUUID(wi.SlaPolicyId),
			nullableString(wi.TemporalWorkflowId), max(int64(1), wi.Version),
		)
		if err != nil {
			return fmt.Errorf("upsert work_item %s: %w", displayKey, err)
		}

		for idx, item := range wi.OrderItems {
			itemID := item.Id
			if itemID == "" || !id.IsUUID(itemID) {
				itemID = id.NewV7()
			}
			code := strings.TrimSpace(item.ItemCode)
			if code == "" {
				code = fmt.Sprintf("item-%d", idx+1)
			}
			actionStr := "add"
			switch item.OrderAction {
			case v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY:
				actionStr = "modify"
			case v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE:
				actionStr = "delete"
			case v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE:
				actionStr = "noChange"
			}
			itemState := ToSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, item.ItemState)
			relies := item.ReliesOnItemCodes
			if relies == nil {
				relies = []string{}
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO public.service_order_items (
					id, tenant_id, order_work_item_id, item_code, order_action, item_state,
					blueprint_id, target_cfs_uri, service_characteristics, relies_on_item_codes
				) VALUES (
					$1::UUID, $2::UUID, $3::UUID, $4, $5, $6,
					$7, $8, $9::JSONB, $10
				)
				ON CONFLICT (tenant_id, order_work_item_id, item_code) DO UPDATE
				   SET item_state = EXCLUDED.item_state,
				       updated_at = now()
			`,
				itemID, wi.TenantId, wiID, code, actionStr, itemState,
				nullableUUID(item.BlueprintId), nullableString(item.TargetCfsUri),
				jsonOrEmptyObject(item.ServiceCharacteristicsJson), relies,
			); err != nil {
				return fmt.Errorf("upsert service_order_item %s: %w", code, err)
			}
		}

		if emitWAL {
			payload, _ := json.Marshal(map[string]any{
				"id":              wi.Id,
				"tenant_id":       wi.TenantId,
				"display_key":     wi.DisplayKey,
				"kind":            int32(wi.Kind),
				"title":           wi.Title,
				"description_md":  wi.DescriptionTokenizedMd,
				"lifecycle_state": FromSQLLifecycleState(sqlState),
				"severity":        int32(wi.Severity),
				"priority":        prio,
				"visibility":      int32(wi.Visibility),
				"version":         max(int64(1), wi.Version),
			})
			if _, err := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      wi.TenantId,
				NATSSubject:   fmt.Sprintf("openmsp.%s.work_items", wi.TenantId),
				Visibility:    wi.Visibility,
				EntityType:    "work_item",
				EntityID:      wi.Id,
				EntityVersion: max(int64(1), wi.Version),
				Operation:     "upsert",
				PayloadJSON:   payload,
				CEType:        "io.openmsp.v1.work_item.upserted",
			}); err != nil {
				return fmt.Errorf("emit wal_relay_event: %w", err)
			}
		}

		if auditIn != nil {
			e, err := insertPreSignedAuditTx(ctx, tx, *auditIn, sqlActorKind, preJCSSHA, preEncryptedEnvelope, preSignedHMAC)
			if err != nil {
				return err
			}
			sealedEntry = &e
		}
		return nil
	})
	return sealedEntry, err
}

func (s *Store) ListWorkItems(ctx context.Context, sess SessionContext) ([]*v1.WorkItem, error) {
	var out []*v1.WorkItem
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, kind::TEXT, display_key, title, description_tokenized_md,
			       lifecycle_state, severity::TEXT, priority, visibility::TEXT,
			       requester_pseudonym_id::TEXT, COALESCE(assigned_team_id::TEXT, ''),
			       COALESCE(assignee_pseudonym_id::TEXT, ''), COALESCE(primary_resource_uri, ''),
			       impacted_cfs_uris, COALESCE(blueprint_id::TEXT, ''), version, created_at, updated_at
			  FROM public.work_items
			 ORDER BY priority ASC, display_key ASC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				wi                                   v1.WorkItem
				kindStr, sqlState, sevStr, visStr    string
				createdAt, updatedAt                 time.Time
			)
			if err := rows.Scan(
				&wi.Id, &wi.TenantId, &kindStr, &wi.DisplayKey, &wi.Title, &wi.DescriptionTokenizedMd,
				&sqlState, &sevStr, &wi.Priority, &visStr,
				&wi.RequesterPseudonymId, &wi.AssignedTeamId,
				&wi.AssigneePseudonymId, &wi.PrimaryResourceUri,
				&wi.ImpactedCfsUris, &wi.BlueprintId, &wi.Version, &createdAt, &updatedAt,
			); err != nil {
				return err
			}
			wi.Kind = FromSQLWorkItemKind(kindStr)
			wi.LifecycleState = FromSQLLifecycleState(sqlState)
			wi.Severity = FromSQLSeverity(sevStr)
			wi.Visibility = FromSQLVisibility(visStr)
			wi.CreatedAt = timestamppb.New(createdAt)
			wi.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &wi)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) VerifyOpenWorkItemForJIT(ctx context.Context, sess SessionContext, providerID, tenantID, workItemID string) (bool, error) {
	var ok bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT app.verify_open_work_item_for_jit($1::UUID, $2::UUID, $3::UUID)`, providerID, tenantID, workItemID).Scan(&ok)
	})
	return ok, err
}

// CreateApprovalRequestAndDecisions exercises Four-Eyes + "Modify & Re-Validate" SQL triggers in PostgreSQL 17!
func (s *Store) CreateApprovalRequest(ctx context.Context, sess SessionContext, apr *v1.ApprovalRequestSummary, idempotencyKey string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		expiresAt := time.Now().UTC().Add(45 * time.Minute)
		if apr.ExpiresAt != nil {
			expiresAt = apr.ExpiresAt.AsTime()
		}
		targetURIs := apr.TargetResourceUris
		if targetURIs == nil {
			targetURIs = []string{}
		}
		var reqCFS []string
		requireClient := false
		fallbackRel := "tenant_org#approve_tier2_remediation"
		if apr.Quorum != nil {
			reqCFS = apr.Quorum.AllProductionCfsUris
			requireClient = apr.Quorum.RequireClientProdCosign
			if apr.Quorum.FallbackSpicedbRelation != "" {
				fallbackRel = apr.Quorum.FallbackSpicedbRelation
			}
		}
		if reqCFS == nil {
			reqCFS = []string{}
		}
		if idempotencyKey == "" {
			idempotencyKey = "apr-idem-" + apr.Id
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO public.approval_requests (
				id, tenant_id, subject_kind, work_item_id, agent_execution_id,
				requester_pseudonym_id, mcp_tool_name, current_payload, current_payload_jcs_sha256,
				target_resource_uris, required_cfs_quorum_uris, require_client_prod_cosign,
				fallback_spicedb_object, blast_radius_report, opa_decision_trace,
				status, idempotency_key, expires_at
			) VALUES (
				$1::UUID, $2::UUID, 'agent_mcp_action', $3, $4,
				$5::UUID, $6, $7::JSONB, $8,
				$9, $10, $11,
				$12, $13::JSONB, $14::JSONB,
				'pending', $15, $16
			)
			ON CONFLICT (id) DO NOTHING
		`,
			apr.Id, apr.TenantId, nullableUUID(apr.WorkItemId), nullableUUID(apr.AgentExecutionId),
			apr.RequesterPseudonymId, nullableString(apr.McpToolName),
			jsonOrEmptyObject(apr.CurrentPayloadJson), apr.CurrentPayloadJcsSha256,
			targetURIs, reqCFS, requireClient,
			fallbackRel, jsonOrEmptyObject(apr.BlastRadiusReportJson), jsonOrEmptyObject(apr.OpaDecisionTraceJson),
			idempotencyKey, expiresAt,
		)
		return err
	})
}

func (s *Store) ModifyApprovalPayload(ctx context.Context, sess SessionContext, tenantID, approvalID, modifierPseudonymID, newPayloadJSON, newJCSSHA256 string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE public.approval_requests
			   SET current_payload = $3::JSONB,
			       current_payload_jcs_sha256 = $4,
			       last_modifier_pseudonym_id = $5::UUID
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND status = 'pending'
		`, tenantID, approvalID, []byte(newPayloadJSON), newJCSSHA256, modifierPseudonymID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("approval request not found or not pending")
		}
		return nil
	})
}

func (s *Store) CastApprovalDecision(ctx context.Context, sess SessionContext, tenantID, approvalID, approverID, requesterID, expectedJCSSHA256 string, isClientRole, approved bool, reason string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO public.approval_decisions (
				id, tenant_id, approval_request_id, approver_pseudonym_id, requester_pseudonym_id,
				approved_payload_jcs_sha256, approver_is_client_role, approved, decision_reason
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID,
				$6, $7, $8, $9
			)
		`, id.NewV7(), tenantID, approvalID, approverID, requesterID, expectedJCSSHA256, isClientRole, approved, reason)
		return err
	})
}

// ConsumeCapabilityJTI atomically claims a single-use capability JTI in PostgreSQL,
// returning `false` on any replay attempt.
func (s *Store) ConsumeCapabilityJTI(ctx context.Context, sess SessionContext, tenantID, jti string, expiresAt time.Time) (bool, error) {
	var consumed bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO public.consumed_capability_tokens (tenant_id, jti, expires_at)
			VALUES ($1::UUID, $2::UUID, $3)
			ON CONFLICT (tenant_id, jti) DO NOTHING
		`, tenantID, jti, expiresAt)
		if err != nil {
			return err
		}
		consumed = tag.RowsAffected() == 1
		return nil
	})
	return consumed, err
}

func insertPreSignedAuditTx(ctx context.Context, tx pgx.Tx, in AuditAppendInput, sqlActorKind, jcsSHA, envelopeJSON, transitHMAC string) (audit.Entry, error) {
	var e audit.Entry
	e.TenantID = in.TenantID
	e.ActorPseudonymID = in.ActorPseudonymID
	e.ActorKind = sqlActorKind
	e.Action = in.Action
	e.TargetURI = in.TargetURI
	e.SpiceDBZedToken = in.SpiceDBZedToken
	e.OPADecisionID = in.OPADecisionID
	e.TraceID = in.TraceID
	e.JCSPayloadSHA256 = jcsSHA
	e.OpenBaoTransitHMAC = transitHMAC

	// Note: `trg_audit_ledger_seal` overwrites `tenant_seq`, `prev_hash`, `occurred_epoch_us`,
	// `stored_payload_sha256`, and `entry_hash` atomically in PL/pgSQL!
	err := tx.QueryRow(ctx, `
		INSERT INTO public.audit_ledger (
			tenant_id, tenant_seq, actor_pseudonym_id, actor_kind, action, target_uri,
			spicedb_zed_token, opa_decision_id, trace_id, jcs_payload_sha256,
			stored_payload_sha256, tenant_kek_forensic_envelope, openbao_transit_hmac,
			occurred_epoch_us, prev_hash, entry_hash
		) VALUES (
			$1::UUID, 0, $2::UUID, $3, $4, $5,
			$6, $7, $8, $9,
			'', $10::JSONB, $11,
			0, '', ''
		)
		RETURNING tenant_seq, stored_payload_sha256, tenant_kek_forensic_envelope::TEXT,
		          occurred_epoch_us, prev_hash, entry_hash
	`,
		in.TenantID, in.ActorPseudonymID, sqlActorKind, in.Action, in.TargetURI,
		in.SpiceDBZedToken, in.OPADecisionID, in.TraceID, jcsSHA,
		[]byte(envelopeJSON), transitHMAC,
	).Scan(
		&e.TenantSeq, &e.StoredPayloadSHA256, &e.TenantKEKForensicEnvelope,
		&e.OccurredEpochUS, &e.PrevHash, &e.EntryHash,
	)
	if err != nil {
		return audit.Entry{}, fmt.Errorf("insert audit_ledger: %w", err)
	}
	return e, nil
}

func (s *Store) AppendAuditEntry(ctx context.Context, sess SessionContext, in AuditAppendInput) (audit.Entry, error) {
	canonicalBytes, jcsSHA, err := audit.CanonicalizeJCS(in.ForensicPayload)
	if err != nil {
		return audit.Entry{}, err
	}
	sqlActorKind := ToSQLAuditActorKind(in.ActorKind)
	frame := FormatAuditTransitFrame(in.TenantID, in.ActorPseudonymID, sqlActorKind, in.Action, in.TargetURI, jcsSHA)
	sig, err := s.KMS.SignAuditFrame(ctx, frame)
	if err != nil {
		return audit.Entry{}, err
	}
	ct, err := s.KMS.SealTenantEnvelope(ctx, in.TenantID, canonicalBytes, auditEnvelopeAAD(in.TenantID, jcsSHA))
	if err != nil {
		return audit.Entry{}, err
	}
	envBytes, _ := json.Marshal(map[string]string{"ciphertext": ct})

	var entry audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var txErr error
		entry, txErr = insertPreSignedAuditTx(ctx, tx, in, sqlActorKind, jcsSHA, string(envBytes), sig)
		return txErr
	})
	return entry, err
}

// VerifyAuditChain verifies BOTH the sequential PostgreSQL length-prefixed SHA-256 hash chain
// AND every entry's OpenBao Transit HMAC (`openmsp-audit-root`)!
// Note: Even after `ShredTenant` destroys `tenant-kek-<tenantID>`, the metadata hash chain
// AND OpenBao Transit HMACs remain 100% verifiable for NIS2/DORA auditors while forensic
// ciphertext envelopes are permanently undecryptable!
func (s *Store) VerifyAuditChain(ctx context.Context, sess SessionContext, tenantID string) (chainIntact bool, hmacsVerified bool, count int64, firstCorruptedSeq int64, err error) {
	var entries []audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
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
		return false, false, 0, 0, err
	}

	expectedPrev := audit.GenesisPrevHash
	for idx, e := range entries {
		expectedSeq := int64(idx + 1)
		storedSum := sha256.Sum256([]byte(e.TenantKEKForensicEnvelope))
		expectedStoredSHA := hex.EncodeToString(storedSum[:])
		if e.TenantSeq != expectedSeq || e.PrevHash != expectedPrev || e.StoredPayloadSHA256 != expectedStoredSHA {
			return false, false, int64(idx), e.TenantSeq, nil
		}
		if audit.ComputeEntryHash(e) != e.EntryHash {
			return false, false, int64(idx), e.TenantSeq, nil
		}
		frame := FormatAuditTransitFrame(e.TenantID, e.ActorPseudonymID, e.ActorKind, e.Action, e.TargetURI, e.JCSPayloadSHA256)
		validHMAC, vErr := s.KMS.VerifyAuditFrame(ctx, frame, e.OpenBaoTransitHMAC)
		if vErr != nil || !validHMAC {
			return true, false, int64(idx), e.TenantSeq, vErr
		}
		expectedPrev = e.EntryHash
	}
	return true, true, int64(len(entries)), 0, nil
}
