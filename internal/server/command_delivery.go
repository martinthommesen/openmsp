package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

// These requests describe repeatable changes. Never persist credentials,
// bearer tokens, or relative grant durations in a delivery.
type commandDelivery struct {
	EventID string          `json:"event_id,omitempty"`
	Role    string          `json:"role,omitempty"`
	Alarm   string          `json:"alarm,omitempty"`
	SLA     *sla.Escalation `json:"sla,omitempty"`
	Action  string          `json:"action"`
	authz.Changes
	Actor        string     `json:"actor,omitempty"`
	Ticket       string     `json:"ticket,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	MaxAllowedAt *time.Time `json:"max_allowed_at,omitempty"`
	Team         string     `json:"team,omitempty"`
	Unit         string     `json:"unit,omitempty"`
	ObjectKey    string     `json:"object_key,omitempty"`
}

func (s *State) submitDelivery(ctx context.Context, tenant string, d commandDelivery) error {
	if s.PGStore == nil {
		return s.applyDelivery(ctx, tenant, d)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	order := postgres.TenantOrder
	if d.Action == "evaluate_page" {
		order = postgres.Independent
	}
	ready, err := s.PGStore.QueueDelivery(ctx, tenant, order, raw)
	if err != nil {
		return err
	}
	providerID, _ := s.ProviderIDs()
	return s.PGStore.DeliverCommand(ctx, providerID, ready, s.deliverCommand)
}

func (s *State) updateRelationships(ctx context.Context, tenant string, rels []authz.Relationship, remove bool) error {
	changes := authz.Changes{Touch: rels}
	if remove {
		changes = authz.Changes{Delete: rels}
	}
	return s.writeRelationships(ctx, tenant, changes)
}

// Keep mixed updates atomic up to SpiceDB's default limit. Larger imports
// use ordered, individually retryable batches. Finish removals first.
func (s *State) writeRelationships(ctx context.Context, tenant string, changes authz.Changes) error {
	if s.PGStore == nil {
		// Without durable recovery, the whole change must succeed or fail.
		if len(changes.Touch)+len(changes.Delete) == 0 {
			return nil
		}
		return s.submitDelivery(ctx, tenant, commandDelivery{Action: "write_relationships", Changes: changes})
	}
	const batchSize = 1000
	for len(changes.Delete)+len(changes.Touch) > 0 {
		deletes := min(len(changes.Delete), batchSize)
		touches := min(len(changes.Touch), batchSize-deletes)
		batch := authz.Changes{Delete: changes.Delete[:deletes], Touch: changes.Touch[:touches]}
		if err := s.submitDelivery(ctx, tenant, commandDelivery{Action: "write_relationships", Changes: batch}); err != nil {
			return err
		}
		changes.Delete = changes.Delete[deletes:]
		changes.Touch = changes.Touch[touches:]
	}
	return nil
}

func (s *State) grantJIT(ctx context.Context, tenant, actor, ticket string, expires, ceiling time.Time) error {
	return s.submitDelivery(ctx, tenant, commandDelivery{Action: "grant_jit", Actor: actor, Ticket: ticket, ExpiresAt: &expires, MaxAllowedAt: &ceiling})
}

func (s *State) deliverCommand(ctx context.Context, tenant string, raw []byte) error {
	var d commandDelivery
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return s.applyDelivery(ctx, tenant, d)
}

func (s *State) applyDelivery(ctx context.Context, tenant string, d commandDelivery) error {
	switch d.Action {
	case "jit_tombstone":
		if s.StreamBus == nil || d.EventID == "" {
			return errors.New("cannot publish temporary access revocation")
		}
		_, err := s.StreamBus.PublishScopeTombstone(ctx, d.EventID, tenant, "jit_revoked")
		return err
	case "evaluate_page":
		return s.evaluatePage(ctx, tenant, d)
	case "delete_attachment":
		if s.ObjectStore == nil {
			return errors.New("attachment storage unavailable")
		}
		if !strings.HasPrefix(d.ObjectKey, "tenants/"+tenant+"/attachments/") {
			return errors.New("attachment outside tenant prefix")
		}
		return s.ObjectStore.DeleteObject(ctx, s.ObjectStore.AttachmentsBucket(), d.ObjectKey)
	case "shred_tenant":
		prov, _ := s.ProviderIDs()
		sess := postgres.SessionContext{ScopeMode: "platform_admin", ActorRole: "msp_lead", ProviderID: prov, AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant}
		if err := s.PGStore.CompleteTenantShred(ctx, sess, tenant, s.purgeTenantAttachments); err != nil {
			return err
		}
		if s.StreamBus != nil {
			return s.StreamBus.PurgeTenantSubjects(ctx, tenant)
		}
		return nil
	}
	if s.Authz == nil {
		return errors.New("authorization service unavailable")
	}
	var zed string
	var err error
	switch d.Action {
	case "withdraw_directory_access":
		if !id.IsUUID(d.Actor) || d.EventID == "" {
			return errors.New("invalid directory access revocation")
		}
		zed, err = s.Authz.RevokeJITElevation(ctx, tenant, d.Actor)
		if err != nil {
			return err
		}
		if err := s.RotateBrowserCacheNonce(ctx, d.Actor); err != nil {
			return err
		}
		if s.StreamBus != nil {
			if _, err := s.StreamBus.PublishScopeTombstone(ctx, d.EventID, tenant, "directory_access_revoked"); err != nil {
				return err
			}
		}
	case "write_relationships":
		zed, err = s.Authz.WriteRelationships(ctx, d.Changes)
	case "grant_jit":
		if d.ExpiresAt == nil || d.MaxAllowedAt == nil || !id.IsUUID(d.Actor) {
			return errors.New("invalid JIT delivery")
		}
		if !time.Now().Before(*d.ExpiresAt) {
			return nil
		}
		zed, err = s.Authz.GrantJITElevation(ctx, tenant, d.Actor, d.Ticket, *d.ExpiresAt, *d.MaxAllowedAt)
	case "revoke_jit":
		zed, err = s.Authz.RevokeJITElevation(ctx, tenant, d.Actor)
	case "revoke_tenant_jit":
		zed, err = s.Authz.RevokeAllTenantJITElevations(ctx, tenant)
	case "purge_team":
		zed, err = s.Authz.PurgeDirectoryObject(ctx, authz.TypeTeam, d.Team)
	case "purge_sub_unit":
		zed, err = s.Authz.PurgeDirectoryObject(ctx, authz.TypeSubUnit, d.Unit)
	case "purge_tenant":
		zed, err = s.Authz.PurgeTenantRelationships(ctx, tenant)
	default:
		return fmt.Errorf("unknown command delivery %q", d.Action)
	}
	if err != nil {
		return err
	}
	s.RecordZedToken(zed)
	if s.PGStore != nil && zed != "" {
		return s.PGStore.RecordDeliveryToken(ctx, zed)
	}
	return nil
}

func (s *State) completeCommand(ctx context.Context, operationID string) error {
	providerID, _ := s.ProviderIDs()
	if err := s.PGStore.DeliverCommand(ctx, providerID, operationID, s.deliverCommand); err != nil {
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("command saved, retry with the same key to confirm delivery: %w", err))
	}
	return nil
}

func (s *State) runCommandRecovery(ctx context.Context, logger *slog.Logger) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		providerID, _ := s.ProviderIDs()
		if err := s.PGStore.RecoverDeliveries(ctx, providerID, s.deliverCommand); err != nil && ctx.Err() == nil {
			logger.Warn("pending command delivery", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
