package server

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func limitCommandPool(t *testing.T, limit int) {
	t.Helper()
	if raw := os.Getenv("OPENMSP_TEST_PG_APP_DSN"); raw != "" {
		u, err := url.Parse(raw)
		if err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
			q := u.Query()
			q.Set("pool_max_conns", strconv.Itoa(limit))
			u.RawQuery = q.Encode()
			t.Setenv("OPENMSP_TEST_PG_APP_DSN", u.String())
		}
	}
}

func postgresCommandState(t *testing.T) (*State, postgres.SessionContext, CallerPrincipal) {
	t.Helper()
	admin, app := os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"), os.Getenv("OPENMSP_TEST_PG_APP_DSN")
	if admin == "" || app == "" {
		t.Skip("run scripts/test-postgres.sh with Docker")
	}
	ctx := t.Context()
	if err := postgres.ApplyMigrations(ctx, admin, firstNonEmptyString(os.Getenv("OPENMSP_TEST_PG_APP_PASSWORD"), "openmsp_app_pass"), firstNonEmptyString(os.Getenv("OPENMSP_TEST_PG_WAL_PASSWORD"), "openmsp_wal_pass"), true, ""); err != nil {
		t.Fatal(err)
	}
	keyring := kms.NewLocalProvider([]byte("0123456789abcdef0123456789abcdef"))
	db, err := postgres.NewStore(ctx, app, keyring)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	tenant, root, prov := id.NewV7(), id.NewV7(), id.NewV7()
	actor := CallerPrincipal{SubjectID: id.NewV7(), Role: "msp_lead"}
	sess := postgres.SessionContext{ScopeMode: "platform_admin", ProviderID: prov, ActorRole: actor.Role, ActorPseudonymID: actor.SubjectID, AuthorizedTenantIDs: []string{tenant, root}, WriteTenantID: root}
	provider := &v1.Provider{Id: prov, RootInfraTenantId: root, Slug: "test-" + prov, DisplayName: "Commands"}
	if err := db.BootstrapProvider(ctx, sess, provider, &v1.Tenant{Id: root, IsProviderRootInfra: true, ProviderId: prov, Slug: "root-" + root, DisplayName: "Provider", Status: v1.TenantStatus_TENANT_STATUS_ACTIVE, Version: 1}, nil); err != nil {
		t.Fatal(err)
	}
	sess.WriteTenantID = tenant
	if err := db.EnsureTenantIfMissing(ctx, sess, &v1.Tenant{Id: tenant, ProviderId: prov, Slug: "test-" + tenant, DisplayName: "Test tenant", Status: v1.TenantStatus_TENANT_STATUS_ACTIVE, Version: 1}); err != nil {
		t.Fatal(err)
	}
	cel, err := blueprint.NewEvaluator()
	if err != nil {
		t.Fatal(err)
	}
	state := &State{PGStore: db, KMS: keyring, CEL: cel, Authz: authz.NewEmbeddedEngine(), ObjectStore: storage.NewMemoryObjectStore("", 0)}
	state.setProviderIDs(provider)
	return state, sess, actor
}

type unavailableAuthz struct{ authz.Engine }

func (unavailableAuthz) WriteRelationships(context.Context, authz.Changes) (string, error) {
	return "", errors.New("authorization service offline")
}

func TestPostgresCommandCancelledWriteAndFailedDelivery(t *testing.T) {
	state, sess, caller := postgresCommandState(t)
	ctx := t.Context()
	tenant := sess.WriteTenantID
	team := id.NewV7()
	req := &v1.SetTeamMemberRequest{TenantId: tenant, TeamId: team, IdempotencyKey: "member"}
	invoke := func(ctx context.Context, interrupt func()) (*connect.Response[v1.Tenant], error) {
		return runIdempotent(ctx, state, caller, tenant, "membership", req.IdempotencyKey, req, func(ctx context.Context) (*v1.Tenant, error) {
			result := &v1.Tenant{Id: tenant}
			err := state.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `UPDATE public.tenants SET version=version+1 WHERE id=$1 RETURNING version`, tenant).Scan(&result.Version)
			})
			if err != nil {
				return nil, err
			}
			if err := state.updateRelationships(ctx, tenant, []authz.Relationship{{ResourceType: authz.TypeTeam, ResourceID: team, Relation: "member", SubjectType: authz.TypeUser, SubjectID: caller.SubjectID}}, false); err != nil {
				return nil, err
			}
			if interrupt != nil {
				interrupt()
			}
			return result, nil
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, err := invoke(cancelled, cancel); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled after mutation: %v", err)
	}
	saved, err := state.PGStore.GetTenant(ctx, sess, tenant)
	if err != nil || saved.Version != 1 {
		t.Fatalf("command not rolled back: %v %v", saved, err)
	}
	live := state.Authz
	state.Authz = unavailableAuthz{live}
	if _, err := invoke(ctx, nil); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("outage: %v", err)
	}
	state.Authz = live
	for range 2 {
		res, err := invoke(ctx, func() { t.Fatal("retried a committed mutation") })
		if err != nil || res.Msg.Version != 2 {
			t.Fatalf("replay: %v %v", res, err)
		}
	}
	members, err := live.LookupRelationSubjects(ctx, authz.TypeTeam, team, "member", authz.TypeUser)
	if err != nil || len(members) != 1 || members[0] != caller.SubjectID {
		t.Fatalf("membership after replay: %v %v", members, err)
	}
}

func TestPostgresDeliveryCompletesTenantOffboarding(t *testing.T) {
	state, sess, caller := postgresCommandState(t)
	ctx := t.Context()
	tenant := sess.WriteTenantID
	key := "tenants/" + tenant + "/attachments/test"
	bucket := state.ObjectStore.AttachmentsBucket()
	if err := state.ObjectStore.PutObject(ctx, bucket, key, []byte("example"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if err := state.PGStore.BeginTenantOffboarding(ctx, sess, sess.AuthorizedTenantIDs[1], 1, true); err == nil {
		t.Fatal("offboarded provider root")
	}
	if err := state.KMS.EnsureTenantKEK(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	_, err := runIdempotent(ctx, state, caller, tenant, "offboard", "key", &v1.Tenant{Id: tenant}, func(ctx context.Context) (*v1.Tenant, error) {
		if err := state.PGStore.BeginTenantOffboarding(ctx, sess, tenant, 1, true); err != nil {
			return nil, err
		}
		if err := state.submitDelivery(ctx, tenant, commandDelivery{Action: "delete_attachment", ObjectKey: key}); err != nil {
			return nil, err
		}
		if err := state.submitDelivery(ctx, tenant, commandDelivery{Action: "shred_tenant"}); err != nil {
			return nil, err
		}
		if err := state.KMS.EnsureTenantKEK(ctx, tenant); err != nil {
			t.Fatalf("shredded before commit: %v", err)
		}
		return &v1.Tenant{Id: tenant, Status: v1.TenantStatus_TENANT_STATUS_SHREDDED}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.ObjectStore.HeadObject(ctx, bucket, key); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("attachment not removed: %v", err)
	}
	row, err := state.PGStore.GetTenant(ctx, sess, tenant)
	if err != nil || row.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
		t.Fatalf("shredding: %v %v", row, err)
	}
	if err := state.KMS.EnsureTenantKEK(ctx, tenant); !errors.Is(err, kms.ErrKeyShredded) {
		t.Fatalf("tenant key remains: %v", err)
	}
}

func TestPostgresSealRetryKeepsOriginalRangeAfterBackgroundRecovery(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	ctx := t.Context()
	tenant := sess.WriteTenantID
	add := func() {
		t.Helper()
		if _, err := st.PGStore.AppendAuditEntry(ctx, sess, postgres.AuditAppendInput{TenantID: tenant, ActorPseudonymID: actor.SubjectID, ActorKind: "human", Action: "record.created", TargetURI: "openmsp://example", ForensicPayload: map[string]any{"new": true}}); err != nil {
			t.Fatal(err)
		}
	}
	add()
	req := &v1.SealMerkleAnchorRequest{TenantId: tenant, MaxBatchEntries: 5, IdempotencyKey: "one-range"}
	live := st.ObjectStore
	st.ObjectStore = &faultInjectingWORMStore{ObjectStore: live, getErr: context.DeadlineExceeded}
	if _, err := st.sealRequestedRange(ctx, actor, tenant, req); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("object outage: %v", err)
	}
	st.ObjectStore = live
	add()
	recovered, empty, err := st.SealTenantMerkleAnchorContext(ctx, tenant, 5)
	if err != nil || empty || recovered.ToSeq != 1 {
		t.Fatalf("recovered wrong range: %v %v", recovered, err)
	}
	replay, err := st.sealRequestedRange(ctx, actor, tenant, req)
	if err != nil || replay.Msg.Anchor.Id != recovered.Id || replay.Msg.Anchor.ToSeq != 1 {
		t.Fatalf("retry sealed a second range: %v %v", replay, err)
	}
	if list, total, err := st.PGStore.ListMerkleAnchors(ctx, sess, tenant, postgres.AnchorWindow{Limit: 2, IncludeTotal: true}); err != nil || len(list) != 1 || total != 1 {
		t.Fatalf("anchors after replay: %v %v", list, err)
	}
}

func postgresWorkerContext(t *testing.T, sess postgres.SessionContext) context.Context {
	t.Helper()
	return WithInternalWorkerCaller(t.Context(), CallerPrincipal{Role: "system_temporal_worker", SubjectID: sess.ActorPseudonymID, BoundTenantID: sess.WriteTenantID})
}

func TestPostgresCreateWorkItemReplaysAfterAuthorizationOutage(t *testing.T) {
	state, sess, _ := postgresCommandState(t)
	cp := NewControlPlaneServer(state)
	ctx := postgresWorkerContext(t, sess)
	tenant := sess.WriteTenantID
	req := connect.NewRequest(&v1.CreateWorkItemRequest{IdempotencyKey: "create", TenantId: tenant, Title: "A response lost after commit", Priority: 1, Severity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL})
	live := state.Authz
	state.Authz = unavailableAuthz{live}
	if _, err := cp.CreateWorkItem(ctx, req); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("expected pending relationship: %v", err)
	}
	state.Authz = live
	a, err := cp.CreateWorkItem(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Msg.GetWorkItem().GetId() == "" || a.Msg.AuditSeal == nil || a.Msg.GetConsistency().GetSpicedbZedToken() == "" {
		t.Fatalf("incomplete receipt: %v", a.Msg)
	}
	state.RecordZedToken("a-later-command")
	b, err := cp.CreateWorkItem(ctx, req)
	if err != nil || !proto.Equal(a.Msg, b.Msg) {
		t.Fatalf("changed receipt %v vs %v: %v", a, b, err)
	}
	req.Msg.Title = "Other"
	if _, err := cp.CreateWorkItem(ctx, req); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected key conflict: %v", err)
	}
	items, err := state.PGStore.ListWorkItems(ctx, sess)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, wi := range items {
		if wi.TenantId == tenant {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("got %d tickets", count)
	}
}

type unavailableTenantShred struct{ kms.Provider }

func (unavailableTenantShred) ShredTenantKEK(context.Context, string) error {
	return errors.New("failed to retire the external tenant key")
}

func TestPostgresShredRetainsAttachmentReferencesUntilCommit(t *testing.T) {
	state, sess, actor := postgresCommandState(t)
	ctx := postgresWorkerContext(t, sess)
	tenant := sess.WriteTenantID
	db := state.PGStore
	item, err := NewControlPlaneServer(state).CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{IdempotencyKey: "item", TenantId: tenant, Title: "Equipment", Priority: 1, Severity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR}))
	if err != nil {
		t.Fatal(err)
	}
	att := &v1.Attachment{Id: id.NewV7(), TenantId: tenant, WorkItemId: item.Msg.WorkItem.Id, UploadedByPseudonymId: actor.SubjectID,
		UploadStatus: attachment.Pending, Filename: "report.txt", ContentType: "text/plain", ByteSize: 1, Visibility: v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER}
	key := attachment.Key(tenant, att.Id)
	if err := db.ReserveAttachment(ctx, sess, att); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.TransitionAttachment(ctx, sess, att, attachment.Verified, "text/plain", nil); err != nil {
		t.Fatal(err)
	}
	bucket := state.ObjectStore.AttachmentsBucket()
	if err := state.ObjectStore.PutObject(ctx, bucket, key, []byte("a"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	cp := NewControlPlaneServer(state)
	request := connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{TenantId: tenant, WorkItemId: item.Msg.WorkItem.Id,
		IdempotencyKey: "before-retirement", Filename: "output.log", ByteSize: 1, ContentType: "text/plain",
		Sha256Digest: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"})
	if _, err := cp.CreateAttachmentUploadUrl(ctx, request); err != nil {
		t.Fatal(err)
	}
	mem, _, _, _, _ := v101StartMemServer(t)
	state.Config, state.TokenAuth = mem.Config, mem.TokenAuth
	_, token := bearerOption(t, state, id.NewV7(), "msp_lead", "")
	human := v101AuthReq(proto.CloneOf(request.Msg), token)
	human.Msg.IdempotencyKey = "operator-upload"
	if _, err := cp.CreateAttachmentUploadUrl(t.Context(), human); err != nil {
		t.Fatal(err)
	}
	if err := db.BeginTenantOffboarding(ctx, sess, tenant, 1, true); err != nil {
		t.Fatal(err)
	}
	// Workers lose tenant access at the start of offboarding. An operator
	// retaining access must also be unable to renew an existing upload.
	if _, err := cp.CreateAttachmentUploadUrl(ctx, request); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("worker renewal during offboarding: %v", err)
	}
	if _, err := cp.CreateAttachmentUploadUrl(t.Context(), human); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("operator renewal during offboarding: %v", err)
	}
	db.KMS = unavailableTenantShred{state.KMS}
	if err := db.CompleteTenantShred(ctx, sess, tenant, state.purgeTenantAttachments); err == nil {
		t.Fatal("offboarding completed during KMS outage")
	}
	if _, err := state.ObjectStore.HeadObject(ctx, bucket, key); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("attachment remained available: %v", err)
	}
	if stored, err := db.GetAttachment(ctx, sess, tenant, att.Id); err != nil || stored.ObjectKey != key {
		t.Fatalf("lost reference before commit: %q %v", stored.ObjectKey, err)
	}
	db.KMS = state.KMS
	if err := db.CompleteTenantShred(ctx, sess, tenant, state.purgeTenantAttachments); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetAttachment(ctx, sess, tenant, att.Id); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("attachment not retired: %v", err)
	}
	// The signer cannot recall an already issued PUT. The final sweep
	// must still find its key after the tenant leaves the directory.
	if err := state.ObjectStore.PutObject(ctx, bucket, key, []byte("a"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ReapExpiredPendingAttachmentsAt(ctx, time.Now().Add(2*time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := state.ObjectStore.HeadObject(ctx, bucket, key); !errors.Is(err, storage.ErrObjectNotFound) {
		t.Fatalf("late PUT remained after offboarding: %v", err)
	}
}
