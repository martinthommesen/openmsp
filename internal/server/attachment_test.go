package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/storage"
	"google.golang.org/protobuf/proto"
)

type firstAttachmentRead struct {
	storage.ObjectStore
	failDelete bool
	once       func() io.ReadCloser
}

func (s *firstAttachmentRead) OpenObject(ctx context.Context, bucket, key string) (io.ReadCloser, storage.ObjectMeta, error) {
	if f := s.once; f != nil {
		s.once = nil
		return f(), storage.ObjectMeta{}, nil
	}
	return s.ObjectStore.OpenObject(ctx, bucket, key)
}

func (s *firstAttachmentRead) DeleteObject(ctx context.Context, bucket, key string) error {
	if s.failDelete {
		return errors.New("storage busy")
	}
	return s.ObjectStore.DeleteObject(ctx, bucket, key)
}

type interruptedAttachment struct{}

func (interruptedAttachment) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestPostgresAttachmentVerification(t *testing.T) {
	st, sess, _ := postgresCommandState(t)
	ctx := postgresWorkerContext(t, sess)
	tenant := sess.WriteTenantID
	cp := NewControlPlaneServer(st)
	ticket, err := cp.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{TenantId: tenant, Title: "Printer fault", Priority: 2, Severity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR}))
	if err != nil {
		t.Fatal(err)
	}
	store := &firstAttachmentRead{ObjectStore: st.ObjectStore}
	st.ObjectStore = store
	const filename = "report.txt"
	const contents = "stored"
	request := func(name string) *connect.Request[v1.CreateAttachmentUploadUrlRequest] {
		return connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
			TenantId: tenant, WorkItemId: ticket.Msg.WorkItem.Id, Filename: filename, IdempotencyKey: name,
			ContentType: "text/plain", ByteSize: int64(len(contents)), Sha256Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(contents))),
		})
	}
	create := func(name string) (string, string) {
		t.Helper()
		grant, err := cp.CreateAttachmentUploadUrl(ctx, request(name))
		if err != nil {
			t.Fatal(err)
		}
		id := grant.Msg.AttachmentId
		file, err := st.PGStore.GetAttachment(ctx, sess, tenant, id)
		key := file.ObjectKey
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PutObject(ctx, store.AttachmentsBucket(), key, []byte(contents), "text/plain"); err != nil {
			t.Fatal(err)
		}
		return id, key
	}
	confirm := func(id string) error {
		_, err := cp.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{TenantId: tenant, AttachmentId: id}))
		return err
	}
	t.Run("stale failure after verification", func(t *testing.T) {
		id, key := create(t.Name())
		// A slower verifier reports a mismatch after a second verifier committed.
		store.once = func() io.ReadCloser {
			if err := confirm(id); err != nil {
				t.Fatal(err)
			}
			return io.NopCloser(strings.NewReader("staler"))
		}
		staleErr := confirm(id)
		if _, err := store.HeadObject(ctx, store.AttachmentsBucket(), key); err != nil {
			t.Fatalf("stale result removed verified object: %v", err)
		}
		if staleErr != nil {
			t.Fatalf("confirmation did not return the committed file: %v", staleErr)
		}
		if _, err := cp.CreateAttachmentDownloadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentDownloadUrlRequest{TenantId: tenant, AttachmentId: id})); err != nil {
			t.Fatalf("download verified object: %v", err)
		}
	})
	t.Run("interrupted read", func(t *testing.T) {
		id, key := create(t.Name())
		store.once = func() io.ReadCloser { return io.NopCloser(interruptedAttachment{}) }
		if err := confirm(id); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("interrupted storage read must be retryable: %v", err)
		}
		if _, err := store.HeadObject(ctx, store.AttachmentsBucket(), key); err != nil {
			t.Fatalf("temporary failure removed pending bytes: %v", err)
		}
		if err := confirm(id); err != nil {
			t.Fatalf("retry after temporary failure: %v", err)
		}
	})
	t.Run("idempotent grant and cleanup", func(t *testing.T) {
		id, key := create(t.Name())
		grant, err := cp.CreateAttachmentUploadUrl(ctx, request(t.Name()))
		if err != nil || grant.Msg.AttachmentId != id || grant.Msg.PresignedPutUrl == "" || strings.Contains(grant.Msg.PresignedPutUrl, filename) {
			t.Fatalf("reservation retry or private path incorrect: %v", err)
		}
		if err := st.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
			var raw []byte
			if err := tx.QueryRow(ctx, `SELECT response_bytes FROM public.command_idempotency_ledger
               WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, t.Name()).Scan(&raw); err != nil {
				return err
			}
			saved := new(v1.CreateAttachmentUploadUrlResponse)
			if err := proto.Unmarshal(raw, saved); err != nil {
				return err
			}
			if !proto.Equal(saved, &v1.CreateAttachmentUploadUrlResponse{AttachmentId: id}) {
				return errors.New("reservation persisted more than its ID")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := confirm(id); err != nil {
			t.Fatal(err)
		}
		replay, err := cp.CreateAttachmentUploadUrl(ctx, request(t.Name()))
		if err != nil || replay.Msg.AlreadyVerified.GetId() != id || replay.Msg.PresignedPutUrl != "" {
			t.Fatalf("a confirmed file must never receive a fresh PUT: %v", err)
		}
		now := time.Now()
		download, err := cp.CreateAttachmentDownloadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentDownloadUrlRequest{TenantId: tenant, AttachmentId: id}))
		if err != nil || deadlineOutsideDownloadWindow(now, download.Msg.ExpiresAt.AsTime()) {
			t.Fatalf("invalid download expiry: %v", err)
		}
		listed, err := cp.ListAttachments(ctx, connect.NewRequest(&v1.ListAttachmentsRequest{TenantId: tenant, WorkItemId: ticket.Msg.WorkItem.Id}))
		if err != nil || !slices.Contains(listed.Msg.DeletableAttachmentIds, id) || listed.Msg.MaxUploadBytes <= 0 || len(listed.Msg.UploadVisibilities) == 0 {
			t.Fatalf("missing ticket controls: %v", err)
		}
		store.failDelete = true
		deleted, err := cp.DeleteAttachment(ctx, connect.NewRequest(&v1.DeleteAttachmentRequest{TenantId: tenant, AttachmentId: id}))
		store.failDelete = false
		if err != nil || !deleted.Msg.CleanupPending || deleted.Msg.AuditSeal == nil {
			t.Fatalf("lost durable delete on storage failure: %v", err)
		}
		if _, err := cp.CreateAttachmentUploadUrl(ctx, request(t.Name())); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("grant for hidden file: %v", err)
		}
		if _, err := cp.CreateAttachmentDownloadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentDownloadUrlRequest{TenantId: tenant, AttachmentId: id})); err == nil {
			t.Fatal("download granted after removal")
		}
		if n, err := st.ReapExpiredPendingAttachmentsAt(ctx, time.Now(), 0); err != nil || n != 1 {
			t.Fatalf("recover hidden attachment: %d %v", n, err)
		}
		if _, err := store.HeadObject(ctx, store.AttachmentsBucket(), key); !errors.Is(err, storage.ErrObjectNotFound) {
			t.Fatalf("reaper left object: %v", err)
		}
		if _, err := cp.CreateAttachmentUploadUrl(ctx, request(t.Name())); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("deleted file resurrected on replay: %v", err)
		}
		// The original PUT was in flight during deletion.
		if err := store.PutObject(ctx, store.AttachmentsBucket(), key, []byte(contents), "text/plain"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ReapExpiredPendingAttachmentsAt(ctx, time.Now().Add(2*time.Hour), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := store.HeadObject(ctx, store.AttachmentsBucket(), key); !errors.Is(err, storage.ErrObjectNotFound) {
			t.Fatalf("late upload survived: %v", err)
		}
	})
	t.Run("concurrent reservations", func(t *testing.T) {
		const attempts = 24
		start := make(chan struct{})
		results := make(chan error, attempts)
		for i := range attempts {
			go func() {
				<-start
				_, err := cp.CreateAttachmentUploadUrl(ctx, request(fmt.Sprintf("quota-%d", i)))
				results <- err
			}()
		}
		close(start)
		var accepted int
		for range attempts {
			err := <-results
			if err == nil {
				accepted++
			} else if connect.CodeOf(err) != connect.CodeResourceExhausted {
				t.Error(err)
			}
		}
		if accepted != 16 {
			t.Errorf("%d concurrent reservations admitted, expected 16", accepted)
		}
	})
}

func deadlineOutsideDownloadWindow(start, expiry time.Time) bool {
	return expiry.Before(start.Add(4*time.Minute)) || expiry.After(time.Now().Add(5*time.Minute))
}
