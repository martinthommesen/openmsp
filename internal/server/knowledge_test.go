package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

type articleClient struct {
	cp     *ControlPlaneServer
	tenant string
	token  string
}

func knowledgeClient(t *testing.T, pg bool) articleClient {
	t.Helper()
	mem, cp, _, _, _ := v101StartMemServer(t)
	tenant := id.DemoTenantOsloLogisticsID
	actor := id.DemoActorAstridID
	if pg {
		st, sess, auth := postgresCommandState(t)
		st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
		tenant, actor = sess.WriteTenantID, auth.SubjectID
		cp = NewControlPlaneServer(st)
	}
	_, token := bearerOption(t, cp.State, actor, "msp_lead", "")
	return articleClient{cp: cp, tenant: tenant, token: token}
}

func (c articleClient) create(t *testing.T, title, body string) *v1.KnowledgeEntry {
	t.Helper()
	r, err := c.cp.UpsertKnowledgeEntry(t.Context(), v101AuthReq(&v1.UpsertKnowledgeEntryRequest{
		TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: title, BodyMarkdown: body, EntryKind: "runbook",
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
	}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return c.get(t, r.Msg.KnowledgeEntryId)
}

func (c articleClient) get(t *testing.T, key string) *v1.KnowledgeEntry {
	t.Helper()
	res, err := c.cp.GetKnowledgeEntry(t.Context(), v101AuthReq(&v1.GetKnowledgeEntryRequest{TenantId: c.tenant, KnowledgeEntryId: key}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.Entry
}

func TestKnowledgeErasure(t *testing.T) {
	for _, mode := range []string{"memory", "postgres"} {
		t.Run(mode, func(t *testing.T) {
			c := knowledgeClient(t, mode == "postgres")
			sub, err := c.cp.UpsertSubject(t.Context(), v101AuthReq(&v1.UpsertSubjectRequest{
				TenantId: c.tenant, Email: "example@ops.test", DisplayName: "Article writer", IdempotencyKey: id.NewV7(),
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			subID := sub.Msg.SubjectPseudonymId
			entry := c.create(t, "Notify {{subject:"+subID+"}}", "Contact {{pii:"+subID+":email}} after recovery")
			review, err := c.cp.GetKnowledgeEntry(t.Context(), v101AuthReq(&v1.GetKnowledgeEntryRequest{
				TenantId: c.tenant, KnowledgeEntryId: entry.Id,
			}, c.token))
			if err != nil || review.Msg.ProviderDraft == nil || strings.Contains(review.Msg.ProviderDraft.Title+review.Msg.ProviderDraft.BodyMarkdown, subID) || !strings.Contains(review.Msg.ProviderDraft.BodyMarkdown, "after recovery") {
				t.Fatalf("provider review did not redact both fields: %v", err)
			}
			unrelated := c.create(t, "Restart database", "Check the replica "+subID)
			db := c.cp.State.PGStore
			sess := postgres.SessionContext{ScopeMode: "system_projector", ProviderID: entry.ProviderId, AuthorizedTenantIDs: []string{c.tenant}, WriteTenantID: c.tenant}
			mustReject := func(article *v1.KnowledgeEntry) {
				t.Helper()
				if db == nil {
					return
				}
				row := postgres.SubjectReferencedKnowledgeRow{ID: article.Id, TenantID: c.tenant, Version: article.Version}
				if err := db.EraseKnowledgeReferences(t.Context(), sess, subID, row, "unexpected", "unexpected", ""); !errors.Is(err, postgres.ErrVersionConflict) {
					t.Fatalf("unrelated erasure accepted: %v", err)
				}
			}
			mustReject(entry)
			if db != nil {
				writer := sess
				writer.ScopeMode = "platform_admin"
				if err := db.WithTx(t.Context(), writer, func(tx pgx.Tx) error {
					_, err := tx.Exec(t.Context(), `UPDATE public.knowledge_entries SET embedding=array_fill(1::real,ARRAY[1024])::vector WHERE id=$1`, entry.Id)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			res, err := c.cp.EraseSubjectPii(t.Context(), v101AuthReq(&v1.EraseSubjectPiiRequest{
				ExpectedProfileVersion: sub.Msg.ProfileVersion,
				TenantId:               c.tenant, IdempotencyKey: id.NewV7(), SubjectPseudonymId: subID, GdprRequestReference: "KB-ERASE",
			}, c.token))
			if err != nil || !res.Msg.DekShredded {
				t.Fatalf("erase: %v %v", res, err)
			}
			got := c.get(t, entry.Id)
			if got.Version != entry.Version+1 || strings.Contains(got.Title+got.BodyTokenizedMarkdown, subID) ||
				!strings.Contains(got.Title, "[ERASED_GDPR_ART17]") || !strings.Contains(got.BodyTokenizedMarkdown, "[ERASED_GDPR_ART17]") {
				t.Fatalf("article still contains a reference after erasure: %v", got)
			}
			mustReject(unrelated)
			if latest := c.get(t, unrelated.Id); !proto.Equal(latest, unrelated) {
				t.Fatal("unrelated article was changed")
			}
			if db != nil {
				var cleared bool
				if err := db.WithTx(t.Context(), sess, func(tx pgx.Tx) error {
					return tx.QueryRow(t.Context(), `SELECT cardinality(referenced_subjects)=0 AND embedding IS NULL
						FROM public.knowledge_entries WHERE id=$1`, entry.Id).Scan(&cleared)
				}); err != nil || !cleared {
					t.Fatalf("stored references or embedding survived: %v %v", cleared, err)
				}
				// An older installation may have shredded the key without
				// persisting the article update. A fresh request must repair it.
				writer := sess
				writer.ScopeMode = "platform_admin"
				if err := db.WithTx(t.Context(), writer, func(tx pgx.Tx) error {
					if _, err := tx.Exec(t.Context(), `UPDATE public.subject_encryption_keys SET shredded_at='2005-01-01'::timestamptz WHERE tenant_id=$1 AND subject_pseudonym_id=$2`, c.tenant, subID); err != nil {
						return err
					}
					_, err := tx.Exec(t.Context(), `UPDATE public.knowledge_entries SET title=$2,body_tokenized_markdown=$3
                     WHERE id=$1`, entry.Id, entry.Title, entry.BodyTokenizedMarkdown)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := c.cp.EraseSubjectPii(t.Context(), v101AuthReq(&v1.EraseSubjectPiiRequest{
					ExpectedProfileVersion: sub.Msg.ProfileVersion + 1,
					TenantId:               c.tenant, IdempotencyKey: id.NewV7(), SubjectPseudonymId: subID, GdprRequestReference: "KB-REPAIR",
				}, c.token)); err != nil {
					t.Fatal(err)
				}
				if err := db.WithTx(t.Context(), writer, func(tx pgx.Tx) error {
					var same bool
					if err := tx.QueryRow(t.Context(), `SELECT shredded_at='2005-01-01'::timestamptz
                    FROM public.subject_encryption_keys WHERE tenant_id=$1 AND subject_pseudonym_id=$2`, c.tenant, subID).Scan(&same); err != nil {
						return err
					}
					if !same {
						return errors.New("repair replaced the original shredding timestamp")
					}
					return nil
				}); err != nil {
					t.Error(err)
				}
				if repaired := c.get(t, entry.Id); repaired.Version != got.Version+1 || repaired.Title != got.Title || repaired.BodyTokenizedMarkdown != got.BodyTokenizedMarkdown {
					t.Fatal("a new request did not remove unindexed tokens for an already erased subject")
				}
			}
			_, err = c.cp.UpsertKnowledgeEntry(t.Context(), v101AuthReq(&v1.UpsertKnowledgeEntryRequest{
				TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Copied from an old tab", BodyMarkdown: entry.BodyTokenizedMarkdown,
				EntryKind: "runbook", Visibility: entry.Visibility,
			}, c.token))
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("erased subject was referenced again: %v", err)
			}
		})
	}
}

func TestPostgresKnowledgeLostEdit(t *testing.T) {
	c := knowledgeClient(t, true)
	entry := c.create(t, "Recover gateway", "Restore configuration")
	const n = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	statuses := make(chan error, n)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for range n {
		wg.Go(func() {
			<-start
			_, err := c.cp.UpsertKnowledgeEntry(ctx, v101AuthReq(&v1.UpsertKnowledgeEntryRequest{
				TenantId: c.tenant, IdempotencyKey: id.NewV7(), KnowledgeEntryId: proto.String(entry.Id), ExpectedVersion: proto.Int64(entry.Version),
				EntryKind: entry.EntryKind, Title: entry.Title, BodyMarkdown: "Writer " + id.NewV7(), Visibility: entry.Visibility,
			}, c.token))
			statuses <- err
		})
	}
	close(start)
	wg.Wait()
	close(statuses)
	saved := 0
	for err := range statuses {
		if err == nil {
			saved++
		} else if connect.CodeOf(err) != connect.CodeAborted {
			t.Errorf("unexpected edit error: %v", err)
		}
	}
	if got := c.get(t, entry.Id); saved != 1 || got.Version != entry.Version+1 {
		t.Fatalf("saved %d competing writers, version now %d", saved, got.Version)
	}
}

func TestKnowledgeReview(t *testing.T) {
	for _, mode := range []string{"memory", "postgres"} {
		t.Run(mode, func(t *testing.T) {
			c := knowledgeClient(t, mode == "postgres")
			ctx := t.Context()
			body := strings.Repeat("ø", 610) + "\nVerify the new primary"
			entry := c.create(t, "Original name", body)
			article := func() *v1.UpsertKnowledgeEntryRequest {
				return &v1.UpsertKnowledgeEntryRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(),
					KnowledgeEntryId: proto.String(entry.Id), ExpectedVersion: proto.Int64(entry.Version),
					Title: "Restoring service", EntryKind: "runbook", BodyMarkdown: body, Visibility: entry.Visibility}
			}
			update := article()
			update.ExpectedVersion = nil
			if _, err := c.cp.UpsertKnowledgeEntry(ctx, v101AuthReq(update, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("unversioned edit: %v", err)
			}
			missing := article()
			missing.SourceWorkItemId = id.NewV7()
			if _, err := c.cp.UpsertKnowledgeEntry(ctx, v101AuthReq(missing, c.token)); connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("edit with unknown source: %v", err)
			}
			updated, err := c.cp.UpsertKnowledgeEntry(ctx, v101AuthReq(article(), c.token))
			if err != nil || updated.Msg.Version != entry.Version+1 {
				t.Fatalf("edit: %v %v", updated, err)
			}
			latest := updated.Msg

			search := func(query string) []*v1.KnowledgeEntrySummary {
				t.Helper()
				res, err := c.cp.SearchKnowledgeEntries(ctx, v101AuthReq(&v1.SearchKnowledgeEntriesRequest{
					TenantId: c.tenant, QueryText: query, TopK: 10,
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg.Results
			}
			if got := search(""); len(got) < 1 || got[0].Id != entry.Id || got[0].TenantId != c.tenant || got[0].Version != latest.Version ||
				got[0].UpdatedAt == nil || got[0].SimilarityScore != 0 || len([]rune(got[0].SnippetMd)) != 600 {
				t.Fatalf("recent articles: %v", got)
			}
			if found := search("Restoring"); len(found) < 1 || found[0].Id != entry.Id || found[0].SimilarityScore == 0 {
				t.Fatalf("search: %v", found)
			}

			promote := &v1.PromoteKnowledgeEntryRequest{
				SourceTenantId: c.tenant, KnowledgeEntryId: entry.Id, IdempotencyKey: id.NewV7(),
				ExpectedSourceVersion: entry.Version,
				SanitizedTitle:        "Private {{subject:" + id.NewV7() + "}} name@example.test",
				SanitizedBodyMarkdown: "  bearer exAmplETokEn123456789012345\n" + body,
			}
			publish := func() (*v1.PromoteKnowledgeEntryResponse, error) {
				res, err := c.cp.PromoteKnowledgeEntry(ctx, v101AuthReq(promote, c.token))
				if err != nil {
					return nil, err
				}
				return res.Msg, nil
			}
			if _, err := publish(); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("outdated publication: %v", err)
			}
			promote.ExpectedSourceVersion = latest.Version
			promote.IdempotencyKey = id.NewV7()
			first, err := publish()
			if err != nil {
				t.Fatal(err)
			}
			again, err := publish()
			if err != nil || !proto.Equal(first, again) {
				t.Fatalf("publication replay: %v %v", again, err)
			}
			shared := c.get(t, first.KnowledgeEntryId)
			if shared.TenantId != "" || shared.Id == entry.Id || shared.EntryKind != "provider_shared_runbook" ||
				shared.Visibility != v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL ||
				strings.Contains(shared.Title, "{{subject:") || strings.Contains(shared.Title, "@") ||
				!strings.HasPrefix(shared.Title, "Private") || strings.Contains(shared.BodyTokenizedMarkdown, "TokEn") ||
				!strings.HasSuffix(shared.BodyTokenizedMarkdown, body) {
				t.Fatalf("unexpected shared article: %v", shared)
			}
			if orig := c.get(t, entry.Id); orig.BodyTokenizedMarkdown != body || orig.Title != "Restoring service" {
				t.Fatalf("source changed: %v", orig)
			}
			promote.IdempotencyKey = id.NewV7()
			promote.KnowledgeEntryId, promote.ExpectedSourceVersion = shared.Id, shared.Version
			if _, err := publish(); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("shared copy promoted: %v", err)
			}

			remove := &v1.DeleteKnowledgeEntryRequest{TenantId: c.tenant, KnowledgeEntryId: entry.Id, ExpectedVersion: entry.Version, IdempotencyKey: id.NewV7()}
			if _, err := c.cp.DeleteKnowledgeEntry(ctx, v101AuthReq(remove, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Errorf("stale delete: %v", err)
			}
			remove.ExpectedVersion, remove.IdempotencyKey = latest.Version, id.NewV7()
			del, err := c.cp.DeleteKnowledgeEntry(ctx, v101AuthReq(remove, c.token))
			if err != nil || del.Msg.AuditSeal == nil {
				t.Fatalf("delete: %v %v", del, err)
			}
			retry, err := c.cp.DeleteKnowledgeEntry(ctx, v101AuthReq(remove, c.token))
			if err != nil || !proto.Equal(del.Msg, retry.Msg) {
				t.Fatalf("delete replay: %v %v", retry, err)
			}
			edit := article()
			edit.ExpectedVersion = proto.Int64(latest.Version)
			if _, err := c.cp.UpsertKnowledgeEntry(ctx, v101AuthReq(edit, c.token)); connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("a deleted article was recreated by an edit: %v", err)
			}
			if c.get(t, shared.Id).Title != shared.Title {
				t.Fatal("tenant deletion lost shared copy")
			}
		})
	}
}

func TestKnowledgeErasureKeepsNewerVector(t *testing.T) {
	c := knowledgeClient(t, false)
	sub, err := c.cp.UpsertSubject(t.Context(), v101AuthReq(&v1.UpsertSubjectRequest{
		TenantId: c.tenant, IdempotencyKey: id.NewV7(), Email: "dev@example.org",
	}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	sid := sub.Msg.SubjectPseudonymId
	a := c.create(t, "Recover", "Notify {{subject:"+sid+"}}")
	paused, resume := make(chan struct{}), make(chan struct{})
	wait := sync.OnceFunc(func() { close(resume) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		v := make([]float32, rag.EmbeddingDimensions)
		if strings.Contains(req.Input, "ERASED_GDPR_ART17") {
			close(paused)
			<-resume
			v[0] = 1
		} else {
			v[1] = 1
		}
		if err := json.NewEncoder(w).Encode(v); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	defer wait()
	st := c.cp.State
	st.Embedder = rag.NewEmbedder(rag.EmbedderConfig{Endpoint: srv.URL})
	done := make(chan error, 1)
	go func() {
		_, err := c.cp.EraseSubjectPii(t.Context(), v101AuthReq(&v1.EraseSubjectPiiRequest{
			ExpectedProfileVersion: sub.Msg.ProfileVersion,
			TenantId:               c.tenant, SubjectPseudonymId: sid, IdempotencyKey: id.NewV7(), GdprRequestReference: "KB-INDEX",
		}, c.token))
		done <- err
	}()
	select {
	case <-paused:
	case err := <-done:
		t.Fatalf("erasure finished without refreshing the vector: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("embedding did not start")
	}
	if !st.mu.TryRLock() {
		t.Fatal("remote indexing blocked other readers")
	}
	_, stale := st.knowledgeEmbeddings[a.Id]
	ver := st.knowledge[a.Id].Version
	st.mu.RUnlock()
	if stale || ver != a.Version+1 {
		t.Fatal("erased text remained indexed")
	}
	_, err = c.cp.UpsertKnowledgeEntry(t.Context(), v101AuthReq(&v1.UpsertKnowledgeEntryRequest{
		TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "New", BodyMarkdown: "New instructions",
		KnowledgeEntryId: &a.Id, ExpectedVersion: &ver, EntryKind: "runbook", Visibility: a.Visibility,
	}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	wait()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if got := st.knowledgeEmbeddings[a.Id]; len(got) != rag.EmbeddingDimensions || got[1] != 1 || got[0] != 0 {
		t.Fatal("a late erasure vector replaced the newer edit")
	}
}
func TestStoredCommandResponsesExcludePrivateText(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := knowledgeClient(t, pg)
			request := &v1.UpsertSubjectRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), DisplayName: "Unlisted Name", Email: "unlisted@example.test"}
			enroll := func() proto.Message {
				res, err := c.cp.UpsertSubject(t.Context(), v101AuthReq(request, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg
			}
			write := &v1.UpsertKnowledgeEntryRequest{
				TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Unpublished recovery", EntryKind: "runbook",
				BodyMarkdown: "Instructions withheld", Visibility: v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
			}
			save := func() proto.Message {
				res, err := c.cp.UpsertKnowledgeEntry(t.Context(), v101AuthReq(write, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg
			}
			verify := func(label string, reply proto.Message, private ...string) {
				t.Helper()
				raw, err := proto.Marshal(reply)
				if err != nil {
					t.Fatal(err)
				}
				for _, text := range private {
					if strings.Contains(string(raw), text) {
						t.Errorf("%s command receipt retained personal or article content", label)
					}
				}
			}
			enroll()
			save()
			verify("enrollment", enroll(), request.Email, request.DisplayName)
			verify("article", save(), write.Title, write.BodyMarkdown)
		})
	}
}
