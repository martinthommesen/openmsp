package server

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A subject can occur in many articles. Bound the optional re-indexing
// work across the whole erasure, including an unavailable provider.
const embeddingBudget = 2 * time.Second

func redactSubject(subjectID string) func(string) string {
	key := regexp.QuoteMeta(id.CanonicalOrV5("actor", subjectID))
	if raw := strings.TrimSpace(subjectID); raw != "" && !strings.EqualFold(raw, key) {
		key = "(?:" + key + "|" + regexp.QuoteMeta(raw) + ")"
	}
	tokens := regexp.MustCompile(`(?i)\{\{(?:pii:` + key + `:[^}]+|subject:` + key + `)\}\}`)
	return func(text string) string { return tokens.ReplaceAllString(text, "[ERASED_GDPR_ART17]") }
}

// The subject key change, reference scrub, and vector replacement share
// one transaction. Keep its context independent of the embedding budget.
func (s *State) eraseKnowledgeReferences(ctx context.Context, sess postgres.SessionContext, tenantID, subjectID string) error {
	rows, err := s.PGStore.ListKnowledgeEntriesReferencingSubject(ctx, sess, tenantID, subjectID)
	if err != nil {
		return err
	}
	embedCtx, cancel := context.WithTimeout(ctx, embeddingBudget)
	defer cancel()
	scrub := redactSubject(subjectID)
	for _, row := range rows {
		title, body := scrub(row.Title), scrub(row.BodyTokenizedMarkdown)
		_, vector := s.knowledgeEmbedding(embedCtx, title, body)
		if err := s.PGStore.EraseKnowledgeReferences(ctx, sess, subjectID, row, title, body, vector); err != nil {
			return err
		}
	}
	return nil
}

type articleRevision struct {
	id, title, body string
	version         int64
}

func (s *State) eraseMemoryReferencesLocked(tenantID, subjectID string) []articleRevision {
	var changed []articleRevision
	scrub := redactSubject(subjectID)
	for _, e := range s.knowledge {
		if e == nil || e.TenantId != "" && e.TenantId != tenantID {
			continue
		}
		title, body := scrub(e.Title), scrub(e.BodyTokenizedMarkdown)
		if title == e.Title && body == e.BodyTokenizedMarkdown {
			continue
		}
		delete(s.knowledgeEmbeddings, e.Id)
		e.Title, e.BodyTokenizedMarkdown = title, body
		e.Version++
		e.UpdatedAt = timestamppb.Now()
		changed = append(changed, articleRevision{id: e.Id, version: e.Version, title: title, body: body})
	}
	return changed
}

// Remote indexing runs after releasing the state lock. An intervening
// edit or deletion owns the current vector.
func (s *State) reindexMemoryArticles(ctx context.Context, articles []articleRevision) {
	ctx, cancel := context.WithTimeout(ctx, embeddingBudget)
	defer cancel()
	for _, article := range articles {
		if ctx.Err() != nil {
			return
		}
		vec, _ := s.knowledgeEmbedding(ctx, article.title, article.body)
		if vec == nil {
			continue
		}
		s.mu.Lock()
		if s.knowledge[article.id].GetVersion() == article.version {
			s.knowledgeEmbeddings[article.id] = vec
		}
		s.mu.Unlock()
	}
}
