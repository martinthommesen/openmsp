package server

import (
	"context"
	"math"
	"sort"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/rag"
	"google.golang.org/protobuf/proto"
)

func (s *ControlPlaneServer) SearchKnowledgeEntries(ctx context.Context, req *connect.Request[v1.SearchKnowledgeEntriesRequest]) (*connect.Response[v1.SearchKnowledgeEntriesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadPortal, false)
	if err != nil {
		return nil, err
	}
	query := strings.TrimSpace(req.Msg.QueryText)
	limit := int(req.Msg.TopK)
	if limit <= 0 {
		limit = 20
	}
	limit = min(50, limit)
	var vector []float32
	var literal string
	if query != "" {
		vector, literal = s.State.knowledgeEmbedding(ctx, "", query)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if db := s.State.PGStore; db != nil {
		results, err := db.SearchKnowledgeEntriesHybridRRF(ctx, scope.session, scope.tenant, query, literal, allowedSQLVisibilities(scope.caller), limit)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return connect.NewResponse(&v1.SearchKnowledgeEntriesResponse{Results: results}), nil
	}
	var entries []*v1.KnowledgeEntry
	embeddings := map[string][]float32{}
	s.State.mu.RLock()
	for _, e := range s.State.knowledge {
		if (e.TenantId == "" || e.TenantId == scope.tenant) && CanViewVisibility(scope.caller, e.Visibility) {
			entries = append(entries, proto.Clone(e).(*v1.KnowledgeEntry))
			embeddings[e.Id] = s.State.knowledgeEmbeddings[e.Id]
		}
	}
	s.State.mu.RUnlock()
	ranked := rankMemoryKnowledgeEntriesHybridRRF(entries, embeddings, query, vector)
	return connect.NewResponse(&v1.SearchKnowledgeEntriesResponse{Results: ranked[:min(limit, len(ranked))]}), nil
}

func allowedSQLVisibilities(caller CallerPrincipal) []string {
	out := []string{"public_requester"}
	if CanViewVisibility(caller, v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL) {
		out = append(out, "tenant_internal")
	}
	if CanViewVisibility(caller, v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL) {
		out = append(out, "msp_internal")
	}
	return out
}

func truncateKnowledgeSnippet(md string) string {
	runes := []rune(md)
	if len(runes) <= rag.SnippetRunes {
		return md
	}
	return string(runes[:rag.SnippetRunes])
}

func rankMemoryKnowledgeEntriesHybridRRF(
	entries []*v1.KnowledgeEntry,
	embeddings map[string][]float32,
	queryText string,
	queryVec []float32,
) []*v1.KnowledgeEntrySummary {
	type candidate struct {
		entry    *v1.KnowledgeEntry
		vecSim   float64
		ftsScore float64
		vecRank  int
		ftsRank  int
		rrf      float64
	}
	qLower := strings.ToLower(strings.TrimSpace(queryText))
	qTerms := strings.Fields(qLower)

	var cands []*candidate
	for _, ke := range entries {
		var vecSim float64
		if len(queryVec) == rag.EmbeddingDimensions {
			if ev := embeddings[ke.Id]; len(ev) == rag.EmbeddingDimensions {
				vecSim = math.Max(0, rag.CosineSimilarity(queryVec, ev))
			}
		}
		var fts float64
		if qLower != "" {
			hay := strings.ToLower(ke.Title + " " + ke.BodyTokenizedMarkdown)
			if strings.Contains(hay, qLower) {
				fts += 0.5
			}
			for _, term := range qTerms {
				if len(term) >= 2 && strings.Contains(hay, term) {
					fts += 0.2
				}
			}
		}
		if qLower != "" && vecSim <= 0.01 && fts <= 0 {
			continue
		}
		cands = append(cands, &candidate{entry: ke, vecSim: vecSim, ftsScore: fts})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].vecSim != cands[j].vecSim {
			return cands[i].vecSim > cands[j].vecSim
		}
		return cands[i].entry.Id < cands[j].entry.Id
	})
	for idx, c := range cands {
		c.vecRank = idx + 1
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].ftsScore != cands[j].ftsScore {
			return cands[i].ftsScore > cands[j].ftsScore
		}
		return cands[i].entry.Id < cands[j].entry.Id
	})
	for idx, c := range cands {
		c.ftsRank = idx + 1
		if c.vecSim > 0.01 {
			c.rrf += 1.0 / (60.0 + float64(c.vecRank))
		}
		if c.ftsScore > 0 {
			c.rrf += 1.0 / (60.0 + float64(c.ftsRank))
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if qLower == "" {
			x, y := cands[i].entry.UpdatedAt.AsTime(), cands[j].entry.UpdatedAt.AsTime()
			if !x.Equal(y) {
				return x.After(y)
			}
		}
		if math.Abs(cands[i].rrf-cands[j].rrf) > 1e-9 {
			return cands[i].rrf > cands[j].rrf
		}
		if math.Abs(cands[i].vecSim-cands[j].vecSim) > 1e-9 {
			return cands[i].vecSim > cands[j].vecSim
		}
		return cands[i].entry.Id < cands[j].entry.Id
	})

	out := make([]*v1.KnowledgeEntrySummary, 0, len(cands))
	for _, c := range cands {
		out = append(out, &v1.KnowledgeEntrySummary{
			Id:              c.entry.Id,
			EntryKind:       c.entry.EntryKind,
			Visibility:      c.entry.Visibility,
			Title:           c.entry.Title,
			SnippetMd:       truncateKnowledgeSnippet(c.entry.BodyTokenizedMarkdown),
			SimilarityScore: rag.SearchScore(c.vecSim, c.ftsScore, c.rrf),
			TenantId:        c.entry.TenantId,
			Version:         c.entry.Version,
			UpdatedAt:       c.entry.UpdatedAt,
		})
	}
	return out
}
