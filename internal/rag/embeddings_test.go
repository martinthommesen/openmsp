package rag

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSanitizeExtractAndLive1024dEmbeddingClient(t *testing.T) {
	const subjUUID = "e416eb9b-6c54-598b-9f1a-4144b94a17be"
	md := "Incident escalated by {{pii:" + subjUUID + ":YWxpY2VAYWNtZS5ubw}} (raw backup bob@acme.no) with Bearer secretToken123456 on ArgoCD payments-checkout."

	refs := ExtractReferencedSubjects(md)
	if len(refs) != 1 || refs[0] != subjUUID {
		t.Fatalf("expected referenced subject %s, got %+v", subjUUID, refs)
	}
	clean := SanitizeForEmbedding("Checkout 5xx Runbook", md)
	if strings.Contains(clean, "YWxpY2VAYWNtZS5ubw") || strings.Contains(clean, "bob@acme.no") || strings.Contains(clean, "secretToken123456") {
		t.Fatalf("PII or credential leaked into sanitized embedding input: %s", clean)
	}

	var receivedInput string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		var req struct {
			Model string `json:"model"`
			Input string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		receivedInput = req.Input
		vec := DeterministicSemanticEmbed1024(req.Input)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"embedding": vec},
			},
		})
	}))
	defer srv.Close()

	emb := NewEmbedder(EmbedderConfig{Endpoint: srv.URL, Model: "BAAI/bge-m3"})
	vec, gotRefs, err := emb.EmbedSanitized(context.Background(), "Checkout 5xx Runbook", md)
	if err != nil {
		t.Fatalf("EmbedSanitized failed: %v", err)
	}
	if len(vec) != EmbeddingDimensions || len(gotRefs) != 1 {
		t.Fatalf("unexpected vec len %d or refs %+v", len(vec), gotRefs)
	}
	if strings.Contains(receivedInput, "bob@acme.no") || strings.Contains(receivedInput, subjUUID) {
		t.Fatalf("raw PII reached BAAI/bge-m3 HTTP server: %s", receivedInput)
	}

	lit, err := FormatPgVectorLiteral(vec)
	if err != nil || !strings.HasPrefix(lit, "[") || !strings.HasSuffix(lit, "]") {
		t.Fatalf("FormatPgVectorLiteral failed: err=%v", err)
	}

	qMatch, err := emb.EmbedQuery(context.Background(), "ArgoCD payments-checkout 5xx rollback runbook")
	if err != nil {
		t.Fatal(err)
	}
	qUnrelated, err := emb.EmbedQuery(context.Background(), "laptop printer toner replacement")
	if err != nil {
		t.Fatal(err)
	}
	if CosineSimilarity(vec, qMatch) <= CosineSimilarity(vec, qUnrelated) {
		t.Fatalf("expected matching SRE query similarity (%f) > unrelated (%f)", CosineSimilarity(vec, qMatch), CosineSimilarity(vec, qUnrelated))
	}
}
