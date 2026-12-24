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
	clean := RedactForSharing(md)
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
	vec, err := emb.Embed(context.Background(), "Checkout 5xx Runbook", md)
	if err != nil {
		t.Fatalf("Embed failed: %v", err)
	}
	if len(vec) != EmbeddingDimensions {
		t.Fatalf("unexpected vec len %d", len(vec))
	}
	if strings.Contains(receivedInput, "bob@acme.no") || strings.Contains(receivedInput, subjUUID) {
		t.Fatalf("raw PII reached BAAI/bge-m3 HTTP server: %s", receivedInput)
	}

	lit, err := FormatPgVectorLiteral(vec)
	if err != nil || !strings.HasPrefix(lit, "[") || !strings.HasSuffix(lit, "]") {
		t.Fatalf("FormatPgVectorLiteral failed: err=%v", err)
	}

	qMatch, err := emb.Embed(context.Background(), "", "ArgoCD payments-checkout 5xx rollback runbook")
	if err != nil {
		t.Fatal(err)
	}
	qUnrelated, err := emb.Embed(context.Background(), "", "laptop printer toner replacement")
	if err != nil {
		t.Fatal(err)
	}
	if CosineSimilarity(vec, qMatch) <= CosineSimilarity(vec, qUnrelated) {
		t.Fatalf("expected matching SRE query similarity (%f) > unrelated (%f)", CosineSimilarity(vec, qMatch), CosineSimilarity(vec, qUnrelated))
	}
}

func TestEmbeddingProviderResponses(t *testing.T) {
	vector := make([]float32, EmbeddingDimensions)
	vector[47] = 1e-40
	zero := make([]float32, EmbeddingDimensions)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/embeddings":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"embedding": vector}}})
		case "/embed":
			_ = json.NewEncoder(w).Encode([][]float32{vector})
		case "/batch/embed":
			_ = json.NewEncoder(w).Encode([][]float32{vector, vector})
		case "/zero/embed":
			_ = json.NewEncoder(w).Encode([][]float32{zero})
		case "/limit/embed":
			_ = json.NewEncoder(w).Encode([][]float32{vector})
			_, _ = w.Write([]byte(strings.Repeat(" ", 4<<20)))
		default:
			http.Error(w, "upstream echoed private content", http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	for _, path := range []string{"/v1", "/embed", "/batch/embed", "/zero/embed", "/limit/embed", "/failing/embed"} {
		t.Run(path, func(t *testing.T) {
			e := NewEmbedder(EmbedderConfig{Endpoint: srv.URL + path})
			vec, err := e.Embed(t.Context(), "test", "query")
			if path == "/v1" || path == "/embed" {
				if err != nil || len(vec) != EmbeddingDimensions || vec[47] != 1 {
					t.Fatalf("wrong endpoint or normalization: %v", err)
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), "private content") {
				t.Fatalf("expected a safe failure: %v", err)
			}
		})
	}
}

func TestRedactForSharing(t *testing.T) {
	const subject = "e416eb9b-6c54-598b-9f1a-4144b94a17be"
	text := "    {{Subject:opaque}} {{pii:opaque:private}} {{PII:" + strings.ToUpper(subject) + ":value}} {{subject:" + subject + "}}\n  Keep the indentation"
	if refs := ExtractReferencedSubjects(text); len(refs) != 1 || refs[0] != subject {
		t.Fatalf("references: %v", refs)
	}
	got := RedactForSharing(text)
	if strings.Contains(got, "{{") || strings.Count(got, "[REDACTED_SUBJECT]") != 4 || !strings.HasPrefix(got, "    ") || !strings.HasSuffix(got, "  Keep the indentation") {
		t.Errorf("shared article: %q", got)
	}
}
