package rag

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

const EmbeddingDimensions = 1024

var (
	piiTokenPattern     = regexp.MustCompile(`\{\{pii:([0-9a-fA-F-]{36}):[^}]+\}\}`)
	subjectTokenPattern = regexp.MustCompile(`\{\{subject:([0-9a-fA-F-]{36})\}\}`)
	rawEmailPattern     = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	bearerSecretPattern = regexp.MustCompile(`(?i)\b(bearer\s+[a-zA-Z0-9._~+/=-]{12,}|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})`)
	wordSplitPattern    = regexp.MustCompile(`[^\p{L}\p{N}_/-]+`)
)

// ExtractReferencedSubjects returns deduplicated canonical UUIDs referenced inside
// `{{pii:<uuid>:...}}` or `{{subject:<uuid>}}` placeholders so `knowledge_entries.referenced_subjects`
// can trigger automatic re-embedding on GDPR Art. 17 `ErasePersonalData`.
func ExtractReferencedSubjects(tokenizedMarkdown string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(candidate string) {
		c := strings.ToLower(strings.TrimSpace(candidate))
		if id.IsUUID(c) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, m := range piiTokenPattern.FindAllStringSubmatch(tokenizedMarkdown, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range subjectTokenPattern.FindAllStringSubmatch(tokenizedMarkdown, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	return out
}

// SanitizeForEmbedding strips `{{pii:<uuid>:<jwe>}}` ciphertexts, `{{subject:<uuid>}}` IDs,
// raw emails, and bearer/JWT tokens so zero personal data or secret material ever enters
// the 1024-dimensional `BAAI/bge-m3` embedding vector space.
func SanitizeForEmbedding(title, tokenizedMarkdown string) string {
	combined := strings.TrimSpace(title) + "\n\n" + strings.TrimSpace(tokenizedMarkdown)
	s := piiTokenPattern.ReplaceAllString(combined, "[REDACTED_SUBJECT]")
	s = subjectTokenPattern.ReplaceAllString(s, "[REDACTED_SUBJECT]")
	s = rawEmailPattern.ReplaceAllString(s, "[REDACTED_EMAIL]")
	s = bearerSecretPattern.ReplaceAllString(s, "[REDACTED_CREDENTIAL]")
	return strings.TrimSpace(s)
}

// FormatPgVectorLiteral serializes a 1024d vector into pgvector's canonical text/wire format `[v0,v1,...]`.
func FormatPgVectorLiteral(vec []float32) (string, error) {
	if len(vec) != EmbeddingDimensions {
		return "", fmt.Errorf("rag: expected %d embedding dimensions, got %d", EmbeddingDimensions, len(vec))
	}
	var b strings.Builder
	b.Grow(EmbeddingDimensions * 10)
	b.WriteByte('[')
	for i, v := range vec {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return "", errors.New("rag: embedding contains NaN or Inf")
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(v), 'f', 6, 32))
	}
	b.WriteByte(']')
	return b.String(), nil
}

// CosineSimilarity computes the cosine similarity in [-1, 1] between two 1024d vectors.
func CosineSimilarity(a, b []float32) float64 {
	if len(a) != EmbeddingDimensions || len(b) != EmbeddingDimensions {
		return 0
	}
	var dot, normA, normB float64
	for i := 0; i < EmbeddingDimensions; i++ {
		av := float64(a[i])
		bv := float64(b[i])
		dot += av * bv
		normA += av * av
		normB += bv * bv
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

func normalizeL2(vec []float32) []float32 {
	var sum float64
	for _, v := range vec {
		sum += float64(v) * float64(v)
	}
	if sum <= 0 {
		return vec
	}
	inv := float32(1.0 / math.Sqrt(sum))
	for i := range vec {
		vec[i] *= inv
	}
	return vec
}

// DeterministicSemanticEmbed1024 computes a deterministic, L2-normalized 1024d signed
// feature-hashed unigram + bigram vector for offline `k3d-dev` / unit tests when no
// external `OPENMSP_EMBEDDING_ENDPOINT` (`BAAI/bge-m3`) is configured.
func DeterministicSemanticEmbed1024(cleanText string) []float32 {
	vec := make([]float32, EmbeddingDimensions)
	lower := strings.ToLower(strings.TrimSpace(cleanText))
	rawTokens := wordSplitPattern.Split(lower, -1)
	tokens := make([]string, 0, len(rawTokens))
	for _, tok := range rawTokens {
		if len([]rune(tok)) >= 2 {
			tokens = append(tokens, tok)
		}
	}
	if len(tokens) == 0 {
		return vec
	}

	projectFeature := func(feat string, weight float32) {
		sum := sha256.Sum256([]byte("openmsp.bge-m3.hash.v1|" + feat))
		idx1 := int(binary.LittleEndian.Uint16(sum[0:2])) % EmbeddingDimensions
		sign1 := float32(1.0)
		if sum[2]&1 == 1 {
			sign1 = -1.0
		}
		idx2 := int(binary.LittleEndian.Uint16(sum[4:6])) % EmbeddingDimensions
		sign2 := float32(1.0)
		if sum[6]&1 == 1 {
			sign2 = -1.0
		}
		vec[idx1] += sign1 * weight
		vec[idx2] += sign2 * (weight * 0.5)
	}

	for i, tok := range tokens {
		projectFeature("u:"+tok, 1.0)
		if len(tok) >= 5 {
			projectFeature("stem:"+tok[:5], 0.6)
		}
		if i+1 < len(tokens) {
			projectFeature("bi:"+tok+"_"+tokens[i+1], 1.25)
		}
	}
	return normalizeL2(vec)
}

type EmbedderConfig struct {
	Endpoint                 string
	Model                    string
	APIKey                   string
	AllowDeterministicInDev  bool
	HTTPClient               *http.Client
}

// Embedder produces 1024-dimensional `BAAI/bge-m3` embeddings over sanitized text via
// OpenAI-compatible `/v1/embeddings` or HuggingFace TEI `/embed`.
type Embedder struct {
	endpoint                string
	model                   string
	apiKey                  string
	allowDeterministicInDev bool
	httpClient              *http.Client
}

func NewEmbedder(cfg EmbedderConfig) *Embedder {
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = "BAAI/bge-m3"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	return &Embedder{
		endpoint:                strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"),
		model:                   model,
		apiKey:                  strings.TrimSpace(cfg.APIKey),
		allowDeterministicInDev: cfg.AllowDeterministicInDev,
		httpClient:              hc,
	}
}

func (e *Embedder) HasLiveEndpoint() bool {
	return e != nil && e.endpoint != ""
}

func (e *Embedder) EmbedSanitized(ctx context.Context, title, tokenizedMarkdown string) ([]float32, []string, error) {
	refs := ExtractReferencedSubjects(tokenizedMarkdown)
	clean := SanitizeForEmbedding(title, tokenizedMarkdown)
	vec, err := e.EmbedQuery(ctx, clean)
	return vec, refs, err
}

func (e *Embedder) EmbedQuery(ctx context.Context, queryText string) ([]float32, error) {
	clean := SanitizeForEmbedding("", queryText)
	if e == nil || e.endpoint == "" {
		if e != nil && !e.allowDeterministicInDev {
			return nil, errors.New("rag: OPENMSP_EMBEDDING_ENDPOINT is required in production-ha")
		}
		return DeterministicSemanticEmbed1024(clean), nil
	}

	targetURL := e.endpoint
	isTEINative := strings.HasSuffix(targetURL, "/embed")
	if !isTEINative && !strings.HasSuffix(targetURL, "/embeddings") {
		targetURL += "/v1/embeddings"
	}

	var reqPayload any
	if isTEINative {
		reqPayload = map[string]any{
			"inputs":    clean,
			"normalize": true,
			"truncate":  true,
		}
	} else {
		reqPayload = map[string]any{
			"model": e.model,
			"input": clean,
		}
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rag: call embedding endpoint %s: %w", targetURL, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("rag: embedding endpoint HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	vec, parseErr := parseEmbeddingResponse(raw)
	if parseErr != nil {
		return nil, parseErr
	}
	return normalizeL2(vec), nil
}

func parseEmbeddingResponse(raw []byte) ([]float32, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("rag: empty embedding response")
	}
	if trimmed[0] == '[' {
		// HuggingFace TEI `/embed` returns `[[f0, f1, ...]]` or `[f0, f1, ...]`
		var nested [][]float32
		if err := json.Unmarshal(trimmed, &nested); err == nil && len(nested) > 0 {
			if len(nested[0]) != EmbeddingDimensions {
				return nil, fmt.Errorf("rag: expected %d dimensions from TEI, got %d", EmbeddingDimensions, len(nested[0]))
			}
			return nested[0], nil
		}
		var flat []float32
		if err := json.Unmarshal(trimmed, &flat); err == nil {
			if len(flat) != EmbeddingDimensions {
				return nil, fmt.Errorf("rag: expected %d dimensions, got %d", EmbeddingDimensions, len(flat))
			}
			return flat, nil
		}
	}
	var openAIResp struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
		Embedding []float32 `json:"embedding"`
	}
	if err := json.Unmarshal(trimmed, &openAIResp); err != nil {
		return nil, fmt.Errorf("rag: decode embedding JSON: %w", err)
	}
	var candidate []float32
	if len(openAIResp.Data) > 0 {
		candidate = openAIResp.Data[0].Embedding
	} else {
		candidate = openAIResp.Embedding
	}
	if len(candidate) != EmbeddingDimensions {
		return nil, fmt.Errorf("rag: expected %d embedding dimensions, got %d", EmbeddingDimensions, len(candidate))
	}
	return candidate, nil
}
