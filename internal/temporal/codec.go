package temporal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/martinthommesen/openmsp/internal/kms"
	commonpb "go.temporal.io/api/common/v1"
	"go.temporal.io/sdk/converter"
	sdktemporal "go.temporal.io/sdk/temporal"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	MetadataEncodingKey   = "encoding"
	MetadataEncryptedV1   = "binary/openmsp-encrypted-v1"
	MetadataNullEncoding  = "binary/null"
	MetadataTenantIDKey   = "x-openmsp-tenant-id"
	MetadataWrappedDEKKey = "x-openmsp-wrapped-dek"

	TemporalDEKSize = 32
)

var (
	ErrMissingPayloadTenantID   = errors.New("temporal codec: missing x-openmsp-tenant-id for encrypted payload")
	ErrAmbiguousPayloadTenantID = errors.New("temporal codec: unscoped or mixed-tenant payload batch requires explicit x-openmsp-tenant-id")
	ErrInvalidTemporalDEKSize   = errors.New("temporal codec: unwrapped DEK length must be 32 bytes")
)

// TemporalDEKAAD returns the domain-separated AAD bound when wrapping/unwrapping
// a 32-byte Temporal payload DEK under `tenant-kek-<tenant_id>`.
func TemporalDEKAAD(tenantID string) []byte {
	return []byte("temporal:payload:v1|" + strings.TrimSpace(tenantID))
}

// TemporalPayloadAAD binds both `tenant_id` and the exact `wrapped_dek` envelope
// into the AES-256-GCM authentication tag of the Temporal `Payload.Data`.
func TemporalPayloadAAD(tenantID, wrappedDEK string) []byte {
	return []byte("temporal:payload:v1|" + strings.TrimSpace(tenantID) + "|" + wrappedDEK)
}

// WrapTemporalDEK wraps a 32-byte AES-256 DEK under `tenant-kek-<tenant_id>` using
// strict `TemporalDEKAAD(tenantID)` domain separation and canonical UUID validation.
func WrapTemporalDEK(ctx context.Context, provider kms.Provider, tenantID string, rawDEK []byte) (string, error) {
	tid, err := kms.ValidateTenantKeyID(tenantID)
	if err != nil {
		if strings.TrimSpace(tenantID) == "" {
			return "", ErrMissingPayloadTenantID
		}
		return "", err
	}
	if len(rawDEK) != TemporalDEKSize {
		return "", fmt.Errorf("%w (got %d)", ErrInvalidTemporalDEKSize, len(rawDEK))
	}
	return provider.SealTenantEnvelope(ctx, tid, rawDEK, TemporalDEKAAD(tid))
}

// UnwrapTemporalDEK unwraps a 32-byte AES-256 DEK under `tenant-kek-<tenant_id>`
// using strict `TemporalDEKAAD(tenantID)` domain separation. Fails closed immediately
// with `kms.ErrKeyShredded` once a tenant's Transit KEK is cryptographically shredded.
func UnwrapTemporalDEK(ctx context.Context, provider kms.Provider, tenantID, wrappedDEK string) ([]byte, error) {
	tid, err := kms.ValidateTenantKeyID(tenantID)
	if err != nil {
		if strings.TrimSpace(tenantID) == "" {
			return nil, ErrMissingPayloadTenantID
		}
		return nil, err
	}
	if strings.TrimSpace(wrappedDEK) == "" {
		return nil, errors.New("temporal codec: empty wrapped DEK")
	}
	raw, err := provider.OpenTenantEnvelope(ctx, tid, wrappedDEK, TemporalDEKAAD(tid))
	if err != nil {
		return nil, err
	}
	if len(raw) != TemporalDEKSize {
		for i := range raw {
			raw[i] = 0
		}
		return nil, fmt.Errorf("%w (got %d)", ErrInvalidTemporalDEKSize, len(raw))
	}
	return raw, nil
}

// TenantPayloadCodec encrypts and decrypts Temporal `commonpb.Payload` frames using
// per-payload 256-bit `AES-256-GCM` DEKs wrapped under `tenant-kek-<tenant_id>`.
// Its binary wire layout is 100% interoperable with `@openmsp/worker-ts`.
type TenantPayloadCodec struct {
	KMS             kms.Provider
	DefaultTenantID string
	CallTimeout     time.Duration
}

func NewTenantPayloadCodec(provider kms.Provider, defaultTenantID string) *TenantPayloadCodec {
	return &TenantPayloadCodec{
		KMS:             provider,
		DefaultTenantID: strings.TrimSpace(defaultTenantID),
		CallTimeout:     5 * time.Second,
	}
}

// NewTenantDataConverter creates a `converter.DataConverter` backed by `TenantPayloadCodec`.
func NewTenantDataConverter(provider kms.Provider, tenantID string) converter.DataConverter {
	return converter.NewCodecDataConverter(
		converter.GetDefaultDataConverter(),
		NewTenantPayloadCodec(provider, tenantID),
	)
}

// NewTenantFailureConverter pairs `dc` with `EncodeCommonAttributes: true` on `DefaultFailureConverter`
// so `Failure` messages and stack traces are also encrypted under the Tenant KEK (`M3H-Q2`).
func NewTenantFailureConverter(dc converter.DataConverter) converter.FailureConverter {
	return sdktemporal.NewDefaultFailureConverter(sdktemporal.DefaultFailureConverterOptions{
		DataConverter:          dc,
		EncodeCommonAttributes: true,
	})
}

func (c *TenantPayloadCodec) timeoutCtx() (context.Context, context.CancelFunc) {
	d := c.CallTimeout
	if d <= 0 {
		d = 5 * time.Second
	}
	return context.WithTimeout(context.Background(), d)
}

func extractTenantFieldFromAnyJSON(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	switch data[0] {
	case '{':
		var obj map[string]any
		if err := json.Unmarshal(data, &obj); err == nil {
			if v, ok := obj["tenantId"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
			if v, ok := obj["tenant_id"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	case '[':
		var arr []map[string]any
		if err := json.Unmarshal(data, &arr); err == nil && len(arr) > 0 && arr[0] != nil {
			if v, ok := arr[0]["tenantId"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
			if v, ok := arr[0]["tenant_id"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func inferTenantIDFromPayload(p *commonpb.Payload, fallback string) string {
	if p == nil {
		return strings.TrimSpace(fallback)
	}
	if raw, ok := p.Metadata[MetadataTenantIDKey]; ok && len(raw) > 0 {
		if tid := strings.TrimSpace(string(raw)); tid != "" {
			return tid
		}
	}
	// When an explicit trusted `DefaultTenantID` is bound (e.g. per-tenant Bridge client),
	// prefer the verified context tenant over untrusted JSON payload keys unless matching!
	if trimmedFallback := strings.TrimSpace(fallback); trimmedFallback != "" {
		if jsonTID := extractTenantFieldFromAnyJSON(p.Data); jsonTID != "" && jsonTID != trimmedFallback {
			// Return mismatch marker so caller can detect cross-tenant confusion if needed,
			// or when used on `/codec` with headerTenant, verify explicitly.
			return jsonTID
		}
		return trimmedFallback
	}
	if jsonTID := extractTenantFieldFromAnyJSON(p.Data); jsonTID != "" {
		return jsonTID
	}
	return ""
}

func isNullTemporalPayload(p *commonpb.Payload) bool {
	if p == nil {
		return true
	}
	return string(p.Metadata[MetadataEncodingKey]) == MetadataNullEncoding && len(p.Data) == 0
}

func (c *TenantPayloadCodec) Encode(payloads []*commonpb.Payload) ([]*commonpb.Payload, error) {
	return c.EncodeContext(context.Background(), payloads)
}

func (c *TenantPayloadCodec) EncodeContext(parentCtx context.Context, payloads []*commonpb.Payload) ([]*commonpb.Payload, error) {
	if len(payloads) == 0 {
		return payloads, nil
	}
	if c == nil || c.KMS == nil {
		return nil, errors.New("temporal codec: KMS provider is required")
	}
	out := make([]*commonpb.Payload, len(payloads))
	for i, p := range payloads {
		if p == nil {
			continue
		}
		enc := string(p.Metadata[MetadataEncodingKey])
		if enc == MetadataEncryptedV1 {
			out[i] = p
			continue
		}
		if isNullTemporalPayload(p) {
			out[i] = p
			continue
		}

		tid := strings.TrimSpace(c.DefaultTenantID)
		if metaTID := strings.TrimSpace(string(p.Metadata[MetadataTenantIDKey])); metaTID != "" {
			if tid != "" && metaTID != tid {
				return nil, fmt.Errorf("temporal codec: cross-tenant payload metadata mismatch (%q != %q)", metaTID, tid)
			}
			tid = metaTID
		} else if tid == "" {
			tid = extractTenantFieldFromAnyJSON(p.Data)
		}
		if tid == "" {
			return nil, ErrMissingPayloadTenantID
		}

		// Strip any transient `x-openmsp-tenant-id` metadata injected onto the inner payload before marshaling
		innerClone := proto.Clone(p).(*commonpb.Payload)
		delete(innerClone.Metadata, MetadataTenantIDKey)

		rawBytes, err := proto.Marshal(innerClone)
		if err != nil {
			return nil, fmt.Errorf("temporal codec: marshal inner payload: %w", err)
		}

		dek := make([]byte, TemporalDEKSize)
		if _, err := io.ReadFull(rand.Reader, dek); err != nil {
			return nil, fmt.Errorf("temporal codec: generate DEK: %w", err)
		}

		ctx := parentCtx
		var cancel context.CancelFunc
		if _, hasDeadline := parentCtx.Deadline(); !hasDeadline {
			ctx, cancel = c.timeoutCtx()
		}
		wrappedDEK, wrapErr := WrapTemporalDEK(ctx, c.KMS, tid, dek)
		if cancel != nil {
			cancel()
		}
		if wrapErr != nil {
			zeroBytes(dek)
			return nil, wrapErr
		}

		sealedData, sealErr := SealPayloadWithDEK(dek, rawBytes, tid, wrappedDEK)
		zeroBytes(dek)
		if sealErr != nil {
			return nil, sealErr
		}

		out[i] = &commonpb.Payload{
			Metadata: map[string][]byte{
				MetadataEncodingKey:   []byte(MetadataEncryptedV1),
				MetadataTenantIDKey:   []byte(tid),
				MetadataWrappedDEKKey: []byte(wrappedDEK),
			},
			Data: sealedData,
		}
	}
	return out, nil
}

func (c *TenantPayloadCodec) Decode(payloads []*commonpb.Payload) ([]*commonpb.Payload, error) {
	return c.DecodeContext(context.Background(), payloads)
}

func (c *TenantPayloadCodec) DecodeContext(parentCtx context.Context, payloads []*commonpb.Payload) ([]*commonpb.Payload, error) {
	if len(payloads) == 0 {
		return payloads, nil
	}
	if c == nil || c.KMS == nil {
		return nil, errors.New("temporal codec: KMS provider is required")
	}
	out := make([]*commonpb.Payload, len(payloads))
	for i, p := range payloads {
		if p == nil || string(p.Metadata[MetadataEncodingKey]) != MetadataEncryptedV1 {
			out[i] = p
			continue
		}
		tid := strings.TrimSpace(string(p.Metadata[MetadataTenantIDKey]))
		wrappedDEK := strings.TrimSpace(string(p.Metadata[MetadataWrappedDEKKey]))
		if tid == "" || wrappedDEK == "" {
			return nil, errors.New("temporal codec: encrypted payload missing tenant_id or wrapped_dek metadata")
		}

		ctx := parentCtx
		var cancel context.CancelFunc
		if _, hasDeadline := parentCtx.Deadline(); !hasDeadline {
			ctx, cancel = c.timeoutCtx()
		}
		dek, unwrapErr := UnwrapTemporalDEK(ctx, c.KMS, tid, wrappedDEK)
		if cancel != nil {
			cancel()
		}
		if unwrapErr != nil {
			return nil, unwrapErr
		}

		plainBytes, openErr := OpenPayloadWithDEK(dek, p.Data, tid, wrappedDEK)
		zeroBytes(dek)
		if openErr != nil {
			return nil, openErr
		}

		var inner commonpb.Payload
		if err := proto.Unmarshal(plainBytes, &inner); err != nil {
			return nil, fmt.Errorf("temporal codec: unmarshal decrypted payload: %w", err)
		}
		out[i] = &inner
	}
	return out, nil
}

// SealPayloadWithDEK seals `rawInnerPayloadProto` using 12-byte random nonce + AES-256-GCM
// bound to `TemporalPayloadAAD(tenantID, wrappedDEK)`.
func SealPayloadWithDEK(dek, rawInnerPayloadProto []byte, tenantID, wrappedDEK string) ([]byte, error) {
	if len(dek) != TemporalDEKSize {
		return nil, ErrInvalidTemporalDEKSize
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, rawInnerPayloadProto, TemporalPayloadAAD(tenantID, wrappedDEK)), nil
}

// OpenPayloadWithDEK authenticates and decrypts `nonce || ciphertext || tag` under `TemporalPayloadAAD`.
func OpenPayloadWithDEK(dek, sealed []byte, tenantID, wrappedDEK string) ([]byte, error) {
	if len(dek) != TemporalDEKSize {
		return nil, ErrInvalidTemporalDEKSize
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("temporal codec: truncated AES-GCM ciphertext")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, TemporalPayloadAAD(tenantID, wrappedDEK))
}

// ParseAndExtractCodecPayloads parses a ProtoJSON `temporal.api.common.v1.Payloads` request body
// and returns the parsed `*commonpb.Payloads` and the deduplicated set of `tenant_id`s.
func ParseAndExtractCodecPayloads(body []byte, fallbackTenantID string) (*commonpb.Payloads, []string, error) {
	return ParseAndExtractCodecPayloadsWithMode(body, fallbackTenantID, false)
}

// ParseAndExtractCodecPayloadsWithMode enforces strict per-payload tenant attribution on `/codec/encode`
// so unscoped payloads in a multi-payload batch never silently inherit another tenant's KEK (`H-04`).
func ParseAndExtractCodecPayloadsWithMode(body []byte, fallbackTenantID string, isEncode bool) (*commonpb.Payloads, []string, error) {
	var wrapper commonpb.Payloads
	unmarshalOpts := protojson.UnmarshalOptions{DiscardUnknown: true}
	if err := unmarshalOpts.Unmarshal(body, &wrapper); err != nil {
		return nil, nil, fmt.Errorf("invalid Temporal Payloads JSON: %w", err)
	}
	trimmedFallback := strings.TrimSpace(fallbackTenantID)
	seen := make(map[string]bool)
	var tenants []string
	hasUnscopedNonNull := false

	for _, p := range wrapper.Payloads {
		if p == nil || isNullTemporalPayload(p) {
			continue
		}
		if !isEncode && string(p.Metadata[MetadataEncodingKey]) != MetadataEncryptedV1 {
			continue
		}
		tid := inferTenantIDFromPayload(p, trimmedFallback)
		if tid == "" {
			hasUnscopedNonNull = true
			continue
		}
		if !seen[tid] {
			seen[tid] = true
			tenants = append(tenants, tid)
		}
	}
	if isEncode && hasUnscopedNonNull {
		return nil, nil, ErrAmbiguousPayloadTenantID
	}
	if isEncode && trimmedFallback == "" && len(tenants) > 1 {
		// Multi-tenant `/codec/encode` batches without X-OpenMSP-Tenant-Id must have explicit metadata on every payload
		for _, p := range wrapper.Payloads {
			if p == nil || isNullTemporalPayload(p) || string(p.Metadata[MetadataEncodingKey]) == MetadataEncryptedV1 {
				continue
			}
			if strings.TrimSpace(string(p.Metadata[MetadataTenantIDKey])) == "" {
				return nil, nil, ErrAmbiguousPayloadTenantID
			}
		}
	}
	return &wrapper, tenants, nil
}

func MarshalCodecPayloadsJSON(payloads []*commonpb.Payload) ([]byte, error) {
	marshalOpts := protojson.MarshalOptions{UseProtoNames: false}
	return marshalOpts.Marshal(&commonpb.Payloads{Payloads: payloads})
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
