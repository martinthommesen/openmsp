package temporal

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"go.temporal.io/sdk/converter"
)

func TestTenantPayloadCodecEnvelopeIsolationFailureEncryptionAndShredding(t *testing.T) {
	ctx := context.Background()
	localKMS := kms.NewLocalProvider([]byte("audit-root-seed-for-temporal-test"))
	if err := localKMS.EnsureBootstrapKeys(ctx); err != nil {
		t.Fatal(err)
	}
	const tenantA = "624f6d2b-912d-5e5b-ac07-d6be9e182433"
	const tenantB = "71248ef3-7368-50a6-bd4f-06fb91c99613"
	if err := localKMS.EnsureTenantKEK(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if err := localKMS.EnsureTenantKEK(ctx, tenantB); err != nil {
		t.Fatal(err)
	}

	// Verify canonical tenant UUID extraction from Workflow IDs
	wfID := IncidentWorkflowID(tenantA, "wi-123")
	if got := ExtractTenantIDFromWorkflowID(wfID); got != tenantA {
		t.Fatalf("expected ExtractTenantIDFromWorkflowID(%q)=%q, got %q", wfID, tenantA, got)
	}
	childOrderWf := serviceorder.WorkflowID(tenantB, "ord-99") + ":item:pg-db"
	if got := ExtractTenantIDFromWorkflowID(childOrderWf); got != tenantB {
		t.Fatalf("expected child workflow tenant %q, got %q", tenantB, got)
	}

	dcA := NewTenantDataConverter(localKMS, tenantA)
	input := dispatch.IncidentTriageWorkflowInput{
		TenantID:            tenantA,
		WorkItemID:          "wi-123",
		AlarmID:             "alm-456",
		AffectedResourceURI: "sid:resource:k8s:fjord:deploy/payments-checkout",
		SpecificProblem:     "HTTP 5xx SLO burn 18.4x on checkout-gateway",
	}

	payloads, err := dcA.ToPayloads(input)
	if err != nil {
		t.Fatalf("ToPayloads failed: %v", err)
	}
	if len(payloads.Payloads) != 1 {
		t.Fatalf("expected 1 payload, got %d", len(payloads.Payloads))
	}
	encP := payloads.Payloads[0]
	if got := string(encP.Metadata[MetadataEncodingKey]); got != MetadataEncryptedV1 {
		t.Fatalf("expected %s, got %s", MetadataEncryptedV1, got)
	}
	if got := string(encP.Metadata[MetadataTenantIDKey]); got != tenantA {
		t.Fatalf("expected tenant metadata %s, got %s", tenantA, got)
	}
	if strings.Contains(string(encP.Data), "payments-checkout") || strings.Contains(string(encP.Data), "SLO burn") {
		t.Fatal("plaintext leaked into encrypted Temporal Payload.Data")
	}

	// Failure stack traces & messages MUST also be encrypted (`EncodeCommonAttributes: true`)!
	fcA := NewTenantFailureConverter(dcA)
	failureProto := fcA.ErrorToFailure(errors.New("sensitive stack failure on sid:resource:k8s:fjord:deploy/payments-checkout"))
	if strings.Contains(failureProto.GetMessage(), "payments-checkout") {
		t.Fatalf("expected plaintext failure message to be scrubbed into Encrypted EncodedAttributes, got %q", failureProto.GetMessage())
	}
	if failureProto.GetEncodedAttributes() == nil || string(failureProto.GetEncodedAttributes().Metadata[MetadataEncodingKey]) != MetadataEncryptedV1 {
		t.Fatalf("expected Failure.EncodedAttributes to be encrypted under %s", MetadataEncryptedV1)
	}
	restoredErr := fcA.FailureToError(failureProto)
	if restoredErr == nil || !strings.Contains(restoredErr.Error(), "payments-checkout") {
		t.Fatalf("expected FailureToError to restore encrypted failure message, got %v", restoredErr)
	}

	// Round-trip decode succeeds for tenantA
	var roundTrip dispatch.IncidentTriageWorkflowInput
	if err := dcA.FromPayloads(payloads, &roundTrip); err != nil {
		t.Fatalf("FromPayloads failed: %v", err)
	}
	if roundTrip.AffectedResourceURI != input.AffectedResourceURI || roundTrip.SpecificProblem != input.SpecificProblem {
		t.Fatalf("unexpected round-trip payload: %+v", roundTrip)
	}

	// Mixed/unscoped `/codec/encode` batch without X-OpenMSP-Tenant-Id MUST fail closed (`H-04`)!
	plainDC := converter.GetDefaultDataConverter()
	mixedRaw, _ := plainDC.ToPayloads(input, "unscoped-primitive-secret")
	mixedJSON, _ := MarshalCodecPayloadsJSON(mixedRaw.Payloads)
	if _, _, pErr := ParseAndExtractCodecPayloadsWithMode(mixedJSON, "", true); pErr == nil {
		t.Fatal("expected unscoped payload in multi-payload /codec/encode batch to be rejected")
	}

	// Cross-tenant metadata tampering MUST fail AES-GCM / OpenBao Transit AAD verification
	codec := NewTenantPayloadCodec(localKMS, "")
	origTenant := encP.Metadata[MetadataTenantIDKey]
	encP.Metadata[MetadataTenantIDKey] = []byte(tenantB)
	if _, err := codec.Decode(payloads.Payloads); err == nil {
		t.Fatal("expected cross-tenant x-openmsp-tenant-id swap to fail AEAD verification")
	}
	encP.Metadata[MetadataTenantIDKey] = origTenant

	// Cross-context decryption oracle defense
	auditCiphertext, err := localKMS.SealTenantEnvelope(ctx, tenantA, []byte("0123456789abcdef0123456789abcdef"), []byte("audit:forensic:v1|"+tenantA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapTemporalDEK(ctx, localKMS, tenantA, auditCiphertext); err == nil {
		t.Fatal("expected UnwrapTemporalDEK to reject audit_ledger AAD ciphertext (oracle defense)")
	}
	wrongSizeCiphertext, err := localKMS.SealTenantEnvelope(ctx, tenantA, []byte("not-32-bytes"), TemporalDEKAAD(tenantA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapTemporalDEK(ctx, localKMS, tenantA, wrongSizeCiphertext); err == nil {
		t.Fatal("expected UnwrapTemporalDEK to reject non-32-byte plaintext")
	}

	// Crypto-shredding Tenant A immediately renders both workflow payloads AND Failure stack traces undecryptable!
	if err := localKMS.ShredTenantKEK(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := codec.Decode(payloads.Payloads); !errors.Is(err, kms.ErrKeyShredded) {
		t.Fatalf("expected ErrKeyShredded after ShredTenantKEK, got: %v", err)
	}

	dcB := NewTenantDataConverter(localKMS, tenantB)
	bPayloads, err := dcB.ToPayloads(dispatch.IncidentTriageWorkflowInput{TenantID: tenantB, WorkItemID: "wi-b"})
	if err != nil {
		t.Fatalf("Tenant B encode after Tenant A shred failed: %v", err)
	}
	var outB dispatch.IncidentTriageWorkflowInput
	if err := dcB.FromPayloads(bPayloads, &outB); err != nil || outB.WorkItemID != "wi-b" {
		t.Fatalf("Tenant B decode failed: err=%v out=%+v", err, outB)
	}
}
