package kms

import (
	"bytes"
	"context"
	"testing"

	"github.com/martinthommesen/openmsp/internal/id"
)

func TestLocalProviderEnvelopeAADSubjectDEKCacheEvictionAndShredding(t *testing.T) {
	ctx := context.Background()
	p := NewLocalProvider([]byte("unit-test-audit-hmac-key-0123456789"))

	tenantA := id.DemoTenantFjordBankID
	tenantB := id.DemoTenantOsloLogisticsID
	subjectA := id.DemoActorHenrikID

	if err := p.EnsureBootstrapKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureTenantKEK(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureTenantKEK(ctx, tenantB); err != nil {
		t.Fatal(err)
	}

	// 1. Audit HMAC sign + verify + tamper detection
	frame := []byte("36:" + tenantA + ";1:1;10:seed.event;")
	sig, err := p.SignAuditFrame(ctx, frame)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := p.VerifyAuditFrame(ctx, frame, sig)
	if err != nil || !ok {
		t.Fatalf("expected valid audit HMAC, got ok=%v err=%v", ok, err)
	}
	tamperedOK, _ := p.VerifyAuditFrame(ctx, []byte("tampered"), sig)
	if tamperedOK {
		t.Fatal("expected tampered frame to fail HMAC verification")
	}

	// 2. Tenant AEAD envelope bound to AAD rejects cross-tenant or wrong-AAD decryption
	aad := []byte(tenantA + "|jcs-hash-1")
	ct, err := p.SealTenantEnvelope(ctx, tenantA, []byte(`{"diff":"secret"}`), aad)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := p.OpenTenantEnvelope(ctx, tenantA, ct, aad)
	if err != nil || string(pt) != `{"diff":"secret"}` {
		t.Fatalf("OpenTenantEnvelope failed: pt=%s err=%v", string(pt), err)
	}
	if _, err := p.OpenTenantEnvelope(ctx, tenantB, ct, aad); err == nil {
		t.Fatal("expected cross-tenant KEK decrypt to fail")
	}
	if _, err := p.OpenTenantEnvelope(ctx, tenantA, ct, []byte("wrong-aad")); err == nil {
		t.Fatal("expected wrong AAD decrypt to fail")
	}

	// 3. Subject DEK wrap, cache hit, EvictSubjectDEK, and ShredTenantKEK
	wrapped, dek1, err := p.GenerateSubjectDEK(ctx, tenantA, subjectA)
	if err != nil {
		t.Fatal(err)
	}
	dek2, err := p.UnwrapSubjectDEK(ctx, tenantA, subjectA, wrapped)
	if err != nil || !bytes.Equal(dek1, dek2) {
		t.Fatalf("UnwrapSubjectDEK mismatch: err=%v", err)
	}
	p.EvictSubjectDEK(tenantA, subjectA)

	// After ShredTenantKEK, both cached and uncached unwrap + envelope decrypt MUST fail permanently!
	if err := p.ShredTenantKEK(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UnwrapSubjectDEK(ctx, tenantA, subjectA, wrapped); err == nil {
		t.Fatal("expected UnwrapSubjectDEK after ShredTenantKEK to fail")
	}
	if _, err := p.OpenTenantEnvelope(ctx, tenantA, ct, aad); err == nil {
		t.Fatal("expected OpenTenantEnvelope after ShredTenantKEK to fail")
	}
}
