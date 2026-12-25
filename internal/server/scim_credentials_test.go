package server

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"google.golang.org/protobuf/proto"
)

type unavailableAuditSigner struct{ kms.Provider }

func (unavailableAuditSigner) SignAuditFrame(context.Context, []byte) (string, error) {
	return "", errors.New("audit signing unavailable")
}

func TestSCIMCredentialReceipt(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			m := &v1.CreateScimTokenRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Description: "Primary workforce directory", TtlSeconds: 3600}
			issue := func() *v1.CreateScimTokenResponse {
				t.Helper()
				r, err := c.cp.CreateScimToken(ctx, v101AuthReq(m, c.token))
				if err != nil {
					t.Fatal(err)
				}
				if r.Header().Get("Cache-Control") != "no-store" {
					t.Error("credential response was cacheable")
				}
				return r.Msg
			}
			first := issue()
			if first.PlaintextBearerToken == "" || first.AuditSeal == nil {
				t.Fatal("missing initial token or audit seal")
			}
			var receipt []byte
			st := c.cp.State
			if db := st.PGStore; db != nil {
				provider, _ := st.ProviderIDs()
				sess := scimSystemSession(provider, c.tenant, id.NewV7())
				if err := db.WithTx(ctx, sess, func(tx pgx.Tx) error {
					return tx.QueryRow(ctx, `SELECT response_bytes FROM public.command_idempotency_ledger
        WHERE tenant_id=$1 AND idempotency_key=$2`, c.tenant, m.IdempotencyKey).Scan(&receipt)
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				st.idempotencyMu.Lock()
				for k, v := range st.idempotencyLedger {
					if k.Key == m.IdempotencyKey {
						receipt = bytes.Clone(v.ResponseBytes)
					}
				}
				st.idempotencyMu.Unlock()
			}
			if len(receipt) == 0 {
				t.Fatal("no stored receipt")
			}
			if bytes.Contains(receipt, []byte(first.PlaintextBearerToken)) || bytes.Contains(receipt, []byte(m.Description)) {
				t.Error("stored plaintext or free text in a credential receipt")
			}
			again := issue()
			if !id.IsUUID(first.TokenId) || again.TokenId != first.TokenId || !proto.Equal(again.AuditSeal, first.AuditSeal) || again.PlaintextBearerToken != "" {
				t.Fatal("retry did not return only the stable ID and seal")
			}
			list := func() *v1.ScimToken {
				t.Helper()
				res, err := c.cp.ListScimTokens(ctx, v101AuthReq(&v1.ListScimTokensRequest{TenantId: c.tenant}, c.token))
				if err != nil || len(res.Msg.Tokens) != 1 || res.Msg.Tokens[0].Id != first.TokenId {
					t.Fatalf("expected a single credential: %v", err)
				}
				return res.Msg.Tokens[0]
			}
			if token := list(); token.ExpiresAt.AsTime().Sub(token.CreatedAt.AsTime()) != time.Hour || token.Description != m.Description || token.LastUsedAt != nil {
				t.Fatal("invalid metadata after issuance")
			}
			r := httptest.NewRequest("GET", "/scim/v2/ServiceProviderConfig", nil)
			r.Header.Set("Authorization", "Bearer "+first.PlaintextBearerToken)
			if tenant, tokenID, err := c.cp.authenticateSCIMRequest(ctx, r); err != nil || tenant != c.tenant || tokenID != first.TokenId || list().LastUsedAt == nil {
				t.Fatalf("credential did not authenticate and record use: %v", err)
			}
			revoke := &v1.RevokeScimTokenRequest{TenantId: c.tenant, TokenId: first.TokenId}
			withdraw := func() (*connect.Response[v1.RevokeScimTokenResponse], error) {
				return c.cp.RevokeScimToken(ctx, v101AuthReq(revoke, c.token))
			}
			if _, err := withdraw(); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("revoked without a key: %v", err)
			}
			revoke.IdempotencyKey = id.NewV7()
			if db := st.PGStore; db != nil {
				signer := db.KMS
				db.KMS = unavailableAuditSigner{signer}
				_, err := withdraw()
				db.KMS = signer
				if err == nil || list().RevokedAt != nil {
					t.Fatal("revocation committed without its audit seal")
				}
			}
			done, err := withdraw()
			if err != nil || done.Msg.AuditSeal == nil {
				t.Fatalf("revoke: %v", err)
			}
			revoked := list()
			if revoked.RevokedAt == nil {
				t.Fatal("no record of revocation")
			}
			if _, _, err := c.cp.authenticateSCIMRequest(ctx, r); err == nil {
				t.Fatal("revoked credential still usable")
			}
			retry, err := withdraw()
			if err != nil || !proto.Equal(done.Msg, retry.Msg) || !proto.Equal(revoked, list()) {
				t.Fatalf("replayed revocation changed audit or credential: %v", err)
			}
			if !proto.Equal(issue(), again) {
				t.Fatal("creation retry changed after revocation")
			}
		})
	}
}

func TestSCIMCredentialValidation(t *testing.T) {
	c := commandClient(t, false)
	for _, m := range []*v1.CreateScimTokenRequest{
		{TenantId: c.tenant, IdempotencyKey: "  "},
		{TenantId: c.tenant, IdempotencyKey: id.NewV7(), TtlSeconds: -1},
		{TenantId: c.tenant, IdempotencyKey: id.NewV7(), TtlSeconds: math.MaxInt64},
	} {
		if _, err := c.cp.CreateScimToken(t.Context(), v101AuthReq(m, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("invalid token input accepted, ttl %d: %v", m.TtlSeconds, err)
		}
	}
}
