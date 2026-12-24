package server

import (
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestAuditVerificationRequiresSuccessfulReconciliation(t *testing.T) {
	ctx := t.Context()
	tenant := id.NewV7()
	objects := storage.NewMemoryObjectStore("", 0)
	st := &State{ObjectStore: objects}
	pending := postgres.PendingMerkleSealIntent{TenantID: tenant, FromSeq: 1, ToSeq: 2, MerkleRootSHA: strings.Repeat("b", 64)}
	key := expectedWORMMerkleKey(tenant, pending.FromSeq, pending.ToSeq, pending.MerkleRootSHA)
	if _, err := objects.PutWORMObject(ctx, key, []byte("{}"), "application/json", time.Time{}); err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("interrupted database read")
	for _, tc := range []struct {
		name    string
		err     error
		pending bool
	}{
		{"read interrupted", interrupted, true},
		{"pending upload", nil, true},
		{"missing database record", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			result, err := st.verifyTenantAudit(ctx, tenant, func() (*postgres.AuditVerificationSnapshot, error) {
				reads++
				snap := &postgres.AuditVerificationSnapshot{ChainIntact: true, HMACsVerified: true}
				if reads == 1 {
					return snap, nil
				}
				if tc.pending {
					snap.PendingSeals = []postgres.PendingMerkleSealIntent{pending}
				}
				return snap, tc.err
			})
			if tc.err != nil {
				if result != nil || connect.CodeOf(err) != connect.CodeUnavailable || !errors.Is(err, tc.err) {
					t.Fatalf("expected retryable read failure: %v %v", result, err)
				}
				return
			}
			if err != nil || result.WormAnchorsVerified != tc.pending || result.VerifiedAnchorCount != 0 || (result.CorruptedAnchorId == -1) == tc.pending {
				t.Fatalf("reconciled result: %v %v", result, err)
			}
		})
	}
}
