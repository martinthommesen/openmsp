package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultMerkleBatchSize     = 256
	DefaultWORMRetentionPeriod = 365 * 24 * time.Hour
)

// ErrWORMStorageUnavailable indicates a transient or transport-level object-storage error
// during WORM Merkle anchor verification, distinct from cryptographic tampering (`B20`).
var ErrWORMStorageUnavailable = errors.New("audit WORM object storage unavailable")

func isWORMIntegrityError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, storage.ErrObjectNotFound) || errors.Is(err, storage.ErrWORMImmutable) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "does not match dedicated worm bucket") ||
		strings.Contains(msg, "malformed s3:// uri") ||
		strings.Contains(msg, "disallowed path sequence") ||
		strings.Contains(msg, "empty s3 uri")
}

// =============================================================================
// 1. RFC-6962 WORM Merkle Anchor Rollup, Signing & Verification (`M4`)
// =============================================================================

func (s *State) signMerkleRootFrame(ctx context.Context, tenantID string, fromSeq, toSeq int64, merkleRootHex string) (string, error) {
	frame := audit.FormatMerkleRootSignFrame(tenantID, fromSeq, toSeq, merkleRootHex)
	if s.KMS != nil {
		return s.KMS.SignAuditFrame(ctx, frame)
	}
	return "", errors.New("audit KMS provider is not initialized")
}

func (s *State) verifyMerkleRootSignature(ctx context.Context, tenantID string, fromSeq, toSeq int64, merkleRootHex, sig string) (bool, error) {
	if s.KMS == nil {
		return false, errors.New("audit KMS provider is not initialized")
	}
	frame := audit.FormatMerkleRootSignFrame(tenantID, fromSeq, toSeq, merkleRootHex)
	return s.KMS.VerifyAuditFrame(ctx, frame, sig)
}

func extractWORMMerkleKey(wormURI, expectedBucket, tenantID string) (string, bool) {
	trimmed := strings.TrimSpace(wormURI)
	bucketPrefix := "s3://" + expectedBucket + "/"
	expectedTenantPrefix := fmt.Sprintf("s3://%s/tenants/%s/merkle/", expectedBucket, tenantID)
	if !strings.HasPrefix(trimmed, expectedTenantPrefix) {
		return "", false
	}
	keyAndQuery := strings.TrimPrefix(trimmed, bucketPrefix)
	keyPart := keyAndQuery
	if qIdx := strings.IndexByte(keyAndQuery, '?'); qIdx >= 0 {
		keyPart = keyAndQuery[:qIdx]
	}
	if keyPart == "" || strings.Contains(keyPart, "..") || strings.Contains(keyPart, "%") {
		return "", false
	}
	return keyPart, true
}

func expectedWORMMerkleKey(tenantID string, fromSeq, toSeq int64, rootHex string) string {
	prefix := rootHex
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	return fmt.Sprintf("tenants/%s/merkle/%012d-%012d-%s.json", tenantID, fromSeq, toSeq, prefix)
}

func (s *State) verifySingleAuditEntry(ctx context.Context, e audit.Entry) (bool, error) {
	storedSum := sha256.Sum256([]byte(e.TenantKEKForensicEnvelope))
	if !strings.EqualFold(e.StoredPayloadSHA256, hex.EncodeToString(storedSum[:])) {
		return false, nil
	}
	if !strings.EqualFold(audit.ComputeEntryHash(e), e.EntryHash) {
		return false, nil
	}
	if s.PGStore != nil {
		if s.KMS == nil {
			return false, errors.New("audit KMS provider unavailable")
		}
		return s.KMS.VerifyAuditFrame(ctx, audit.FormatChainHMACFrame(e.EntryHash), e.OpenBaoTransitHMAC)
	}
	if s.AuditLedger == nil {
		return false, errors.New("audit ledger unavailable")
	}
	return s.AuditLedger.VerifyEntryHMAC(e), nil
}

// SealTenantMerkleAnchorContext seals any unanchored `audit_ledger` sequences for `tenantID`
// into an RFC-6962 binary Merkle tree using two-phase anchoring (`B19`):
//  1. Reserve (or resume) a durable `PENDING_SEAL` intent for `[from_seq, to_seq]` in SQL.
//  2. Upload (or cryptographically reuse an already-uploaded) canonical RFC-8785 JCS proof
//     bundle into S3 Object Lock WORM storage (`COMPLIANCE`) outside the DB transaction.
//  3. Atomically finalize `PENDING_SEAL` -> `SEALED` in SQL.
//
// Returns `(nil, true, nil)` when there are zero unanchored entries.
func (s *State) SealTenantMerkleAnchorContext(ctx context.Context, tenantID string, maxBatch int) (*v1.MerkleAnchorView, bool, error) {
	return s.sealTenantRange(ctx, tenantID, maxBatch, 0)
}

func sealBatchSize(maxBatch int) int {
	if maxBatch <= 0 {
		return DefaultMerkleBatchSize
	}
	return min(maxBatch, 2048)
}

func (s *State) sealSession(tenantID string) postgres.SessionContext {
	provID, _ := s.ProviderIDs()
	return postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provID, AuthorizedTenantIDs: []string{tenantID}, WriteTenantID: tenantID}
}

func (s *State) sealTenantRange(ctx context.Context, tenantID string, maxBatch int, reservedID int64) (*v1.MerkleAnchorView, bool, error) {
	if s == nil || s.ObjectStore == nil {
		return nil, false, ErrWORMStorageUnavailable
	}
	maxBatch = sealBatchSize(maxBatch)
	s.merkleSealMu.Lock()
	defer s.merkleSealMu.Unlock()

	nowUTC := time.Now().UTC()

	tryReuseExistingWORMBundle := func(callCtx context.Context, fromSeq, toSeq int64, rootHex, wormKey string) (*v1.MerkleAnchorView, bool, error) {
		canonicalURI := fmt.Sprintf("s3://%s/%s", s.ObjectStore.AuditWORMBucket(), wormKey)
		existingRaw, meta, gErr := s.ObjectStore.GetWORMObject(callCtx, canonicalURI)
		if gErr != nil {
			if errors.Is(gErr, storage.ErrObjectNotFound) {
				return nil, false, nil
			}
			return nil, false, gErr
		}
		sum := sha256.Sum256(existingRaw)
		actualSHA := hex.EncodeToString(sum[:])
		bundle, pErr := audit.ParseAndValidateWORMBundle(existingRaw, actualSHA, tenantID, fromSeq, toSeq, rootHex)
		if pErr != nil {
			return nil, false, fmt.Errorf("existing WORM object %s failed validation: %w", canonicalURI, pErr)
		}
		sigOK, sErr := s.verifyMerkleRootSignature(ctx, tenantID, fromSeq, toSeq, rootHex, bundle.OpenBaoTransitSig)
		if sErr != nil {
			return nil, false, sErr
		}
		if !sigOK {
			return nil, false, fmt.Errorf("existing WORM object %s has invalid OpenBao Transit signature", canonicalURI)
		}
		resolvedURI := canonicalURI
		if strings.TrimSpace(meta.VersionID) != "" && !strings.EqualFold(strings.TrimSpace(meta.VersionID), "null") {
			resolvedURI += "?versionId=" + url.QueryEscape(strings.TrimSpace(meta.VersionID))
		}
		return &v1.MerkleAnchorView{
			TenantId:          tenantID,
			FromSeq:           fromSeq,
			ToSeq:             toSeq,
			MerkleRootSha256:  rootHex,
			OpenbaoTransitSig: bundle.OpenBaoTransitSig,
			WormObjectUri:     resolvedURI,
			WormBundleSha256:  actualSHA,
		}, true, nil
	}

	buildAndUploadWORMBundle := func(fromSeq, toSeq int64, entryHashes []string, terminalEpochUS int64) (*v1.MerkleAnchorView, error) {
		rootHex, rErr := audit.ComputeMerkleRoot(entryHashes)
		if rErr != nil {
			return nil, rErr
		}
		wormKey := expectedWORMMerkleKey(tenantID, fromSeq, toSeq, rootHex)

		putCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		// B19 reconciliation: if a prior attempt already wrote this exact immutable WORM object
		// before SQL finalization failed, validate and reuse it idempotently!
		if reused, ok, rCheckErr := tryReuseExistingWORMBundle(putCtx, fromSeq, toSeq, rootHex, wormKey); rCheckErr != nil {
			return nil, rCheckErr
		} else if ok && reused != nil {
			return reused, nil
		}

		sig, sErr := s.signMerkleRootFrame(ctx, tenantID, fromSeq, toSeq, rootHex)
		if sErr != nil {
			return nil, sErr
		}
		anchoredAt := time.Unix(0, 0).UTC()
		if terminalEpochUS > 0 {
			anchoredAt = time.UnixMicro(terminalEpochUS).UTC()
		}
		bundle := audit.WORMMerkleBundle{
			SchemaVersion:     audit.WORMMerkleBundleSchemaV1,
			TenantID:          tenantID,
			FromSeq:           fromSeq,
			ToSeq:             toSeq,
			LeafEntryHashes:   entryHashes,
			MerkleRootSHA256:  rootHex,
			OpenBaoTransitSig: sig,
			AnchoredAtRFC3339: anchoredAt.Format(time.RFC3339),
		}
		jcsBytes, bundleSHA, mErr := audit.MarshalCanonicalWORMBundle(bundle)
		if mErr != nil {
			return nil, mErr
		}
		wormURI, wErr := s.ObjectStore.PutWORMObject(putCtx, wormKey, jcsBytes, "application/json", nowUTC.Add(DefaultWORMRetentionPeriod))
		if wErr != nil {
			if errors.Is(wErr, storage.ErrWORMImmutable) {
				if reused, ok, rCheckErr := tryReuseExistingWORMBundle(putCtx, fromSeq, toSeq, rootHex, wormKey); rCheckErr == nil && ok && reused != nil {
					return reused, nil
				}
			}
			return nil, wErr
		}
		return &v1.MerkleAnchorView{
			TenantId:          tenantID,
			FromSeq:           fromSeq,
			ToSeq:             toSeq,
			MerkleRootSha256:  rootHex,
			OpenbaoTransitSig: sig,
			WormObjectUri:     wormURI,
			WormBundleSha256:  bundleSHA,
		}, nil
	}

	if db := s.PGStore; db != nil {
		sess := s.sealSession(tenantID)
		if reservedID == 0 {
			return db.SealMerkleAnchorWithUpload(ctx, sess, tenantID, maxBatch, buildAndUploadWORMBundle)
		}
		intent, sealed, err := db.LoadMerkleSeal(ctx, sess, tenantID, reservedID)
		if err != nil || sealed != nil {
			return sealed, false, err
		}
		return db.UploadPendingMerkleSeal(ctx, sess, intent, buildAndUploadWORMBundle)
	}

	// In-Memory Mode
	s.mu.RLock()
	var lastAnchored int64
	for _, a := range s.merkleAnchors[tenantID] {
		if a.ToSeq > lastAnchored {
			lastAnchored = a.ToSeq
		}
	}
	s.mu.RUnlock()

	entries := s.AuditLedger.List(tenantID, lastAnchored+1, 0)
	if len(entries) == 0 {
		return nil, true, nil
	}
	if len(entries) > maxBatch {
		entries = entries[:maxBatch]
	}
	fromSeq := entries[0].TenantSeq
	toSeq := entries[len(entries)-1].TenantSeq
	terminalEpochUS := entries[len(entries)-1].OccurredEpochUS
	entryHashes := make([]string, len(entries))
	for i, e := range entries {
		entryHashes[i] = e.EntryHash
	}
	prepared, pErr := buildAndUploadWORMBundle(fromSeq, toSeq, entryHashes, terminalEpochUS)
	if pErr != nil {
		return nil, false, pErr
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.merkleAnchors[tenantID] {
		if existing.FromSeq == fromSeq {
			return proto.Clone(existing).(*v1.MerkleAnchorView), false, nil
		}
	}
	anchor := &v1.MerkleAnchorView{
		Id:                int64(len(s.merkleAnchors[tenantID]) + 1),
		TenantId:          tenantID,
		FromSeq:           fromSeq,
		ToSeq:             toSeq,
		MerkleRootSha256:  prepared.MerkleRootSha256,
		OpenbaoTransitSig: prepared.OpenbaoTransitSig,
		WormObjectUri:     prepared.WormObjectUri,
		WormBundleSha256:  prepared.WormBundleSha256,
		AnchoredAt:        timestamppb.New(nowUTC),
	}
	s.merkleAnchors[tenantID] = append([]*v1.MerkleAnchorView{anchor}, s.merkleAnchors[tenantID]...)
	return proto.Clone(anchor).(*v1.MerkleAnchorView), false, nil
}

// RollupPendingMerkleAnchors reconciles any interrupted `PENDING_SEAL` two-phase intents (`B19`)
// and seals unanchored `audit_ledger` ranges into S3 Object Lock WORM storage across active tenants,
// using the per-pod `s.InstanceID()` leader lease (`merkle_anchor_leader`) and isolating per-tenant errors.
func (s *State) RollupPendingMerkleAnchors(ctx context.Context) (int, error) {
	if s == nil || s.ObjectStore == nil {
		return 0, nil
	}
	if !s.AcquireShortLeaderLease(ctx, "merkle_anchor_leader") {
		return 0, nil
	}

	var tenantIDs []string
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		tenants, err := s.PGStore.ListTenants(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		})
		if err != nil {
			return 0, err
		}
		for _, t := range tenants {
			if t != nil && t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
				tenantIDs = append(tenantIDs, t.Id)
			}
		}
	} else {
		s.mu.RLock()
		for tid, t := range s.tenants {
			if t != nil && t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
				tenantIDs = append(tenantIDs, tid)
			}
		}
		s.mu.RUnlock()
	}

	sealedCount := 0
	var firstErr error
	for _, tid := range tenantIDs {
		// Reconcile any interrupted `PENDING_SEAL` rows first (`B19`).
		if s.PGStore != nil {
			provID, _ := s.ProviderIDs()
			sysSess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tid},
				WriteTenantID:       tid,
			}
			pendingIntents, pErr := s.PGStore.ListPendingMerkleSeals(ctx, sysSess, tid)
			if pErr != nil {
				if firstErr == nil {
					firstErr = pErr
				}
				continue
			}
			pendingFailed := false
			for range pendingIntents {
				anchor, nonePending, sErr := s.SealTenantMerkleAnchorContext(ctx, tid, DefaultMerkleBatchSize)
				if sErr != nil {
					if firstErr == nil {
						firstErr = sErr
					}
					pendingFailed = true
					break
				}
				if !nonePending && anchor != nil {
					sealedCount++
				}
			}
			if pendingFailed {
				continue
			}
		}

		anchor, nonePending, err := s.SealTenantMerkleAnchorContext(ctx, tid, DefaultMerkleBatchSize)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !nonePending && anchor != nil {
			sealedCount++
		}
	}
	return sealedCount, firstErr
}

func (s *State) readAuditSnapshot(ctx context.Context, sess postgres.SessionContext, tenantID string) (*postgres.AuditVerificationSnapshot, error) {
	if s.PGStore != nil {
		return s.PGStore.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tenantID)
	}
	// In memory a seal publishes its object before installing the local row.
	s.merkleSealMu.Lock()
	defer s.merkleSealMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := &postgres.AuditVerificationSnapshot{SealedAnchors: CloneSlice(s.merkleAnchors[tenantID])}
	snap.ChainIntact, snap.HMACsVerified, snap.Count, snap.FirstCorruptedSeq = s.AuditLedger.VerifyChain(tenantID)
	for _, e := range s.AuditLedger.List(tenantID, 1, 0) {
		snap.EntryHashes = append(snap.EntryHashes, e.EntryHash)
	}
	return snap, nil
}

// Verify the object listing against one database snapshot. The listing may
// include uploads that began after the first read. A single read after the
// listing covers every visible upload, including seals still in progress.
func (s *State) verifyTenantAudit(ctx context.Context, tenantID string, read func() (*postgres.AuditVerificationSnapshot, error)) (*v1.VerifyAuditChainResponse, error) {
	snapshot := func() (*postgres.AuditVerificationSnapshot, error) {
		snap, err := read()
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("read audit verification snapshot: %w", err))
		}
		if snap == nil {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("audit verification snapshot unavailable"))
		}
		return snap, nil
	}
	snap, err := snapshot()
	if err != nil {
		return nil, err
	}
	indexed := true
	if s.ObjectStore == nil {
		if strings.EqualFold(strings.TrimSpace(s.Drivers.S3ObjectStoreDriver), "s3") || s.Config.Profile == "production-ha" {
			return nil, connect.NewError(connect.CodeUnavailable, ErrWORMStorageUnavailable)
		}
	} else {
		listed, err := s.ObjectStore.ListWORMObjects(ctx, fmt.Sprintf("tenants/%s/merkle/", tenantID))
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("%w: list WORM anchors: %w", ErrWORMStorageUnavailable, err))
		}
		if !s.allUploadsIndexed(tenantID, snap, listed) {
			snap, err = snapshot()
			if err != nil {
				return nil, err
			}
			indexed = s.allUploadsIndexed(tenantID, snap, listed)
		}
	}
	out := &v1.VerifyAuditChainResponse{
		ChainIntact: snap.ChainIntact, OpenbaoHmacsVerified: snap.HMACsVerified,
		VerifiedEntryCount: snap.Count, FirstCorruptedSeq: snap.FirstCorruptedSeq,
	}
	if s.ObjectStore == nil {
		out.WormAnchorsVerified = true
		return out, nil
	}
	if !indexed {
		out.CorruptedAnchorId = -1
		return out, nil
	}
	out.WormAnchorsVerified, out.VerifiedAnchorCount, out.CorruptedAnchorId, err = s.verifySealedAnchors(ctx, tenantID, snap)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return out, nil
}

func (s *State) allUploadsIndexed(tenantID string, snap *postgres.AuditVerificationSnapshot, objects []storage.ObjectSummary) bool {
	keys := make(map[string]bool, len(snap.SealedAnchors)+len(snap.PendingSeals))
	for _, a := range snap.SealedAnchors {
		if key, ok := extractWORMMerkleKey(a.WormObjectUri, s.ObjectStore.AuditWORMBucket(), tenantID); ok {
			keys[key] = true
		}
	}
	for _, p := range snap.PendingSeals {
		keys[expectedWORMMerkleKey(tenantID, p.FromSeq, p.ToSeq, p.MerkleRootSHA)] = true
	}
	for _, obj := range objects {
		if strings.HasSuffix(obj.Key, ".json") && !keys[obj.Key] {
			return false
		}
	}
	return true
}

func (s *State) verifySealedAnchors(ctx context.Context, tenantID string, snap *postgres.AuditVerificationSnapshot) (bool, int64, int64, error) {
	anchors := snap.SealedAnchors
	dbHashes := snap.EntryHashes
	if len(anchors) == 0 {
		return true, 0, 0, nil
	}
	sort.Slice(anchors, func(i, j int) bool {
		if anchors[i].FromSeq != anchors[j].FromSeq {
			return anchors[i].FromSeq < anchors[j].FromSeq
		}
		return anchors[i].Id < anchors[j].Id
	})
	if anchors[0].FromSeq != 1 {
		return false, 0, anchors[0].Id, nil
	}
	for i := 1; i < len(anchors); i++ {
		if anchors[i].FromSeq != anchors[i-1].ToSeq+1 {
			return false, int64(i), anchors[i].Id, nil
		}
	}

	maxToSeq := anchors[len(anchors)-1].ToSeq
	if int64(len(dbHashes)) < maxToSeq {
		return false, 0, anchors[len(anchors)-1].Id, nil
	}
	for idx, a := range anchors {
		if _, ok := extractWORMMerkleKey(a.WormObjectUri, s.ObjectStore.AuditWORMBucket(), tenantID); !ok {
			return false, int64(idx), a.Id, nil
		}
		rawBundle, _, wErr := s.ObjectStore.GetWORMObject(ctx, a.WormObjectUri)
		if wErr != nil {
			if isWORMIntegrityError(wErr) {
				return false, int64(idx), a.Id, nil
			}
			return false, int64(idx), a.Id, fmt.Errorf("%w: fetch WORM bundle %s: %w", ErrWORMStorageUnavailable, a.WormObjectUri, wErr)
		}
		bundle, pErr := audit.ParseAndValidateWORMBundle(rawBundle, a.WormBundleSha256, tenantID, a.FromSeq, a.ToSeq, a.MerkleRootSha256)
		if pErr != nil {
			return false, int64(idx), a.Id, nil
		}
		if strings.TrimSpace(bundle.OpenBaoTransitSig) != strings.TrimSpace(a.OpenbaoTransitSig) {
			return false, int64(idx), a.Id, nil
		}
		sigOK, sErr := s.verifyMerkleRootSignature(ctx, tenantID, bundle.FromSeq, bundle.ToSeq, bundle.MerkleRootSHA256, bundle.OpenBaoTransitSig)
		if sErr != nil {
			return false, int64(idx), a.Id, sErr
		}
		if !sigOK {
			return false, int64(idx), a.Id, nil
		}

		for i, leafHash := range bundle.LeafEntryHashes {
			dbIdx := int(a.FromSeq-1) + i
			if dbIdx < 0 || dbIdx >= len(dbHashes) || !strings.EqualFold(dbHashes[dbIdx], leafHash) {
				return false, int64(idx), a.Id, nil
			}
		}
	}
	return true, int64(len(anchors)), 0, nil
}

func (s *ControlPlaneServer) SealMerkleAnchor(ctx context.Context, req *connect.Request[v1.SealMerkleAnchorRequest]) (*connect.Response[v1.SealMerkleAnchorResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() && !caller.IsWorker() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("manual WORM Merkle anchor sealing is restricted to MSP operators"))
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	tenant, exists, canFull, _, authErr := s.canInspectAuditTenantContext(ctx, caller, tenantID, minZed)
	if authErr != nil {
		return nil, authErr
	}
	if !exists || tenant == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("active full audit or JIT elevation required to seal Merkle anchors on tenant"))
	}

	return s.State.sealRequestedRange(ctx, caller, tenant.Id, req.Msg)
}

func (s *State) sealRequestedRange(ctx context.Context, caller CallerPrincipal, tenantID string, req *v1.SealMerkleAnchorRequest) (*connect.Response[v1.SealMerkleAnchorResponse], error) {
	// The receipt fixes the range in the same commit as the upload intent.
	// Object storage and finalization run after commit and may safely resume.
	limit := sealBatchSize(int(req.MaxBatchEntries))
	receipt, err := runIdempotent(ctx, s, caller, tenantID, "SealMerkleAnchor", req.IdempotencyKey, req, func(ctx context.Context) (*v1.SealMerkleAnchorResponse, error) {
		if s.PGStore != nil {
			intent, empty, err := s.PGStore.ReservePendingMerkleSeal(ctx, s.sealSession(tenantID), tenantID, limit)
			if err != nil {
				return nil, err
			}
			if empty {
				return &v1.SealMerkleAnchorResponse{NoUnanchoredEntries: true}, nil
			}
			return &v1.SealMerkleAnchorResponse{Anchor: &v1.MerkleAnchorView{Id: intent.ID, TenantId: tenantID}}, nil
		}
		anchor, none, err := s.SealTenantMerkleAnchorContext(ctx, tenantID, limit)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		return &v1.SealMerkleAnchorResponse{Anchor: anchor, NoUnanchoredEntries: none}, nil
	})
	if err != nil || s.PGStore == nil || receipt.Msg.NoUnanchoredEntries {
		return receipt, err
	}
	anchorID := receipt.Msg.GetAnchor().GetId()
	if anchorID <= 0 {
		return nil, connect.NewError(connect.CodeDataLoss, errors.New("missing reserved audit range"))
	}
	anchor, _, err := s.sealTenantRange(ctx, tenantID, limit, anchorID)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(&v1.SealMerkleAnchorResponse{Anchor: anchor}), nil
}

func (s *ControlPlaneServer) GetMerkleProof(ctx context.Context, req *connect.Request[v1.GetMerkleProofRequest]) (*connect.Response[v1.GetMerkleProofResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req.Msg.TenantSeq <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_seq must be >= 1"))
	}
	tenantID, fErr := s.resolveAuditTargetTenantFenced(ctx, caller, req.Msg.TenantId)
	if fErr != nil {
		return nil, fErr
	}
	minZed := ExtractMinZedToken(req.Header())
	tenant, exists, canFull, canMeta, authErr := s.canInspectAuditTenantContext(ctx, caller, tenantID, minZed)
	if authErr != nil {
		return nil, authErr
	}
	if !exists || tenant == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !canMeta {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("merkle proof access denied"))
	}

	var (
		anchor *v1.MerkleAnchorView
		entry  audit.Entry
		sess   postgres.SessionContext
	)

	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		scope := postgres.MapRoleToScopeMode(caller.Role)
		if canMeta && scope == "client_approver" {
			scope = "compliance_auditor"
		}
		sess = postgres.SessionContext{
			ScopeMode:           scope,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenant.Id},
		}
		var gErr error
		anchor, entry, gErr = s.State.PGStore.GetMerkleAnchorAndEntryForSeq(ctx, sess, tenant.Id, req.Msg.TenantSeq)
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("audit sequence %d has not been sealed into a WORM Merkle anchor yet", req.Msg.TenantSeq))
			}
			return nil, connect.NewError(connect.CodeInternal, gErr)
		}
	} else {
		s.State.mu.RLock()
		for _, a := range s.State.merkleAnchors[tenant.Id] {
			if a.FromSeq <= req.Msg.TenantSeq && a.ToSeq >= req.Msg.TenantSeq {
				anchor = proto.Clone(a).(*v1.MerkleAnchorView)
				break
			}
		}
		s.State.mu.RUnlock()
		if anchor == nil {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("audit sequence %d has not been sealed into a WORM Merkle anchor yet", req.Msg.TenantSeq))
		}
		entries := s.State.AuditLedger.List(tenant.Id, req.Msg.TenantSeq, req.Msg.TenantSeq)
		if len(entries) == 0 {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("audit entry not found"))
		}
		entry = entries[0]
	}

	entryIntact, err := s.State.verifySingleAuditEntry(ctx, entry)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("verify audit entry: %w", err))
	}

	if s.State.ObjectStore == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("object storage is not initialized"))
	}
	if _, ok := extractWORMMerkleKey(anchor.WormObjectUri, s.State.ObjectStore.AuditWORMBucket(), tenant.Id); !ok {
		return nil, connect.NewError(connect.CodeDataLoss, errors.New("recorded WORM object URI does not match tenant audit WORM prefix"))
	}
	rawBundle, _, wErr := s.State.ObjectStore.GetWORMObject(ctx, anchor.WormObjectUri)
	if wErr != nil {
		if !isWORMIntegrityError(wErr) {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("%w: fetch WORM Merkle bundle %s: %w", ErrWORMStorageUnavailable, anchor.WormObjectUri, wErr))
		}
		return nil, connect.NewError(connect.CodeDataLoss, fmt.Errorf("fetch WORM Merkle bundle %s: %w", anchor.WormObjectUri, wErr))
	}
	bundle, pErr := audit.ParseAndValidateWORMBundle(rawBundle, anchor.WormBundleSha256, tenant.Id, anchor.FromSeq, anchor.ToSeq, anchor.MerkleRootSha256)
	wormOK := pErr == nil && strings.TrimSpace(bundle.OpenBaoTransitSig) == strings.TrimSpace(anchor.OpenbaoTransitSig)
	if wormOK {
		sigOK, err := s.State.verifyMerkleRootSignature(ctx, tenant.Id, bundle.FromSeq, bundle.ToSeq, bundle.MerkleRootSHA256, bundle.OpenBaoTransitSig)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("verify stored signature: %w", err))
		}
		wormOK = sigOK
	}

	var leafHashes []string
	if pErr == nil {
		leafHashes = bundle.LeafEntryHashes
	} else {
		// Query under caller's own authorized `sess` (NEVER `system_projector`) so proof_verified vs worm_object_verified distinguishes DB vs WORM corruption.
		if s.State.PGStore != nil {
			leafHashes, err = s.State.PGStore.ListAuditEntryHashesInRange(ctx, sess, tenant.Id, anchor.FromSeq, anchor.ToSeq)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("read audit proof entries: %w", err))
			}
		} else {
			for _, e := range s.State.AuditLedger.List(tenant.Id, anchor.FromSeq, anchor.ToSeq) {
				leafHashes = append(leafHashes, e.EntryHash)
			}
		}
	}

	targetIdx := int(req.Msg.TenantSeq - anchor.FromSeq)
	steps, leafHex, _, bErr := audit.BuildInclusionProof(leafHashes, targetIdx)
	if bErr != nil {
		return nil, connect.NewError(connect.CodeDataLoss, bErr)
	}
	treeSize := int64(len(leafHashes))
	proofVerified := entryIntact && audit.VerifyInclusionProofAt(entry.EntryHash, anchor.MerkleRootSha256, int64(targetIdx), treeSize, steps)
	if targetIdx >= 0 && targetIdx < len(leafHashes) && !strings.EqualFold(leafHashes[targetIdx], entry.EntryHash) {
		proofVerified = false
		wormOK = false
	}

	protoSteps := make([]*v1.MerkleProofStep, len(steps))
	for i, st := range steps {
		protoSteps[i] = &v1.MerkleProofStep{
			SiblingHashSha256: st.SiblingHashSHA256,
			SiblingIsLeft:     st.SiblingIsLeft,
		}
	}

	return connect.NewResponse(&v1.GetMerkleProofResponse{
		Anchor:             anchor,
		TenantSeq:          req.Msg.TenantSeq,
		EntryHashSha256:    entry.EntryHash,
		LeafHashSha256:     leafHex,
		ProofPath:          protoSteps,
		ProofVerified:      proofVerified,
		WormObjectVerified: wormOK,
	}), nil
}

// =============================================================================
// 2. Multi-Pod Live WAL-to-JetStream `StreamAgentTrace` Tailing (`M4`)
// =============================================================================

func (s *State) notifyTraceUpdatedLocked() {
	if s.traceWaitCh != nil {
		close(s.traceWaitCh)
	}
	s.traceWaitCh = make(chan struct{})
}

func (s *ControlPlaneServer) streamLiveAgentTrace(
	ctx context.Context,
	caller CallerPrincipal,
	sess postgres.SessionContext,
	tenantID string,
	execID string,
	initialSinceStep int64,
	catchupOnce bool,
	stream *connect.ServerStream[v1.StreamAgentTraceResponse],
) error {
	lastSentStep := initialSinceStep

	// Helper to load current execution status + any frames > lastSentStep
	loadBatch := func() ([]*v1.AgentTraceFrame, bool, <-chan struct{}, error) {
		if s.State.PGStore != nil {
			ex, gErr := s.State.PGStore.GetAgentExecution(ctx, sess, tenantID, execID)
			if gErr != nil || ex == nil {
				return nil, true, nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
			}
			frames, lErr := s.State.PGStore.ListAgentTraceFrames(ctx, sess, tenantID, execID, lastSentStep)
			if lErr != nil {
				return nil, true, nil, connect.NewError(connect.CodeInternal, lErr)
			}
			terminal := ex.CompletedAt != nil || execution.IsTerminal(ex.Status)
			for _, f := range frames {
				if f.Phase == v1.TracePhase_TRACE_PHASE_COMPLETE || f.Phase == v1.TracePhase_TRACE_PHASE_ERROR {
					terminal = true
				}
			}
			return frames, terminal, nil, nil
		}

		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		waitCh := s.State.traceWaitCh
		ex, ok := s.State.agentExecs[execID]
		if !ok || ex.TenantId != tenantID {
			return nil, true, waitCh, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
		}
		terminal := ex.CompletedAt != nil || execution.IsTerminal(ex.Status)
		var out []*v1.AgentTraceFrame
		for _, f := range s.State.agentTraces[ex.Id] {
			if f.StepIndex > lastSentStep {
				cf := proto.Clone(f).(*v1.AgentTraceFrame)
				if cf.Phase == v1.TracePhase_TRACE_PHASE_COMPLETE || cf.Phase == v1.TracePhase_TRACE_PHASE_ERROR {
					terminal = true
				}
				out = append(out, cf)
			}
		}
		return out, terminal, waitCh, nil
	}

	// Fast preflight check: verify execution exists (and avoid spinning up an OrderedConsumer
	// on non-existent or already-terminal executions).
	preFrames, preTerminal, memWaitCh, preErr := loadBatch()
	if preErr != nil {
		return preErr
	}
	if catchupOnce || preTerminal {
		sentAny := false
		for _, f := range preFrames {
			if f.StepIndex > lastSentStep {
				if sErr := stream.Send(&v1.StreamAgentTraceResponse{Frame: f}); sErr != nil {
					return sErr
				}
				lastSentStep = f.StepIndex
				sentAny = true
			}
		}
		if !sentAny && !catchupOnce && !preTerminal {
			_ = stream.Send(nil)
		}
		return nil
	}

	// If NATS JetStream is active and execution is still live, create an ephemeral ordered consumer
	// (with 15s InactiveThreshold + explicit defer DeleteConsumer) BEFORE taking a fresh PostgreSQL
	// snapshot so zero race-window WAL frames can slip between snapshot & tail!
	var jsWakeCh chan struct{}
	var jsTerminalCh chan struct{}
	var jsFrameCh chan *v1.AgentTraceFrame
	var consumeCtx jetstream.ConsumeContext

	if s.State.PGStore != nil && s.State.StreamBus != nil && s.State.StreamBus.JS != nil && len(tenantID) == 36 {
		if walStream, sErr := s.State.StreamBus.JS.Stream(ctx, bootstrap.JetStreamWALStreamName); sErr == nil {
			subject := fmt.Sprintf("openmsp.%s.agent_traces", tenantID)
			if oc, cErr := walStream.OrderedConsumer(ctx, jetstream.OrderedConsumerConfig{
				FilterSubjects:    []string{subject},
				DeliverPolicy:     jetstream.DeliverNewPolicy,
				InactiveThreshold: 15 * time.Second,
			}); cErr == nil {
				if info := oc.CachedInfo(); info != nil && info.Name != "" {
					cName := info.Name
					defer func() {
						dCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
						defer cancel()
						_ = walStream.DeleteConsumer(dCtx, cName)
					}()
				}
				jsWakeCh = make(chan struct{}, 1)
				jsTerminalCh = make(chan struct{}, 1)
				jsFrameCh = make(chan *v1.AgentTraceFrame, 64)
				signalWake := func() {
					select {
					case jsWakeCh <- struct{}{}:
					default:
					}
				}
				cc, subErr := oc.Consume(func(msg jetstream.Msg) {
					var ev streaming.RelayedWALEvent
					if json.Unmarshal(msg.Data(), &ev) != nil || ev.TenantID != tenantID || ev.EntityID != execID {
						return
					}
					switch ev.EntityType {
					case "agent_trace_frame":
						var payload struct {
							ClaimCheck          bool   `json:"claim_check"`
							StepIndex           int64  `json:"step_index"`
							Phase               string `json:"phase"`
							Summary             string `json:"summary"`
							TokenizedDetailJSON string `json:"tokenized_detail_json"`
							CreatedAtUnixMS     int64  `json:"created_at_unix_ms"`
							FrameID             string `json:"frame_id"`
						}
						if json.Unmarshal(ev.TokenizedPayload, &payload) != nil || payload.ClaimCheck || payload.StepIndex <= 0 {
							signalWake()
							return
						}
						ts := timestamppb.Now()
						if payload.CreatedAtUnixMS > 0 {
							ts = timestamppb.New(time.UnixMilli(payload.CreatedAtUnixMS).UTC())
						}
						frame := &v1.AgentTraceFrame{
							StepIndex:           payload.StepIndex,
							Phase:               postgres.FromSQLTracePhase(payload.Phase),
							Summary:             payload.Summary,
							TokenizedDetailJson: payload.TokenizedDetailJSON,
							Timestamp:           ts,
							FrameId:             payload.FrameID,
						}
						select {
						case jsFrameCh <- frame:
						default:
							signalWake()
						}
					case "agent_execution":
						var payload struct {
							Status   string `json:"status"`
							Terminal bool   `json:"terminal"`
						}
						if json.Unmarshal(ev.TokenizedPayload, &payload) == nil && (payload.Terminal || execution.IsTerminal(postgres.FromSQLAgentExecStatus(payload.Status))) {
							select {
							case jsTerminalCh <- struct{}{}:
							default:
							}
						}
					}
				})
				if subErr == nil {
					consumeCtx = cc
					defer consumeCtx.Stop()
				}
			}
		}
	}

	// 1. Send fresh post-consumer snapshot batch
	initialFrames, terminal, memWaitCh, bErr := loadBatch()
	if bErr != nil {
		return bErr
	}
	sentAny := false
	for _, f := range initialFrames {
		if f.StepIndex > lastSentStep {
			if sErr := stream.Send(&v1.StreamAgentTraceResponse{Frame: f}); sErr != nil {
				return sErr
			}
			lastSentStep = f.StepIndex
			sentAny = true
		}
	}
	if terminal {
		return nil
	}
	if !sentAny {
		if sErr := stream.Send(nil); sErr != nil {
			return sErr
		}
	}

	flushOrderedFromDB := func() (bool, error) {
		frames, isTerm, _, lErr := loadBatch()
		if lErr != nil {
			return true, lErr
		}
		for _, f := range frames {
			if f.StepIndex > lastSentStep {
				if sErr := stream.Send(&v1.StreamAgentTraceResponse{Frame: f}); sErr != nil {
					return true, sErr
				}
				lastSentStep = f.StepIndex
			}
		}
		return isTerm, nil
	}

	// 2. Live tailing loop (WAL -> NATS JetStream in multi-pod Postgres mode; waitCh in memory mode)
	safetyTicker := time.NewTicker(2 * time.Second)
	defer safetyTicker.Stop()

	for {
		if consumeCtx != nil {
			select {
			case <-ctx.Done():
				return nil
			case f := <-jsFrameCh:
				if f.StepIndex <= lastSentStep {
					continue
				}
				if f.StepIndex == lastSentStep+1 {
					if sErr := stream.Send(&v1.StreamAgentTraceResponse{Frame: f}); sErr != nil {
						return sErr
					}
					lastSentStep = f.StepIndex
					if f.Phase == v1.TracePhase_TRACE_PHASE_COMPLETE || f.Phase == v1.TracePhase_TRACE_PHASE_ERROR {
						return nil
					}
					continue
				}
				// Gap detected (`f.StepIndex > lastSentStep + 1`): re-hydrate strictly ordered frames from PostgreSQL!
				isTerm, lErr := flushOrderedFromDB()
				if lErr != nil {
					return lErr
				}
				if isTerm {
					return nil
				}
			case <-jsWakeCh:
				isTerm, lErr := flushOrderedFromDB()
				if lErr != nil {
					return lErr
				}
				if isTerm {
					return nil
				}
			case <-jsTerminalCh:
				_, lErr := flushOrderedFromDB()
				return lErr
			case <-safetyTicker.C:
				if pErr := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); pErr != nil {
					return pErr
				}
				isTerm, lErr := flushOrderedFromDB()
				if lErr != nil {
					return lErr
				}
				if isTerm {
					return nil
				}
			}
		} else if s.State.PGStore != nil {
			// Postgres without NATS StreamBus fallback
			select {
			case <-ctx.Done():
				return nil
			case <-safetyTicker.C:
				if pErr := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); pErr != nil {
					return pErr
				}
				isTerm, lErr := flushOrderedFromDB()
				if lErr != nil {
					return lErr
				}
				if isTerm {
					return nil
				}
			}
		} else {
			// In-Memory Mode: zero-polling channel wakeup via `traceWaitCh` + periodic JIT re-verification
			select {
			case <-ctx.Done():
				return nil
			case <-safetyTicker.C:
				s.State.mu.RLock()
				pErr := s.State.CheckPermissionLocked(caller, tenantID, PermReadOperational)
				s.State.mu.RUnlock()
				if pErr != nil {
					return pErr
				}
			case <-memWaitCh:
				s.State.mu.RLock()
				pErr := s.State.CheckPermissionLocked(caller, tenantID, PermReadOperational)
				s.State.mu.RUnlock()
				if pErr != nil {
					return pErr
				}
				frames, isTerm, nextCh, lErr := loadBatch()
				if lErr != nil {
					return lErr
				}
				memWaitCh = nextCh
				for _, f := range frames {
					if f.StepIndex > lastSentStep {
						if sErr := stream.Send(&v1.StreamAgentTraceResponse{Frame: f}); sErr != nil {
							return sErr
						}
						lastSentStep = f.StepIndex
					}
				}
				if isTerm {
					return nil
				}
			}
		}
	}
}
