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
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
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

func (s *State) verifySingleAuditEntry(ctx context.Context, e audit.Entry) bool {
	storedSum := sha256.Sum256([]byte(e.TenantKEKForensicEnvelope))
	if !strings.EqualFold(e.StoredPayloadSHA256, hex.EncodeToString(storedSum[:])) {
		return false
	}
	if !strings.EqualFold(audit.ComputeEntryHash(e), e.EntryHash) {
		return false
	}
	if s.PGStore != nil {
		if s.KMS == nil {
			return false
		}
		ok, err := s.KMS.VerifyAuditFrame(ctx, audit.FormatChainHMACFrame(e.EntryHash), e.OpenBaoTransitHMAC)
		return err == nil && ok
	}
	if s.AuditLedger == nil {
		return false
	}
	return s.AuditLedger.VerifyEntryHMAC(e)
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
	if s == nil || s.ObjectStore == nil {
		return nil, true, errors.New("object storage is not initialized")
	}
	if maxBatch <= 0 {
		maxBatch = DefaultMerkleBatchSize
	}
	if maxBatch > 2048 {
		maxBatch = 2048
	}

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

	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		sysSess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
		// Phase 1 (`B19`): Reserve (or deterministically resume) `PENDING_SEAL` intent in SQL.
		intent, nonePending, rErr := s.PGStore.ReservePendingMerkleSeal(ctx, sysSess, tenantID, maxBatch)
		if rErr != nil {
			return nil, false, rErr
		}
		if nonePending || intent == nil {
			return nil, true, nil
		}
		// Phase 2: Upload or idempotently reuse the WORM bundle in S3 outside any SQL transaction.
		prepared, uErr := buildAndUploadWORMBundle(intent.FromSeq, intent.ToSeq, intent.EntryHashes, intent.TerminalEpochUS)
		if uErr != nil {
			return nil, false, uErr
		}
		if prepared.MerkleRootSha256 != "" && prepared.MerkleRootSha256 != intent.MerkleRootSHA {
			return nil, false, fmt.Errorf("merkle root mismatch for pending seal [%d..%d]: expected=%s got=%s",
				intent.FromSeq, intent.ToSeq, intent.MerkleRootSHA, prepared.MerkleRootSha256)
		}
		// Phase 3: Atomically finalize `PENDING_SEAL` -> `SEALED` in SQL.
		saved, fErr := s.PGStore.FinalizePendingMerkleSeal(
			ctx, sysSess, tenantID,
			intent.FromSeq, intent.ToSeq,
			prepared.OpenbaoTransitSig, prepared.WormObjectUri, prepared.WormBundleSha256,
		)
		if fErr != nil {
			return nil, false, fErr
		}
		return saved, false, nil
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

// VerifyTenantWORMAnchorsContext verifies every recorded `MerkleAnchorView` AND live S3 WORM
// object inventory (`ListWORMObjects`) for `tenantID` against a consistent `audit_ledger` snapshot.
func (s *State) VerifyTenantWORMAnchorsContext(ctx context.Context, sess postgres.SessionContext, tenantID string) (verified bool, count int64, corruptedAnchorID int64, err error) {
	return s.VerifyTenantWORMAnchorsWithSnapshotContext(ctx, sess, tenantID, nil)
}

func (s *State) VerifyTenantWORMAnchorsWithSnapshotContext(ctx context.Context, sess postgres.SessionContext, tenantID string, snapshotHashes []string) (verified bool, count int64, corruptedAnchorID int64, err error) {
	return s.VerifyTenantWORMAnchorsWithConsistentSnapshotContext(ctx, sess, tenantID, snapshotHashes, nil)
}

func (s *State) VerifyTenantWORMAnchorsWithConsistentSnapshotContext(
	ctx context.Context,
	sess postgres.SessionContext,
	tenantID string,
	snapshotHashes []string,
	snapshotAnchors []*v1.MerkleAnchorView,
) (verified bool, count int64, corruptedAnchorID int64, err error) {
	if s == nil {
		return false, 0, 0, errors.New("state is not initialized")
	}
	if s.ObjectStore == nil {
		if strings.EqualFold(strings.TrimSpace(s.Drivers.S3ObjectStoreDriver), "s3") || s.Config.Profile == "production-ha" {
			return false, 0, 0, fmt.Errorf("%w: object storage is required for WORM Merkle anchor verification", ErrWORMStorageUnavailable)
		}
		return true, 0, 0, nil
	}

	const maxBoundaryRetries = 2
	curHashes := snapshotHashes
	curAnchors := snapshotAnchors

	for attempt := 0; attempt <= maxBoundaryRetries; attempt++ {
		var anchors []*v1.MerkleAnchorView
		var dbHashes []string
		if curAnchors != nil {
			anchors = CloneSlice(curAnchors)
			dbHashes = curHashes
		} else if s.PGStore != nil {
			if curHashes == nil {
				snap, sErr := s.PGStore.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tenantID)
				if sErr != nil {
					return false, 0, 0, sErr
				}
				anchors = snap.SealedAnchors
				dbHashes = snap.EntryHashes
			} else {
				var lErr error
				anchors, lErr = s.PGStore.ListMerkleAnchors(ctx, sess, tenantID)
				if lErr != nil {
					return false, 0, 0, lErr
				}
				dbHashes = curHashes
			}
		} else {
			s.mu.RLock()
			anchors = CloneSlice(s.merkleAnchors[tenantID])
			s.mu.RUnlock()
			dbHashes = curHashes
		}

		listedWORM, lErr := s.ObjectStore.ListWORMObjects(ctx, fmt.Sprintf("tenants/%s/merkle/", tenantID))
		if lErr != nil {
			return false, 0, 0, fmt.Errorf("%w: list WORM anchors: %w", ErrWORMStorageUnavailable, lErr)
		}

		anchoredKeys := make(map[string]bool, len(anchors))
		for _, a := range anchors {
			key, ok := extractWORMMerkleKey(a.WormObjectUri, s.ObjectStore.AuditWORMBucket(), tenantID)
			if !ok {
				return false, 0, a.Id, nil
			}
			anchoredKeys[key] = true
		}

		var unindexedKeys []string
		for _, obj := range listedWORM {
			if strings.HasSuffix(obj.Key, ".json") && !anchoredKeys[obj.Key] {
				unindexedKeys = append(unindexedKeys, obj.Key)
			}
		}

		if len(unindexedKeys) > 0 {
			// Check whether any unindexed WORM objects belong to an active two-phase `PENDING_SEAL`
			// or a legitimate concurrent seal that committed between our DB snapshot and S3 listing (`B19`, `B20`).
			pendingKeySet := make(map[string]bool)
			if s.PGStore != nil {
				if pSeals, pErr := s.PGStore.ListPendingMerkleSeals(ctx, sess, tenantID); pErr == nil {
					for _, ps := range pSeals {
						pendingKeySet[expectedWORMMerkleKey(tenantID, ps.FromSeq, ps.ToSeq, ps.MerkleRootSHA)] = true
					}
				}
			}

			var unexplained []string
			for _, k := range unindexedKeys {
				if pendingKeySet[k] {
					continue
				}
				unexplained = append(unexplained, k)
			}

			if len(unexplained) > 0 && attempt < maxBoundaryRetries {
				// Re-read anchors once to check if a concurrent seal just finalized them (`B20`).
				var refreshedAnchors []*v1.MerkleAnchorView
				var refreshedHashes []string
				if s.PGStore != nil {
					if snap, rErr := s.PGStore.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tenantID); rErr == nil && snap != nil {
						refreshedAnchors = snap.SealedAnchors
						refreshedHashes = snap.EntryHashes
					}
				} else {
					s.mu.RLock()
					refreshedAnchors = CloneSlice(s.merkleAnchors[tenantID])
					s.mu.RUnlock()
					entries := s.AuditLedger.List(tenantID, 1, 0)
					refreshedHashes = make([]string, 0, len(entries))
					for _, e := range entries {
						refreshedHashes = append(refreshedHashes, e.EntryHash)
					}
				}
				refreshedKeySet := make(map[string]bool, len(refreshedAnchors))
				for _, a := range refreshedAnchors {
					if key, ok := extractWORMMerkleKey(a.WormObjectUri, s.ObjectStore.AuditWORMBucket(), tenantID); ok {
						refreshedKeySet[key] = true
					}
				}
				boundaryMoved := false
				for _, k := range unexplained {
					if refreshedKeySet[k] {
						boundaryMoved = true
						break
					}
				}
				if boundaryMoved {
					curAnchors = refreshedAnchors
					curHashes = refreshedHashes
					continue
				}
			}
			if len(unexplained) > 0 {
				// S3 Object Lock WORM storage contains an anchor bundle whose DB row was deleted or truncated!
				return false, 0, -1, nil
			}
		}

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
		if dbHashes == nil {
			if s.PGStore != nil {
				var hErr error
				dbHashes, hErr = s.PGStore.ListAuditEntryHashesInRange(ctx, sess, tenantID, 1, maxToSeq)
				if hErr != nil {
					return false, 0, anchors[0].Id, hErr
				}
			} else {
				entries := s.AuditLedger.List(tenantID, 1, maxToSeq)
				dbHashes = make([]string, 0, len(entries))
				for _, e := range entries {
					dbHashes = append(dbHashes, e.EntryHash)
				}
			}
		}
		if int64(len(dbHashes)) < maxToSeq {
			if attempt < maxBoundaryRetries {
				// A concurrent seal may have committed past the caller's earlier snapshotHashes (`B20`);
				// re-acquire a single consistent snapshot before declaring ledger truncation.
				curAnchors = nil
				curHashes = nil
				continue
			}
			return false, 0, anchors[len(anchors)-1].Id, nil
		}

		for idx, a := range anchors {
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
	return false, 0, 0, fmt.Errorf("%w: exceeded concurrent seal reconciliation retries", ErrWORMStorageUnavailable)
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

	return runIdempotent(ctx, s.State, caller, tenant.Id, "SealMerkleAnchor", req.Msg.IdempotencyKey, req.Msg, func() (*v1.SealMerkleAnchorResponse, error) {
		anchor, nonePending, sErr := s.State.SealTenantMerkleAnchorContext(ctx, tenant.Id, int(req.Msg.MaxBatchEntries))
		if sErr != nil {
			if errors.Is(sErr, ErrWORMStorageUnavailable) {
				return nil, connect.NewError(connect.CodeUnavailable, sErr)
			}
			return nil, connect.NewError(connect.CodeInternal, sErr)
		}
		return &v1.SealMerkleAnchorResponse{
			Anchor:              anchor,
			NoUnanchoredEntries: nonePending,
		}, nil
	})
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
		anchor      *v1.MerkleAnchorView
		entry       audit.Entry
		entryIntact bool
		sess        postgres.SessionContext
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
		entryIntact = s.State.verifySingleAuditEntry(ctx, entry)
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
		entryIntact = s.State.verifySingleAuditEntry(ctx, entry)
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
		sigOK, _ := s.State.verifyMerkleRootSignature(ctx, tenant.Id, bundle.FromSeq, bundle.ToSeq, bundle.MerkleRootSHA256, bundle.OpenBaoTransitSig)
		wormOK = sigOK
	}

	var leafHashes []string
	if pErr == nil {
		leafHashes = bundle.LeafEntryHashes
	} else {
		// Query under caller's own authorized `sess` (NEVER `system_projector`) so proof_verified vs worm_object_verified distinguishes DB vs WORM corruption.
		if s.State.PGStore != nil {
			leafHashes, _ = s.State.PGStore.ListAuditEntryHashesInRange(ctx, sess, tenant.Id, anchor.FromSeq, anchor.ToSeq)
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

func isTerminalTraceExecutionStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "COMPLETED",
		"COMPLETED_REMEDIATED",
		"COMPLETED_OBSERVED",
		"REMEDIATED",
		"OBSERVED_NO_ACTION",
		"OBSERVE_ONLY_UNCONFIGURED",
		"DENIED",
		"DENIED_BY_POLICY",
		"REJECTED",
		"REJECTED_BY_QUORUM",
		"APPROVAL_REJECTED",
		"APPROVAL_EXPIRED",
		"FAILED",
		"REMEDIATION_FAILED",
		"CANCELLED",
		"CANCELLED_BY_OPERATOR":
		return true
	default:
		return false
	}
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
			terminal := ex.CompletedAt != nil || isTerminalTraceExecutionStatus(ex.Status)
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
		terminal := ex.CompletedAt != nil || isTerminalTraceExecutionStatus(ex.Status)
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
						if json.Unmarshal(ev.TokenizedPayload, &payload) == nil && (payload.Terminal || isTerminalTraceExecutionStatus(payload.Status)) {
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

// =============================================================================
// 3. Server-Side Blueprint JSON-Schema + Layer-2 Override + CEL Enforcement (`M4`)
// =============================================================================

func isBetterBlueprintVersion(cand, best *v1.Blueprint) bool {
	if best == nil {
		return true
	}
	candPub := cand.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	bestPub := best.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	if candPub != bestPub {
		return candPub
	}
	if cand.MajorVersion != best.MajorVersion {
		return cand.MajorVersion > best.MajorVersion
	}
	if cand.MinorVersion != best.MinorVersion {
		return cand.MinorVersion > best.MinorVersion
	}
	return cand.Id > best.Id
}

func (s *ControlPlaneServer) resolveBlueprintAndOverride(
	ctx context.Context,
	sess postgres.SessionContext,
	tenantID string,
	blueprintIDOrKey string,
) (*v1.Blueprint, *v1.TenantBlueprintOverride, error) {
	trimmed := strings.TrimSpace(blueprintIDOrKey)
	if trimmed == "" {
		return nil, nil, nil
	}
	if s.State.PGStore != nil {
		var bp *v1.Blueprint
		if len(trimmed) == 36 {
			bp, _ = s.State.PGStore.GetBlueprint(ctx, sess, trimmed)
			if bp != nil && bp.OwnerTenantId != "" && bp.OwnerTenantId != tenantID {
				bp = nil
			}
		}
		if bp == nil {
			bps, lErr := s.State.PGStore.ListBlueprints(ctx, sess)
			if lErr != nil {
				return nil, nil, lErr
			}
			for _, cand := range bps {
				if cand.OwnerTenantId != "" && cand.OwnerTenantId != tenantID {
					continue
				}
				if cand.Id == trimmed {
					bp = cand
					break
				}
				if cand.Key == trimmed && isBetterBlueprintVersion(cand, bp) {
					bp = cand
				}
			}
		}
		if bp == nil {
			return nil, nil, nil
		}
		var matchedOv *v1.TenantBlueprintOverride
		if ovs, oErr := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID); oErr == nil {
			for _, ov := range ovs {
				if ov.Enabled && ov.BlueprintKey == bp.Key && ov.CompatibleMajorVersion == bp.MajorVersion {
					matchedOv = ov
					break
				}
			}
		}
		return bp, matchedOv, nil
	}

	// Note: caller in `createWorkItemLocked` already holds `s.State.mu.Lock()`, so do not re-lock here!
	var bp *v1.Blueprint
	if direct, ok := s.State.blueprints[trimmed]; ok && (direct.OwnerTenantId == "" || direct.OwnerTenantId == tenantID) {
		bp = direct
	} else {
		for _, cand := range s.State.blueprints {
			if cand.Key == trimmed && (cand.OwnerTenantId == "" || cand.OwnerTenantId == tenantID) && isBetterBlueprintVersion(cand, bp) {
				bp = cand
			}
		}
	}
	if bp == nil {
		return nil, nil, nil
	}
	ov := s.State.overrides[overrideKey(tenantID, bp.Key, bp.MajorVersion)]
	if ov != nil && !ov.Enabled {
		ov = nil
	}
	return bp, ov, nil
}

// pinnedEffectiveSchemaSnapshot is persisted inside `work_items.pinned_effective_schema`
// (and `State.workItemPinnedSchemas` in memory) at creation time so subsequent minor blueprint
// releases or tenant override edits never retroactively change validation or transition rules
// for existing tickets (`B07`).
type pinnedEffectiveSchemaSnapshot struct {
	BlueprintKey            string `json:"blueprint_key,omitempty"`
	JSONSchema              string `json:"json_schema,omitempty"`
	OverridePatchJSON       string `json:"override_patch_json,omitempty"`
	BaseTransitionGuard     string `json:"base_transition_guard,omitempty"`
	ExtTransitionGuard      string `json:"ext_transition_guard,omitempty"`
	BaseTransitionGuardExpr string `json:"base_transition_guard_expr,omitempty"`
	OverrideTransitionGuard string `json:"override_transition_guard_expr,omitempty"`
	TransitionGuardExpr     string `json:"transition_guard_expr,omitempty"`
	TeamRoutingExpr         string `json:"team_routing_expr,omitempty"`
	PriorityCalcExpr        string `json:"priority_calc_expr,omitempty"`
}

func buildPinnedEffectiveSchemaSnapshot(bp *v1.Blueprint, ov *v1.TenantBlueprintOverride, prioExpr, routeExpr string) *postgres.WorkItemPinnedSchema {
	if bp == nil {
		return nil
	}
	baseGuard := strings.TrimSpace(bp.GetCelRules().GetTransitionGuardExpr())
	extGuard := strings.TrimSpace(ov.GetCelGuardExtensions().GetTransitionGuardExpr())
	combinedGuard := baseGuard
	if extGuard != "" {
		if combinedGuard != "" {
			combinedGuard = "(" + combinedGuard + ") && (" + extGuard + ")"
		} else {
			combinedGuard = extGuard
		}
	}
	snap := pinnedEffectiveSchemaSnapshot{
		BlueprintKey:            bp.Key,
		JSONSchema:              bp.JsonSchema,
		OverridePatchJSON:       ov.GetSchemaSubtypePatchJson(),
		BaseTransitionGuard:     baseGuard,
		ExtTransitionGuard:      extGuard,
		BaseTransitionGuardExpr: baseGuard,
		OverrideTransitionGuard: extGuard,
		TransitionGuardExpr:     combinedGuard,
		TeamRoutingExpr:         strings.TrimSpace(routeExpr),
		PriorityCalcExpr:        strings.TrimSpace(prioExpr),
	}
	raw, _ := json.Marshal(snap)
	var ovVer int64
	if ov != nil {
		ovVer = int64(ov.OverrideVersion)
	}
	return &postgres.WorkItemPinnedSchema{
		BlueprintMajorVersion:     bp.MajorVersion,
		BlueprintMinorVersion:     bp.MinorVersion,
		TenantOverrideVersion:     ovVer,
		PinnedEffectiveSchemaJSON: raw,
	}
}

// validateAndEvaluateWorkItemBlueprints enforces merged Layer-1 + Layer-2 Blueprint JSON Schemas,
// canonicalizes Blueprint `Key` -> UUID (`msg.BlueprintId` and `item.BlueprintId`), rejects unknown
// or non-`PUBLISHED` Blueprints (`M4-P0-08`), populates `(pinnedOverrideID, pinnedOverrideVersion)`,
// and evaluates merged CEL `priority_calc_expr` and `team_routing_expr`.
func (s *ControlPlaneServer) validateAndEvaluateWorkItemBlueprints(
	ctx context.Context,
	sess postgres.SessionContext,
	msg *v1.CreateWorkItemRequest,
	currentPrio int32,
	explicitPriorityProvided bool,
) (effectivePrio int32, routedTeamRef string, pinnedOvID string, pinnedOvVer int32, err error) {
	effectivePrio, routedTeamRef, pinnedOvID, pinnedOvVer, _, err = s.validateAndEvaluateWorkItemBlueprintsWithPin(
		ctx, sess, msg, currentPrio, explicitPriorityProvided,
	)
	return effectivePrio, routedTeamRef, pinnedOvID, pinnedOvVer, err
}

// validateAndEvaluateWorkItemBlueprintsWithPin performs full Layer-1 + Layer-2 validation and
// returns an immutable `*postgres.WorkItemPinnedSchema` snapshot captured at creation time (`B07`).
func (s *ControlPlaneServer) validateAndEvaluateWorkItemBlueprintsWithPin(
	ctx context.Context,
	sess postgres.SessionContext,
	msg *v1.CreateWorkItemRequest,
	currentPrio int32,
	explicitPriorityProvided bool,
) (effectivePrio int32, routedTeamRef string, pinnedOvID string, pinnedOvVer int32, pinnedSchema *postgres.WorkItemPinnedSchema, err error) {
	effectivePrio = currentPrio

	// 1. Validate & canonicalize each ServiceOrderItem's Blueprint and `service_characteristics_json`
	for idx, item := range msg.OrderItems {
		if item == nil || strings.TrimSpace(item.BlueprintId) == "" {
			continue
		}
		itemBP, itemOv, rErr := s.resolveBlueprintAndOverride(ctx, sess, msg.TenantId, item.BlueprintId)
		if rErr != nil {
			return 0, "", "", 0, nil, connect.NewError(connect.CodeInternal, rErr)
		}
		if itemBP == nil {
			return 0, "", "", 0, nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("order_items[%d]: blueprint %q not found", idx, item.BlueprintId))
		}
		if itemBP.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			return 0, "", "", 0, nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("order_items[%d]: blueprint %q is not PUBLISHED (status=%s)", idx, itemBP.Key, itemBP.Status.String()))
		}
		item.BlueprintId = itemBP.Id
		itemPayload := strings.TrimSpace(item.ServiceCharacteristicsJson)
		if itemPayload == "" {
			itemPayload = "{}"
		}
		if _, vErr := blueprint.ValidatePayloadAgainstBlueprint(itemBP.JsonSchema, itemOv.GetSchemaSubtypePatchJson(), itemPayload); vErr != nil {
			return 0, "", "", 0, nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("order_items[%d] (%s): %w", idx, itemBP.Key, vErr))
		}
	}

	// 2. Validate & canonicalize root `msg.BlueprintId` + `msg.CustomFieldsJson` and evaluate CEL rules
	if strings.TrimSpace(msg.BlueprintId) == "" {
		return effectivePrio, "", "", 0, nil, nil
	}
	bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, msg.TenantId, msg.BlueprintId)
	if rErr != nil {
		return 0, "", "", 0, nil, connect.NewError(connect.CodeInternal, rErr)
	}
	if bp == nil {
		return 0, "", "", 0, nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("blueprint %q not found", msg.BlueprintId))
	}
	if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
		return 0, "", "", 0, nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint %q is not PUBLISHED (status=%s)", bp.Key, bp.Status.String()))
	}
	msg.BlueprintId = bp.Id
	if ov != nil {
		pinnedOvID = ov.Id
		pinnedOvVer = ov.OverrideVersion
	}

	payloadToValidate := strings.TrimSpace(msg.CustomFieldsJson)
	shouldValidateRootPayload := payloadToValidate != "" ||
		(len(msg.OrderItems) == 0 && bp.Kind != v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW)
	var fields map[string]any
	if shouldValidateRootPayload {
		if payloadToValidate == "" {
			payloadToValidate = "{}"
		}
		decoded, vErr := blueprint.ValidatePayloadAgainstBlueprint(bp.JsonSchema, ov.GetSchemaSubtypePatchJson(), payloadToValidate)
		if vErr != nil {
			return 0, "", "", 0, nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s: %w", bp.Key, vErr))
		}
		fields = decoded
	} else if len(msg.OrderItems) > 0 && strings.TrimSpace(msg.OrderItems[0].ServiceCharacteristicsJson) != "" {
		fields, _ = blueprint.DecodeNormalizedFields(msg.OrderItems[0].ServiceCharacteristicsJson)
	}
	if fields == nil {
		fields = map[string]any{}
	}

	envStr, _ := fields["environment"].(string)
	evalCtx := blueprint.EvalContext{
		Kind:        msg.Kind.String(),
		Severity:    msg.Severity.String(),
		Priority:    int64(effectivePrio),
		Environment: envStr,
		Fields:      fields,
	}

	// Layer-2 CEL expressions override Layer-1 when non-empty
	prioExpr := bp.GetCelRules().GetPriorityCalcExpr()
	if ovPrio := ov.GetCelGuardExtensions().GetPriorityCalcExpr(); strings.TrimSpace(ovPrio) != "" {
		prioExpr = ovPrio
	}
	if !explicitPriorityProvided && strings.TrimSpace(prioExpr) != "" && s.State.CEL != nil {
		if calcPrio, pErr := s.State.CEL.EvalPriorityCalc(prioExpr, evalCtx); pErr == nil && calcPrio >= 1 {
			effectivePrio = calcPrio
			evalCtx.Priority = int64(effectivePrio)
		}
	}

	routeExpr := bp.GetCelRules().GetTeamRoutingExpr()
	if ovRoute := ov.GetCelGuardExtensions().GetTeamRoutingExpr(); strings.TrimSpace(ovRoute) != "" {
		routeExpr = ovRoute
	}
	if strings.TrimSpace(msg.AssignedTeamId) == "" && strings.TrimSpace(routeExpr) != "" && s.State.CEL != nil {
		if routed, tErr := s.State.CEL.EvalTeamRoute(routeExpr, evalCtx); tErr == nil && strings.TrimSpace(routed) != "" {
			routedTeamRef = strings.TrimSpace(routed)
		}
	}

	pinnedSchema = buildPinnedEffectiveSchemaSnapshot(bp, ov, prioExpr, routeExpr)
	return effectivePrio, routedTeamRef, pinnedOvID, pinnedOvVer, pinnedSchema, nil
}

// loadWorkItemPinnedSchema reads the immutable blueprint/override snapshot pinned to `wi` at creation time (`B07`).
// In memory mode callers may hold `s.State.mu.Lock()`, so this helper never acquires `s.State.mu`.
func (s *ControlPlaneServer) loadWorkItemPinnedSchema(
	ctx context.Context,
	sess postgres.SessionContext,
	wi *v1.WorkItem,
) (*postgres.WorkItemPinnedSchema, *pinnedEffectiveSchemaSnapshot, error) {
	if wi == nil || strings.TrimSpace(wi.Id) == "" {
		return nil, nil, nil
	}
	var ps *postgres.WorkItemPinnedSchema
	if s.State.PGStore != nil {
		fetched, err := s.State.PGStore.GetWorkItemPinnedSchema(ctx, sess, wi.TenantId, wi.Id)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
		if fetched.BlueprintMajorVersion > 0 || len(fetched.PinnedEffectiveSchemaJSON) > 0 {
			ps = &fetched
		}
	} else if s.State.workItemPinnedSchemas != nil {
		ps = s.State.workItemPinnedSchemas[wi.Id]
	}
	if ps == nil || len(ps.PinnedEffectiveSchemaJSON) == 0 {
		return ps, nil, nil
	}
	rawTrimmed := strings.TrimSpace(string(ps.PinnedEffectiveSchemaJSON))
	if rawTrimmed == "" || rawTrimmed == "{}" || rawTrimmed == "null" {
		return ps, nil, nil
	}
	var snap pinnedEffectiveSchemaSnapshot
	if err := json.Unmarshal(ps.PinnedEffectiveSchemaJSON, &snap); err != nil {
		return ps, nil, nil
	}
	if snap.BaseTransitionGuardExpr == "" && snap.BaseTransitionGuard != "" {
		snap.BaseTransitionGuardExpr = snap.BaseTransitionGuard
	}
	if snap.OverrideTransitionGuard == "" && snap.ExtTransitionGuard != "" {
		snap.OverrideTransitionGuard = snap.ExtTransitionGuard
	}
	if strings.TrimSpace(snap.JSONSchema) == "" &&
		strings.TrimSpace(snap.OverridePatchJSON) == "" &&
		strings.TrimSpace(snap.BaseTransitionGuardExpr) == "" &&
		strings.TrimSpace(snap.OverrideTransitionGuard) == "" &&
		strings.TrimSpace(snap.TransitionGuardExpr) == "" {
		return ps, nil, nil
	}
	return ps, &snap, nil
}

// validateWorkItemPayloadWithPinnedSchema validates an existing WorkItem's updated `custom_fields_json`
// strictly against the blueprint & override rules pinned when the ticket was created (`B07`), falling
// back to live blueprint lookup only for legacy pre-v1.0.1 tickets that lack a pinned snapshot.
func (s *ControlPlaneServer) validateWorkItemPayloadWithPinnedSchema(
	ctx context.Context,
	sess postgres.SessionContext,
	wi *v1.WorkItem,
	customFieldsJSON string,
) (string, error) {
	if wi == nil {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("work item is required"))
	}
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("custom_fields_json cannot be mutated after SERVICE_ORDER dispatch"))
	}
	trimmed := strings.TrimSpace(customFieldsJSON)
	if trimmed == "" {
		trimmed = "{}"
	}
	if strings.TrimSpace(wi.BlueprintId) == "" {
		if _, err := blueprint.DecodeNormalizedFields(trimmed); err != nil {
			return "", connect.NewError(connect.CodeInvalidArgument, err)
		}
		return trimmed, nil
	}

	_, snap, pErr := s.loadWorkItemPinnedSchema(ctx, sess, wi)
	if pErr != nil {
		return "", connect.NewError(connect.CodeInternal, pErr)
	}
	if snap != nil && strings.TrimSpace(snap.JSONSchema) != "" {
		if _, vErr := blueprint.ValidatePayloadAgainstBlueprint(snap.JSONSchema, snap.OverridePatchJSON, trimmed); vErr != nil {
			label := firstNonEmptyString(snap.BlueprintKey, wi.BlueprintId)
			return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s (pinned): %w", label, vErr))
		}
		return trimmed, nil
	}

	bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, wi.TenantId, wi.BlueprintId)
	if rErr != nil {
		return "", connect.NewError(connect.CodeInternal, rErr)
	}
	if bp == nil {
		if _, err := blueprint.DecodeNormalizedFields(trimmed); err != nil {
			return "", connect.NewError(connect.CodeInvalidArgument, err)
		}
		return trimmed, nil
	}
	if _, vErr := blueprint.ValidatePayloadAgainstBlueprint(bp.JsonSchema, ov.GetSchemaSubtypePatchJson(), trimmed); vErr != nil {
		return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s: %w", bp.Key, vErr))
	}
	return trimmed, nil
}

// evaluateWorkItemTransitionGuardWithPinnedSchema enforces CEL `transition_guard_expr` rules strictly
// from the ticket's creation-time pinned blueprint/override snapshot (`B07`), falling back to live
// blueprint lookup only for legacy unpinned tickets.
func (s *ControlPlaneServer) evaluateWorkItemTransitionGuardWithPinnedSchema(
	ctx context.Context,
	sess postgres.SessionContext,
	wi *v1.WorkItem,
	targetState string,
) error {
	if wi == nil || strings.TrimSpace(wi.BlueprintId) == "" || s.State.CEL == nil {
		return nil
	}
	fields, _ := blueprint.DecodeNormalizedFields(wi.CustomFieldsJson)
	if fields == nil {
		fields = map[string]any{}
	}
	envStr, _ := fields["environment"].(string)
	fromCanon := postgres.FromSQLLifecycleState(postgres.ToSQLLifecycleState(wi.Kind, wi.LifecycleState))
	evalCtx := blueprint.EvalContext{
		Kind:        wi.Kind.String(),
		Severity:    wi.Severity.String(),
		Priority:    int64(wi.Priority),
		FromState:   fromCanon,
		ToState:     targetState,
		Environment: envStr,
		Fields:      fields,
	}

	_, snap, pErr := s.loadWorkItemPinnedSchema(ctx, sess, wi)
	if pErr != nil {
		return connect.NewError(connect.CodeInternal, pErr)
	}
	if snap != nil {
		baseGuard := strings.TrimSpace(snap.BaseTransitionGuardExpr)
		extGuard := strings.TrimSpace(snap.OverrideTransitionGuard)
		if baseGuard != "" {
			allowed, gErr := s.State.CEL.EvalGuard(baseGuard, evalCtx)
			if gErr != nil || !allowed {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint Layer-1 CEL transition guard rejected %s -> %s", fromCanon, targetState))
			}
		}
		if extGuard != "" {
			allowed, gErr := s.State.CEL.EvalGuard(extGuard, evalCtx)
			if gErr != nil || !allowed {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint Layer-2 CEL transition guard rejected %s -> %s", fromCanon, targetState))
			}
		}
		if baseGuard == "" && extGuard == "" {
			if combined := strings.TrimSpace(snap.TransitionGuardExpr); combined != "" {
				allowed, gErr := s.State.CEL.EvalGuard(combined, evalCtx)
				if gErr != nil || !allowed {
					return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("pinned blueprint CEL transition guard rejected %s -> %s", fromCanon, targetState))
				}
			}
		}
		return nil
	}

	bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, wi.TenantId, wi.BlueprintId)
	if rErr != nil {
		return connect.NewError(connect.CodeInternal, rErr)
	}
	if bp == nil {
		return nil
	}
	if baseGuard := strings.TrimSpace(bp.GetCelRules().GetTransitionGuardExpr()); baseGuard != "" {
		allowed, gErr := s.State.CEL.EvalGuard(baseGuard, evalCtx)
		if gErr != nil || !allowed {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint Layer-1 CEL transition guard rejected %s -> %s", fromCanon, targetState))
		}
	}
	if extGuard := strings.TrimSpace(ov.GetCelGuardExtensions().GetTransitionGuardExpr()); extGuard != "" {
		allowed, gErr := s.State.CEL.EvalGuard(extGuard, evalCtx)
		if gErr != nil || !allowed {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint Layer-2 CEL transition guard rejected %s -> %s", fromCanon, targetState))
		}
	}
	return nil
}
