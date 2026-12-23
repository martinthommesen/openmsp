package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultMerkleBatchSize     = 256
	DefaultWORMRetentionPeriod = 365 * 24 * time.Hour
)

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
// into an RFC-6962 binary Merkle tree, signs the root frame via OpenBao Transit, uploads
// the canonical RFC-8785 JCS proof bundle into S3 Object Lock WORM storage (`COMPLIANCE`),
// and persists the anchor row under a per-tenant PostgreSQL advisory lock (`M4-P0-05`).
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

	buildAndUploadWORMBundle := func(fromSeq, toSeq int64, entryHashes []string, terminalEpochUS int64) (*v1.MerkleAnchorView, error) {
		rootHex, rErr := audit.ComputeMerkleRoot(entryHashes)
		if rErr != nil {
			return nil, rErr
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
		wormKey := fmt.Sprintf("tenants/%s/merkle/%012d-%012d-%s.json", tenantID, fromSeq, toSeq, rootHex[:16])
		putCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		wormURI, wErr := s.ObjectStore.PutWORMObject(putCtx, wormKey, jcsBytes, "application/json", nowUTC.Add(DefaultWORMRetentionPeriod))
		if wErr != nil {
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
		return s.PGStore.SealMerkleAnchorWithUpload(ctx, sysSess, tenantID, maxBatch, buildAndUploadWORMBundle)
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

// RollupPendingMerkleAnchors iterates active tenants and seals any unanchored `audit_ledger`
// ranges into S3 Object Lock WORM storage, using the per-pod `s.InstanceID()` leader lease
// (`merkle_anchor_leader`) and isolating per-tenant errors (`M4-P0-05`).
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
	if s == nil {
		return false, 0, 0, errors.New("state is not initialized")
	}
	if s.ObjectStore == nil {
		if strings.EqualFold(strings.TrimSpace(s.Drivers.S3ObjectStoreDriver), "s3") || s.Config.Profile == "production-ha" {
			return false, 0, 0, errors.New("object storage is required for WORM Merkle anchor verification")
		}
		return true, 0, 0, nil
	}
	var anchors []*v1.MerkleAnchorView
	if s.PGStore != nil {
		var lErr error
		anchors, lErr = s.PGStore.ListMerkleAnchors(ctx, sess, tenantID)
		if lErr != nil {
			return false, 0, 0, lErr
		}
	} else {
		s.mu.RLock()
		anchors = CloneSlice(s.merkleAnchors[tenantID])
		s.mu.RUnlock()
	}

	listedWORM, lErr := s.ObjectStore.ListWORMObjects(ctx, fmt.Sprintf("tenants/%s/merkle/", tenantID))
	if lErr != nil {
		return false, 0, 0, lErr
	}

	anchoredKeys := make(map[string]bool, len(anchors))
	for _, a := range anchors {
		key, ok := extractWORMMerkleKey(a.WormObjectUri, s.ObjectStore.AuditWORMBucket(), tenantID)
		if !ok {
			return false, 0, a.Id, nil
		}
		anchoredKeys[key] = true
	}
	for _, obj := range listedWORM {
		if strings.HasSuffix(obj.Key, ".json") && !anchoredKeys[obj.Key] {
			// S3 Object Lock WORM storage contains an anchor bundle whose PostgreSQL row was deleted or truncated!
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
	dbHashes := snapshotHashes
	if dbHashes == nil {
		if s.PGStore != nil {
			var hErr error
			dbHashes, hErr = s.PGStore.ListAuditEntryHashesInRange(ctx, sess, tenantID, 1, maxToSeq)
			if hErr != nil {
				return false, 0, anchors[0].Id, nil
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
		return false, 0, anchors[len(anchors)-1].Id, nil
	}

	for idx, a := range anchors {
		rawBundle, _, wErr := s.ObjectStore.GetWORMObject(ctx, a.WormObjectUri)
		if wErr != nil {
			return false, int64(idx), a.Id, nil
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

	idemKey := strings.TrimSpace(req.Msg.IdempotencyKey)
	if idemKey != "" {
		if s.State.PGStore != nil {
			provID, _ := s.State.ProviderIDs()
			idemSess := postgres.SessionContext{
				ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenant.Id},
				WriteTenantID:       tenant.Id,
			}
			var cached v1.SealMerkleAnchorResponse
			if hit, _ := s.State.PGStore.LookupIdempotencyResponse(ctx, idemSess, tenant.Id, caller.SubjectID, "SealMerkleAnchor", idemKey, &cached); hit {
				return connect.NewResponse(&cached), nil
			}
		} else {
			s.State.mu.RLock()
			cached := s.State.merkleIdem[tenant.Id+"|"+caller.SubjectID+"|"+idemKey]
			s.State.mu.RUnlock()
			if cached != nil {
				return connect.NewResponse(proto.Clone(cached).(*v1.SealMerkleAnchorResponse)), nil
			}
		}
	}

	anchor, nonePending, sErr := s.State.SealTenantMerkleAnchorContext(ctx, tenant.Id, int(req.Msg.MaxBatchEntries))
	if sErr != nil {
		return nil, connect.NewError(connect.CodeInternal, sErr)
	}
	resp := &v1.SealMerkleAnchorResponse{
		Anchor:              anchor,
		NoUnanchoredEntries: nonePending,
	}
	if idemKey != "" {
		if s.State.PGStore != nil {
			provID, _ := s.State.ProviderIDs()
			idemSess := postgres.SessionContext{
				ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenant.Id},
				WriteTenantID:       tenant.Id,
			}
			resID := tenant.Id
			if anchor != nil {
				resID = fmt.Sprintf("%s:%d", tenant.Id, anchor.Id)
			}
			_ = s.State.PGStore.SaveIdempotencyResponse(ctx, idemSess, tenant.Id, caller.SubjectID, "SealMerkleAnchor", idemKey, resID, resp)
		} else {
			s.State.mu.Lock()
			if s.State.merkleIdem == nil {
				s.State.merkleIdem = make(map[string]*v1.SealMerkleAnchorResponse)
			}
			s.State.merkleIdem[tenant.Id+"|"+caller.SubjectID+"|"+idemKey] = proto.Clone(resp).(*v1.SealMerkleAnchorResponse)
			s.State.mu.Unlock()
		}
	}
	return connect.NewResponse(resp), nil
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

func isTerminalAgentExecutionStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "COMPLETED",
		"COMPLETED_REMEDIATED",
		"COMPLETED_OBSERVED",
		"DENIED",
		"DENIED_BY_POLICY",
		"REJECTED",
		"REJECTED_BY_QUORUM",
		"FAILED",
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
			terminal := ex.CompletedAt != nil || isTerminalAgentExecutionStatus(ex.Status)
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
		terminal := ex.CompletedAt != nil || isTerminalAgentExecutionStatus(ex.Status)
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
						if json.Unmarshal(ev.TokenizedPayload, &payload) == nil && (payload.Terminal || isTerminalAgentExecutionStatus(payload.Status)) {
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
	effectivePrio = currentPrio

	// 1. Validate & canonicalize each ServiceOrderItem's Blueprint and `service_characteristics_json`
	for idx, item := range msg.OrderItems {
		if item == nil || strings.TrimSpace(item.BlueprintId) == "" {
			continue
		}
		itemBP, itemOv, rErr := s.resolveBlueprintAndOverride(ctx, sess, msg.TenantId, item.BlueprintId)
		if rErr != nil {
			return 0, "", "", 0, connect.NewError(connect.CodeInternal, rErr)
		}
		if itemBP == nil {
			return 0, "", "", 0, connect.NewError(connect.CodeNotFound, fmt.Errorf("order_items[%d]: blueprint %q not found", idx, item.BlueprintId))
		}
		if itemBP.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			return 0, "", "", 0, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("order_items[%d]: blueprint %q is not PUBLISHED (status=%s)", idx, itemBP.Key, itemBP.Status.String()))
		}
		item.BlueprintId = itemBP.Id
		itemPayload := strings.TrimSpace(item.ServiceCharacteristicsJson)
		if itemPayload == "" {
			itemPayload = "{}"
		}
		if _, vErr := blueprint.ValidatePayloadAgainstBlueprint(itemBP.JsonSchema, itemOv.GetSchemaSubtypePatchJson(), itemPayload); vErr != nil {
			return 0, "", "", 0, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("order_items[%d] (%s): %w", idx, itemBP.Key, vErr))
		}
	}

	// 2. Validate & canonicalize root `msg.BlueprintId` + `msg.CustomFieldsJson` and evaluate CEL rules
	if strings.TrimSpace(msg.BlueprintId) == "" {
		return effectivePrio, "", "", 0, nil
	}
	bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, msg.TenantId, msg.BlueprintId)
	if rErr != nil {
		return 0, "", "", 0, connect.NewError(connect.CodeInternal, rErr)
	}
	if bp == nil {
		return 0, "", "", 0, connect.NewError(connect.CodeNotFound, fmt.Errorf("blueprint %q not found", msg.BlueprintId))
	}
	if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
		return 0, "", "", 0, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint %q is not PUBLISHED (status=%s)", bp.Key, bp.Status.String()))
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
			return 0, "", "", 0, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s: %w", bp.Key, vErr))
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

	return effectivePrio, routedTeamRef, pinnedOvID, pinnedOvVer, nil
}
