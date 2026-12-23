package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func deterministicEntryHash(i int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("entry-seq-%d", i)))
	return hex.EncodeToString(sum[:])
}

func TestRFC6962MerkleInclusionProofsAcrossTreeSizes(t *testing.T) {
	// Test non-power-of-two and power-of-two sizes: 1, 2, 3, 4, 5, 7, 8, 13, 19
	for _, size := range []int{1, 2, 3, 4, 5, 7, 8, 13, 19} {
		hashes := make([]string, size)
		for i := 0; i < size; i++ {
			hashes[i] = deterministicEntryHash(i + 1)
		}
		root, err := ComputeMerkleRoot(hashes)
		if err != nil {
			t.Fatalf("ComputeMerkleRoot(size=%d): %v", size, err)
		}
		for idx := 0; idx < size; idx++ {
			steps, leafHex, pathRoot, pErr := BuildInclusionProof(hashes, idx)
			if pErr != nil {
				t.Fatalf("BuildInclusionProof(size=%d, idx=%d): %v", size, idx, pErr)
			}
			if pathRoot != root || len(leafHex) != 64 {
				t.Fatalf("proof root mismatch for size=%d idx=%d: %s != %s", size, idx, pathRoot, root)
			}
			if !VerifyInclusionProofAt(hashes[idx], root, int64(idx), int64(size), steps) {
				t.Fatalf("expected valid RFC 6962 VerifyInclusionProofAt for size=%d idx=%d", size, idx)
			}
			// Any wrong leafIndex, wrong treeSize, truncated path, or flipped SiblingIsLeft bit MUST fail!
			if VerifyInclusionProofAt(hashes[idx], root, int64(idx), int64(size+1), steps) && size == 1 {
				t.Fatalf("expected wrong treeSize to fail VerifyInclusionProofAt for size=1")
			}
			if len(steps) > 0 {
				if VerifyInclusionProofAt(hashes[idx], root, int64(idx), int64(size), steps[:len(steps)-1]) {
					t.Fatalf("expected truncated proof path to fail VerifyInclusionProofAt (size=%d idx=%d)", size, idx)
				}
				flipped := append([]ProofStep(nil), steps...)
				flipped[0].SiblingIsLeft = !flipped[0].SiblingIsLeft
				if VerifyInclusionProofAt(hashes[idx], root, int64(idx), int64(size), flipped) {
					t.Fatalf("expected flipped SiblingIsLeft bit to fail VerifyInclusionProofAt (size=%d idx=%d)", size, idx)
				}
			}
			// Any mutated entry hash or swapped position MUST fail verification!
			wrongEntry := deterministicEntryHash(9999)
			if VerifyInclusionProofAt(wrongEntry, root, int64(idx), int64(size), steps) {
				t.Fatalf("expected mutated entry hash to fail inclusion proof (size=%d idx=%d)", size, idx)
			}
			if size > 1 {
				otherIdx := (idx + 1) % size
				if VerifyInclusionProofAt(hashes[otherIdx], root, int64(idx), int64(size), steps) {
					t.Fatalf("expected swapped position leaf to fail inclusion proof (size=%d idx=%d)", size, idx)
				}
				if VerifyInclusionProofAt(hashes[idx], root, int64(otherIdx), int64(size), steps) {
					t.Fatalf("expected mismatched leafIndex to fail VerifyInclusionProofAt (size=%d idx=%d other=%d)", size, idx, otherIdx)
				}
			}
		}

		// Verify RFC 6962 odd-leaf duplication immunity: appending a duplicate tail changes the root!
		withDupTail := append(append([]string(nil), hashes...), hashes[len(hashes)-1])
		dupRoot, err := ComputeMerkleRoot(withDupTail)
		if err != nil {
			t.Fatalf("ComputeMerkleRoot(dupTail): %v", err)
		}
		if dupRoot == root {
			t.Fatalf("RFC 6962 domain-separation violation: duplicate tail produced identical root for size=%d", size)
		}
	}
}

func TestWORMMerkleBundleRoundTripAndTamperDetection(t *testing.T) {
	hashes := []string{deterministicEntryHash(1), deterministicEntryHash(2), deterministicEntryHash(3)}
	root, err := ComputeMerkleRoot(hashes)
	if err != nil {
		t.Fatalf("ComputeMerkleRoot: %v", err)
	}
	bundle := WORMMerkleBundle{
		SchemaVersion:     WORMMerkleBundleSchemaV1,
		TenantID:          "01950000-0000-7000-8000-000000000101",
		FromSeq:           1,
		ToSeq:             3,
		LeafEntryHashes:   hashes,
		MerkleRootSHA256:  root,
		OpenBaoTransitSig: "vault:v1:hmac-sig",
		AnchoredAtRFC3339: "2026-12-22T20:00:00Z",
	}
	raw, digest, err := MarshalCanonicalWORMBundle(bundle)
	if err != nil {
		t.Fatalf("MarshalCanonicalWORMBundle: %v", err)
	}
	parsed, err := ParseAndValidateWORMBundle(raw, digest, bundle.TenantID, 1, 3, root)
	if err != nil {
		t.Fatalf("ParseAndValidateWORMBundle: %v", err)
	}
	if parsed.MerkleRootSHA256 != root {
		t.Fatalf("unexpected parsed root: %s", parsed.MerkleRootSHA256)
	}
	// Empty or tampered expected digest MUST fail closed!
	if _, err := ParseAndValidateWORMBundle(raw, "", bundle.TenantID, 1, 3, root); err == nil {
		t.Fatal("expected empty expectedBundleSHA256 to fail validation")
	}
	if _, err := ParseAndValidateWORMBundle(raw, deterministicEntryHash(42), bundle.TenantID, 1, 3, root); err == nil {
		t.Fatal("expected tampered bundle SHA-256 to fail validation")
	}
}
