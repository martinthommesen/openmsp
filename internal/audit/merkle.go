package audit

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const WORMMerkleBundleSchemaV1 = "openmsp.audit.merkle.v1"

type ProofStep struct {
	SiblingHashSHA256 string `json:"sibling_hash_sha256"`
	SiblingIsLeft     bool   `json:"sibling_is_left"`
}

type WORMMerkleBundle struct {
	SchemaVersion     string   `json:"schema_version"`
	TenantID          string   `json:"tenant_id"`
	FromSeq           int64    `json:"from_seq"`
	ToSeq             int64    `json:"to_seq"`
	LeafEntryHashes   []string `json:"leaf_entry_hashes"`
	MerkleRootSHA256  string   `json:"merkle_root_sha256"`
	OpenBaoTransitSig string   `json:"openbao_transit_sig"`
	AnchoredAtRFC3339 string   `json:"anchored_at"`
}

// FormatMerkleRootSignFrame produces the domain-separated frame signed by OpenBao Transit
// (`openmsp-audit-root`) over `(tenant_id, from_seq, to_seq, merkle_root_sha256)`.
// Domain-separated from `openmsp.audit.entry_hash.v2` so individual entry HMACs can never
// forge a Merkle root signature.
func FormatMerkleRootSignFrame(tenantID string, fromSeq, toSeq int64, merkleRootHex string) []byte {
	var b strings.Builder
	b.WriteString(LengthPrefixedField("openmsp.audit.merkle_root.v1"))
	b.WriteString(LengthPrefixedField(strings.TrimSpace(tenantID)))
	b.WriteString(LengthPrefixedField(strconv.FormatInt(fromSeq, 10)))
	b.WriteString(LengthPrefixedField(strconv.FormatInt(toSeq, 10)))
	b.WriteString(LengthPrefixedField(strings.ToLower(strings.TrimSpace(merkleRootHex))))
	return []byte(b.String())
}

func decodeSHA256HexBytes(h string) ([]byte, error) {
	clean := strings.ToLower(strings.TrimSpace(h))
	if len(clean) != 64 {
		return nil, fmt.Errorf("audit: expected 64-char SHA-256 hex, got %d chars", len(clean))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("audit: invalid SHA-256 hex %q: %w", h, err)
	}
	return raw, nil
}

// MerkleLeafHash computes RFC 6962 §2.1 leaf hash `SHA256(0x00 || entry_hash_bytes)`.
func MerkleLeafHash(entryHashHex string) (string, error) {
	raw, err := decodeSHA256HexBytes(entryHashHex)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// MerkleNodeHash computes RFC 6962 §2.1 interior node hash `SHA256(0x01 || left || right)`.
func MerkleNodeHash(leftHex, rightHex string) (string, error) {
	leftRaw, err := decodeSHA256HexBytes(leftHex)
	if err != nil {
		return "", err
	}
	rightRaw, err := decodeSHA256HexBytes(rightHex)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte{0x01})
	_, _ = h.Write(leftRaw)
	_, _ = h.Write(rightRaw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// largestPowerOf2LessThan returns the largest power of 2 strictly less than n (for n >= 2),
// per RFC 6962 §2.1.1 (`k < n <= 2k`).
func largestPowerOf2LessThan(n int) int {
	k := 1
	for (k << 1) < n {
		k <<= 1
	}
	return k
}

// ComputeMerkleRoot computes the RFC 6962 §2.1.1 Merkle Tree Hash (`MTH`) over a non-empty
// contiguous slice of 64-hex `entry_hash` digests. Unlike odd-leaf duplication trees,
// RFC 6962 `k`-splitting + `0x00`/`0x01` domain separation is immune to second-preimage
// and duplicate-tail attacks.
func ComputeMerkleRoot(entryHashes []string) (string, error) {
	n := len(entryHashes)
	if n == 0 {
		return "", errors.New("audit: cannot compute Merkle root over empty entry list")
	}
	if n == 1 {
		return MerkleLeafHash(entryHashes[0])
	}
	k := largestPowerOf2LessThan(n)
	leftRoot, err := ComputeMerkleRoot(entryHashes[:k])
	if err != nil {
		return "", err
	}
	rightRoot, err := ComputeMerkleRoot(entryHashes[k:])
	if err != nil {
		return "", err
	}
	return MerkleNodeHash(leftRoot, rightRoot)
}

// BuildInclusionProof computes the RFC 6962 §2.1.1 Merkle Audit Path (`PATH(m, D[n])`)
// ordered bottom-up from the target leaf (`0 <= targetIndex < len(entryHashes)`) to the root,
// returning `(proofSteps, leafHashHex, rootHashHex, err)`.
func BuildInclusionProof(entryHashes []string, targetIndex int) ([]ProofStep, string, string, error) {
	n := len(entryHashes)
	if n == 0 {
		return nil, "", "", errors.New("audit: empty entry list")
	}
	if targetIndex < 0 || targetIndex >= n {
		return nil, "", "", fmt.Errorf("audit: targetIndex %d out of bounds [0, %d)", targetIndex, n)
	}
	leafHex, err := MerkleLeafHash(entryHashes[targetIndex])
	if err != nil {
		return nil, "", "", err
	}
	steps, rootHex, err := buildPathRecursive(entryHashes, targetIndex)
	if err != nil {
		return nil, "", "", err
	}
	return steps, leafHex, rootHex, nil
}

func buildPathRecursive(entryHashes []string, m int) ([]ProofStep, string, error) {
	n := len(entryHashes)
	if n == 1 {
		leaf, err := MerkleLeafHash(entryHashes[0])
		return nil, leaf, err
	}
	k := largestPowerOf2LessThan(n)
	if m < k {
		subSteps, leftRoot, err := buildPathRecursive(entryHashes[:k], m)
		if err != nil {
			return nil, "", err
		}
		rightRoot, err := ComputeMerkleRoot(entryHashes[k:])
		if err != nil {
			return nil, "", err
		}
		parentRoot, err := MerkleNodeHash(leftRoot, rightRoot)
		if err != nil {
			return nil, "", err
		}
		subSteps = append(subSteps, ProofStep{
			SiblingHashSHA256: rightRoot,
			SiblingIsLeft:     false,
		})
		return subSteps, parentRoot, nil
	}
	subSteps, rightRoot, err := buildPathRecursive(entryHashes[k:], m-k)
	if err != nil {
		return nil, "", err
	}
	leftRoot, err := ComputeMerkleRoot(entryHashes[:k])
	if err != nil {
		return nil, "", err
	}
	parentRoot, err := MerkleNodeHash(leftRoot, rightRoot)
	if err != nil {
		return nil, "", err
	}
	subSteps = append(subSteps, ProofStep{
		SiblingHashSHA256: leftRoot,
		SiblingIsLeft:     true,
	})
	return subSteps, parentRoot, nil
}

// ExpectedInclusionProofDirections computes the exact bottom-up RFC 6962 §2.1.1 `SiblingIsLeft`
// direction vector (`PATH(leafIndex, D[treeSize])`) for `(0 <= leafIndex < treeSize)`.
func ExpectedInclusionProofDirections(leafIndex, treeSize int64) ([]bool, bool) {
	if treeSize <= 0 || treeSize > (1<<24) || leafIndex < 0 || leafIndex >= treeSize {
		return nil, false
	}
	n := int(treeSize)
	m := int(leafIndex)
	var topDown []bool
	for n > 1 {
		k := largestPowerOf2LessThan(n)
		if m < k {
			topDown = append(topDown, false)
			n = k
		} else {
			topDown = append(topDown, true)
			m -= k
			n -= k
		}
	}
	bottomUp := make([]bool, len(topDown))
	for i := range topDown {
		bottomUp[i] = topDown[len(topDown)-1-i]
	}
	return bottomUp, true
}

// VerifyInclusionProofAt verifies an RFC 6962 §2.1.1 bottom-up audit path at exact `(leafIndex, treeSize)`,
// enforcing exact tree-depth hop count and every `SiblingIsLeft` direction bit (`M4-P0-04`) to defeat
// interior-node truncation and sibling-order substitution attacks.
func VerifyInclusionProofAt(entryHashHex, expectedRootHex string, leafIndex, treeSize int64, path []ProofStep) bool {
	expectedDirs, ok := ExpectedInclusionProofDirections(leafIndex, treeSize)
	if !ok || len(path) != len(expectedDirs) {
		return false
	}
	for i := range path {
		if path[i].SiblingIsLeft != expectedDirs[i] {
			return false
		}
	}
	return VerifyInclusionProof(entryHashHex, expectedRootHex, path)
}

// VerifyInclusionProof verifies an RFC 6962 bottom-up audit path from `entryHashHex` to `expectedRootHex`.
// Callers knowing `(leafIndex, treeSize)` MUST prefer `VerifyInclusionProofAt`.
func VerifyInclusionProof(entryHashHex, expectedRootHex string, path []ProofStep) bool {
	cur, err := MerkleLeafHash(entryHashHex)
	if err != nil {
		return false
	}
	for _, step := range path {
		var next string
		if step.SiblingIsLeft {
			next, err = MerkleNodeHash(step.SiblingHashSHA256, cur)
		} else {
			next, err = MerkleNodeHash(cur, step.SiblingHashSHA256)
		}
		if err != nil {
			return false
		}
		cur = next
	}
	cleanExpected := strings.ToLower(strings.TrimSpace(expectedRootHex))
	return len(cleanExpected) == 64 && subtle.ConstantTimeCompare([]byte(cur), []byte(cleanExpected)) == 1
}

// MarshalCanonicalWORMBundle serializes a `WORMMerkleBundle` using RFC 8785 JCS and returns
// `(jcsBytes, bundleSHA256Hex, err)`.
func MarshalCanonicalWORMBundle(bundle WORMMerkleBundle) ([]byte, string, error) {
	if bundle.SchemaVersion == "" {
		bundle.SchemaVersion = WORMMerkleBundleSchemaV1
	}
	return CanonicalizeJCS(bundle)
}

// ParseAndValidateWORMBundle parses an S3 WORM proof bundle, requires and verifies a 64-hex
// SHA-256 `expectedBundleSHA256`, verifies non-empty `OpenBaoTransitSig`, recomputes the RFC 6962
// Merkle root from `LeafEntryHashes`, and checks contiguous sequence bounds `[fromSeq, toSeq]`.
func ParseAndValidateWORMBundle(raw []byte, expectedBundleSHA256, expectedTenantID string, expectedFromSeq, expectedToSeq int64, expectedMerkleRoot string) (WORMMerkleBundle, error) {
	if len(raw) == 0 {
		return WORMMerkleBundle{}, errors.New("audit: empty WORM Merkle bundle")
	}
	expDigest := strings.ToLower(strings.TrimSpace(expectedBundleSHA256))
	if _, err := decodeSHA256HexBytes(expDigest); err != nil {
		return WORMMerkleBundle{}, fmt.Errorf("audit: valid 64-hex expectedBundleSHA256 is required: %w", err)
	}
	sum := sha256.Sum256(raw)
	actualDigest := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualDigest), []byte(expDigest)) != 1 {
		return WORMMerkleBundle{}, fmt.Errorf("audit: WORM bundle SHA-256 mismatch (expected %s, got %s)", expDigest, actualDigest)
	}
	var b WORMMerkleBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return WORMMerkleBundle{}, fmt.Errorf("audit: decode WORM Merkle bundle: %w", err)
	}
	if b.SchemaVersion != WORMMerkleBundleSchemaV1 {
		return WORMMerkleBundle{}, fmt.Errorf("audit: unsupported WORM Merkle schema_version %q", b.SchemaVersion)
	}
	if strings.TrimSpace(b.OpenBaoTransitSig) == "" {
		return WORMMerkleBundle{}, errors.New("audit: WORM bundle missing openbao_transit_sig")
	}
	if expectedTenantID != "" && b.TenantID != expectedTenantID {
		return WORMMerkleBundle{}, fmt.Errorf("audit: WORM bundle tenant mismatch (%q != %q)", b.TenantID, expectedTenantID)
	}
	if b.FromSeq < 1 || b.ToSeq < b.FromSeq {
		return WORMMerkleBundle{}, fmt.Errorf("audit: invalid WORM sequence range [%d, %d]", b.FromSeq, b.ToSeq)
	}
	if expectedFromSeq > 0 && (b.FromSeq != expectedFromSeq || b.ToSeq != expectedToSeq) {
		return WORMMerkleBundle{}, fmt.Errorf("audit: WORM sequence range [%d, %d] does not match anchor [%d, %d]", b.FromSeq, b.ToSeq, expectedFromSeq, expectedToSeq)
	}
	expectedCount := int(b.ToSeq - b.FromSeq + 1)
	if len(b.LeafEntryHashes) != expectedCount {
		return WORMMerkleBundle{}, fmt.Errorf("audit: WORM leaf count %d does not match sequence span %d", len(b.LeafEntryHashes), expectedCount)
	}
	recomputedRoot, err := ComputeMerkleRoot(b.LeafEntryHashes)
	if err != nil {
		return WORMMerkleBundle{}, err
	}
	if subtle.ConstantTimeCompare([]byte(recomputedRoot), []byte(strings.ToLower(strings.TrimSpace(b.MerkleRootSHA256)))) != 1 {
		return WORMMerkleBundle{}, errors.New("audit: WORM bundle Merkle root does not match leaf_entry_hashes")
	}
	if expRoot := strings.ToLower(strings.TrimSpace(expectedMerkleRoot)); expRoot != "" {
		if subtle.ConstantTimeCompare([]byte(recomputedRoot), []byte(expRoot)) != 1 {
			return WORMMerkleBundle{}, errors.New("audit: WORM bundle Merkle root does not match recorded anchor root")
		}
	}
	return b, nil
}
