// Package credential — Sparse Merkle Tree (SMT) for non-revocation proofs.
//
// # Tree layout
//
// The SMT has depth 256 (matching the 256-bit revocation tag).  Each leaf is
// keyed by its 256-bit tag; a revoked tag has leaf value 1 (hash of 0x01),
// and an absent tag has leaf value 0 (hash of 0x00).
//
// # Traversal bit order
//
// Leaf positions are determined by the tag's bits from LSB to MSB:
//   - bit 0  (depth 0):  idx[31] & 0x01
//   - bit 1  (depth 1):  (idx[31] >> 1) & 0x01
//   - ...
//   - bit 255 (depth 255): idx[0] & 0x01 after 255 right-shifts
//
// shiftRight1 advances to the next bit.  This order is matched exactly by
// bytesToBitsLSB in the Groth16 circuit (nonrevocation_zk.go).
//
// # Non-membership proofs
//
// SparseMerkleProof proves that a tag is NOT in the revocation set:
//   - It starts from the empty-leaf hash at the tag's leaf position.
//   - It hashes up through sibling nodes to reconstruct the root.
//   - The verifier checks the reconstructed root equals the published root.
//
// Membership proofs (proving a tag IS revoked) are intentionally unsupported:
// SparseMerkleProof returns an error if the tag is already revoked.
package credential

import (
	"crypto/sha256"
	"errors"
)

// smtDepth is the depth of the Sparse Merkle Tree, equal to the bit-width of
// the 256-bit revocation tag.  Each level corresponds to one bit of the tag.
const smtDepth = 256

// SparseMerkleProof holds the sibling hashes along the Merkle path from the
// leaf at `tag` up to the root.  len(Siblings) is always smtDepth (256).
type SparseMerkleProof struct {
	Siblings [][32]byte
}

// SparseMerkleRoot computes the SMT root for the current revocation list.
// An empty list returns the default root (all-empty-leaf tree).
func (rl *RevocationList) SparseMerkleRoot() [32]byte {
	tags := rl.GetAll()
	levels, defaults := buildSparseMerkleLevels(tags)
	top := levels[smtDepth]
	if len(top) == 0 {
		return defaults[smtDepth]
	}
	var first [32]byte
	n := 0
	for _, root := range top {
		if n == 0 {
			first = root
		} else if first != root {
			// This is unreachable for a well-formed SMT build.  Panicking here is
			// preferable to silently returning the empty-tree default, which would
			// allow callers to issue non-revocation proofs against a stale root.
			panic("SparseMerkleRoot: invariant violated — SMT top level contains multiple distinct roots; this is a bug in buildSparseMerkleLevels")
		}
		n++
	}
	return first
}

// containsAndSnapshot returns whether tag is present and a consistent snapshot of
// all tags, both captured under a single read lock to eliminate the TOCTOU race
// between a Contains check and a subsequent GetAll call.
func (rl *RevocationList) containsAndSnapshot(tag [32]byte) (bool, [][32]byte) {
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	found := rl.creds[tag]
	all := make([][32]byte, 0, len(rl.creds))
	for k := range rl.creds {
		all = append(all, k)
	}
	return found, all
}

// SparseMerkleProof generates a sparse Merkle proof for the given tag.
// Returns an error if the tag is revoked (membership proof is not allowed for non-revocation).
func (rl *RevocationList) SparseMerkleProof(tag [32]byte) (*SparseMerkleProof, error) {
	// Atomically check membership and snapshot the tag set to eliminate the
	// TOCTOU race: if Contains and GetAll were called separately, a concurrent
	// Add could insert the tag between them, producing an inconsistent proof
	// (tag absent per Contains but present in the SMT snapshot per GetAll).
	found, tags := rl.containsAndSnapshot(tag)
	if found {
		return nil, errors.New("tag is revoked")
	}
	levels, defaults := buildSparseMerkleLevels(tags)

	siblings := make([][32]byte, smtDepth)
	idx := tag
	for depth := 0; depth < smtDepth; depth++ {
		siblingIdx := idx
		flipLSB(&siblingIdx)
		if level := levels[depth]; level != nil {
			if siblingHash, ok := level[siblingIdx]; ok {
				siblings[depth] = siblingHash
			} else {
				siblings[depth] = defaults[depth]
			}
		} else {
			siblings[depth] = defaults[depth]
		}
		shiftRight1(&idx)
	}

	return &SparseMerkleProof{Siblings: siblings}, nil
}

// VerifySparseMerkleProof verifies a non-membership proof for the given tag.
// The proof is valid if the leaf at tag is empty (value=0) under the provided root.
func VerifySparseMerkleProof(tag [32]byte, proof *SparseMerkleProof, root [32]byte) bool {
	if proof == nil || len(proof.Siblings) != smtDepth {
		return false
	}
	curr := smtLeafHash(0x00)
	idx := tag
	for depth := 0; depth < smtDepth; depth++ {
		sibling := proof.Siblings[depth]
		if idxLSB(idx) == 0 {
			curr = smtNodeHash(curr, sibling)
		} else {
			curr = smtNodeHash(sibling, curr)
		}
		shiftRight1(&idx)
	}
	return curr == root
}

func buildSparseMerkleLevels(tags [][32]byte) ([]map[[32]byte][32]byte, [smtDepth+1][32]byte) {
	defaults := smtDefaultHashes()
	levels := make([]map[[32]byte][32]byte, smtDepth+1)
	levels[0] = make(map[[32]byte][32]byte, len(tags))
	for _, tag := range tags {
		levels[0][tag] = smtLeafHash(0x01)
	}
	for depth := 0; depth < smtDepth; depth++ {
		nodes := levels[depth]
		if len(nodes) == 0 {
			levels[depth+1] = make(map[[32]byte][32]byte)
			continue
		}
		next := make(map[[32]byte][32]byte, len(nodes))
		visited := make(map[[32]byte]struct{}, len(nodes))
		for idx, hash := range nodes {
			if _, ok := visited[idx]; ok {
				continue
			}
			siblingIdx := idx
			flipLSB(&siblingIdx)
			siblingHash, ok := nodes[siblingIdx]
			if !ok {
				siblingHash = defaults[depth]
			}
			var left, right [32]byte
			if idxLSB(idx) == 0 {
				left = hash
				right = siblingHash
			} else {
				left = siblingHash
				right = hash
			}
			parent := idx
			shiftRight1(&parent)
			next[parent] = smtNodeHash(left, right)
			visited[idx] = struct{}{}
			visited[siblingIdx] = struct{}{}
		}
		levels[depth+1] = next
	}
	return levels, defaults
}

func smtLeafHash(value byte) [32]byte {
	return sha256.Sum256([]byte{0x00, value})
}

func smtNodeHash(left, right [32]byte) [32]byte {
	buf := make([]byte, 0, 1+32+32)
	buf = append(buf, 0x01)
	buf = append(buf, left[:]...)
	buf = append(buf, right[:]...)
	return sha256.Sum256(buf)
}

func smtDefaultHashes() [smtDepth + 1][32]byte {
	var defaults [smtDepth + 1][32]byte
	defaults[0] = smtLeafHash(0x00)
	for i := 0; i < smtDepth; i++ {
		defaults[i+1] = smtNodeHash(defaults[i], defaults[i])
	}
	return defaults
}

func idxLSB(idx [32]byte) byte {
	return idx[31] & 0x01
}

func flipLSB(idx *[32]byte) {
	idx[31] ^= 0x01
}

func shiftRight1(idx *[32]byte) {
	var carry byte
	for i := 0; i < len(idx); i++ {
		b := idx[i]
		idx[i] = (b >> 1) | (carry << 7)
		carry = b & 0x01
	}
}
